import asyncio
import csv
import io
import re
from typing import Any, Dict, List, Optional

from fastapi import APIRouter, Depends, HTTPException, Query, Request
from fastapi.responses import Response
from openpyxl import Workbook
from pydantic import BaseModel

from app.api.errors import graph_error
from app.core.security import (
    check_password_complexity,
    encode_graph_ref,
    get_client_ip,
    get_current_admin,
    sanitize_spreadsheet_cell,
)
from app.services.audit_service import record_audit
from app.services.cache import TTLCache, invalidate_org_user_cache
from app.services.graph_gate import background_reads
from app.services.graph_client import GraphAPIError, extract_batch_error_message, graph_client
from app.services.org_service import get_org_credentials
from app.services.user_service import (
    DirectoryConflict,
    assign_licenses_with_retry,
    batch_deleted_users_action,
    create_user,
    delete_user,
    get_tenant_country_code,
    get_user_detail,
    list_deleted_users,
    list_protected_admin_principals,
    list_users,
    user_badges,
    permanent_delete_user,
    read_changed_users,
    removal_exclusions,
    restore_deleted_user,
    revoke_user_sessions,
    update_user,
    update_user_licenses,
    update_user_roles,
)

router = APIRouter(prefix="/api/orgs/{org_id}", tags=["用户与回收站"])


class CreateUserRequest(BaseModel):
    display_name: str
    local_part: str
    domain: str
    given_name: Optional[str] = None
    surname: Optional[str] = None
    password: Optional[str] = None
    force_change_password: bool = True
    usage_location: Optional[str] = None
    account_enabled: bool = True
    sku_ids: List[str] = []
    role_definition_ids: List[str] = []


class UpdateUserRequest(BaseModel):
    display_name: Optional[str] = None
    given_name: Optional[str] = None
    surname: Optional[str] = None
    usage_location: Optional[str] = None
    account_enabled: Optional[bool] = None
    new_password: Optional[str] = None
    force_change_password: bool = False
    target_upn: Optional[str] = None
    original: Optional[Dict[str, Any]] = None


class UpdateLicensesRequest(BaseModel):
    original_sku_ids: Optional[List[str]] = None
    target_sku_ids: Optional[List[str]] = None
    add_sku_ids: Optional[List[str]] = None
    remove_sku_ids: Optional[List[str]] = None
    ensure_usage_location: Optional[str] = None


class UpdateRolesRequest(BaseModel):
    original_role_ids: Optional[List[str]] = None
    role_definition_ids: List[str]


class QuickBatchUsersRequest(BaseModel):
    user_ids: List[str]
    action: str  # enable | disable | delete | assign_licenses | remove_licenses | revoke_sessions
    sku_ids: List[str] = []
    revoke_sessions: bool = False


class DeletedBatchRequest(BaseModel):
    user_ids: List[str]
    action: str  # restore | permanent_delete


@router.get("/users")
async def get_users(
    org_id: str,
    search: str = "",
    role_id: str = "",
    domain: str = "",
    account_enabled: Optional[bool] = None,
    expanded: bool = True,
    defer_badges: bool = False,
    page: int = Query(1, ge=1),
    page_size: int = Query(50, ge=10, le=200),
    refresh: bool = False,
    admin: str = Depends(get_current_admin),
) -> Dict[str, Any]:
    try:
        return await list_users(
            org_id,
            search=search,
            expanded=expanded,
            defer_badges=defer_badges,
            role_id=role_id,
            domain=domain,
            account_enabled=account_enabled,
            page=page,
            page_size=page_size,
            force_refresh=refresh,
        )
    except ValueError as exc:
        raise HTTPException(status_code=404, detail=str(exc))
    except GraphAPIError as exc:
        raise graph_error(exc, 502) from exc


class BadgeRequest(BaseModel):
    ids: List[str]
    refresh: bool = False


@router.post("/users/badges")
async def get_badges(org_id: str, payload: BadgeRequest, admin: str = Depends(get_current_admin)):
    if not 1 <= len(payload.ids) <= 200:
        raise HTTPException(400, "请按当前页读取用户标记")
    try:
        return await user_badges(org_id, payload.ids, payload.refresh)
    except ValueError as exc:
        raise HTTPException(404, str(exc)) from exc
    except GraphAPIError as exc:
        raise graph_error(exc) from exc


@router.post("/users")
async def add_user(
    org_id: str,
    payload: CreateUserRequest,
    request: Request,
    admin: str = Depends(get_current_admin),
) -> Dict[str, Any]:
    clean_pw: Optional[str] = None
    if payload.password is not None:
        clean_pw = payload.password.strip()
        if clean_pw:
            ok, msg = check_password_complexity(clean_pw)
            if not ok:
                raise HTTPException(status_code=400, detail=msg or "密码不符合复杂度要求")
        else:
            clean_pw = None
    try:
        _, org_name = get_org_credentials(org_id)
        result = await create_user(
            org_id,
            display_name=payload.display_name,
            local_part=payload.local_part,
            domain=payload.domain,
            given_name=payload.given_name,
            surname=payload.surname,
            password=clean_pw,
            force_change_password=payload.force_change_password,
            usage_location=payload.usage_location,
            account_enabled=payload.account_enabled,
            sku_ids=payload.sku_ids,
            role_definition_ids=payload.role_definition_ids,
        )
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))
    except GraphAPIError as exc:
        raise graph_error(exc, 400) from exc

    record_audit(
        "user",
        "创建用户",
        actor=admin,
        org_id=org_id,
        org_name=org_name,
        target=result["user_principal_name"],
        status="warning" if result["warnings"] else "success",
        detail=f"账号已创建，许可={result['license_status']}，角色={result['role_status']}",
        ip_address=get_client_ip(request),
    )
    return result


@router.post("/users/quick-batch")
async def quick_batch_users(
    org_id: str,
    payload: QuickBatchUsersRequest,
    request: Request,
    admin: str = Depends(get_current_admin),
) -> Dict[str, Any]:
    if not payload.user_ids:
        raise HTTPException(status_code=400, detail="请至少选择一个用户")
    valid_actions = {"enable", "disable", "delete", "assign_licenses", "remove_licenses", "revoke_sessions"}
    if payload.action not in valid_actions:
        raise HTTPException(status_code=400, detail="不支持的批量操作")
    if payload.action in ("assign_licenses", "remove_licenses") and not payload.sku_ids:
        raise HTTPException(status_code=400, detail="请选择至少一个许可证")

    try:
        creds, org_name = get_org_credentials(org_id)
    except ValueError as exc:
        raise HTTPException(404, str(exc))
    try:
        encoded_ids = [encode_graph_ref(uid) for uid in payload.user_ids]
    except ValueError as exc:
        raise HTTPException(400, str(exc))
    if len(set(uid.strip().lower() for uid in payload.user_ids)) != len(payload.user_ids):
        raise HTTPException(400, "请勿重复选择同一账号")
    checked = None
    if payload.action == "delete":
        try:
            checked = await list_protected_admin_principals(creds)
        except GraphAPIError as exc:
            raise HTTPException(409, "角色未核实，已停止删除。" + exc.message)
        if any(uid.strip().lower() in checked[0] | checked[1] for uid in payload.user_ids):
            raise HTTPException(409, "所选用户包含管理员，请取消勾选后重试")
    results: List[Dict[str, Any]] = []
    if payload.action in ("delete", "enable", "disable", "revoke_sessions"):
        specs: List[Dict[str, Any]] = []
        for idx, enc_uid in enumerate(encoded_ids):
            if payload.action == "delete":
                specs.append({"id": str(idx), "method": "DELETE", "url": f"/users/{enc_uid}"})
            elif payload.action == "enable":
                specs.append({
                    "id": str(idx),
                    "method": "PATCH",
                    "url": f"/users/{enc_uid}",
                    "headers": {"Content-Type": "application/json"},
                    "body": {"accountEnabled": True},
                })
            elif payload.action == "disable":
                specs.append({
                    "id": str(idx),
                    "method": "PATCH",
                    "url": f"/users/{enc_uid}",
                    "headers": {"Content-Type": "application/json"},
                    "body": {"accountEnabled": False},
                })
            elif payload.action == "revoke_sessions":
                specs.append({"id": str(idx), "method": "POST", "url": f"/users/{enc_uid}/revokeSignInSessions"})

        batch_res = await graph_client.batch_request(creds, specs, chunk_size=20, max_concurrency=3)
        revoke_res: Dict[str, Any] = {}
        if payload.action == "disable" and payload.revoke_sessions:
            revoke_specs = [
                {"id": str(idx), "method": "POST", "url": f"/users/{enc_uid}/revokeSignInSessions"}
                for idx, enc_uid in enumerate(encoded_ids)
                if 200 <= batch_res.get(str(idx), (500, None))[0] < 300
            ]
            if revoke_specs:
                revoke_res = await graph_client.batch_request(creds, revoke_specs, chunk_size=20, max_concurrency=3)

        for idx, uid in enumerate(payload.user_ids):
            status_code, body = batch_res.get(str(idx), (500, None))
            if 200 <= status_code < 300:
                if payload.action == "disable" and payload.revoke_sessions and str(idx) in revoke_res:
                    r_code, r_body = revoke_res[str(idx)]
                    if not (200 <= r_code < 300):
                        results.append({
                            "id": uid,
                            "success": False,
                            "pending": r_code >= 500, "completed_step": "disable",
                            "message": "已禁用，会话撤销结果需检查。" + extract_batch_error_message(r_code, r_body),
                        })
                        continue
                results.append({"id": uid, "success": True, "message": "成功"})
            else:
                results.append({"id": uid, "success": False, "pending": status_code >= 500,
                                "message": extract_batch_error_message(status_code, body)})
    else:
        # Check the source of removals first. Never mix protected rows into a write batch.
        to_add = [s for s in payload.sku_ids if s] if payload.action == "assign_licenses" else []
        to_rem = [s for s in payload.sku_ids if s] if payload.action == "remove_licenses" else []
        try:
            by_idx = await removal_exclusions(creds, payload.user_ids, to_rem) if to_rem else {}
        except GraphAPIError as exc:
            raise HTTPException(409, "许可来源未核实，已停止回收。" + exc.message)
        body_payload = {
            "addLicenses": [{"skuId": sid, "disabledPlans": []} for sid in to_add],
            "removeLicenses": to_rem,
        }
        specs = [
            {
                "id": str(idx),
                "method": "POST",
                "url": f"/users/{enc_uid}/assignLicense",
                "headers": {"Content-Type": "application/json"},
                "body": body_payload,
            }
            for idx, enc_uid in enumerate(encoded_ids) if idx not in by_idx
        ]
        batch_res = await graph_client.batch_request(creds, specs, chunk_size=20, max_concurrency=3) if specs else {}
        need_loc: List[tuple[int, str]] = []
        retry_concurrency: List[tuple[int, str]] = []

        for idx, uid in enumerate(payload.user_ids):
            if idx in by_idx:
                continue
            status_code, body = batch_res.get(str(idx), (500, None))
            if 200 <= status_code < 300:
                by_idx[idx] = {"id": uid, "success": True, "message": "成功"}
                continue
            msg = extract_batch_error_message(status_code, body)
            msg_lower = msg.lower()
            err_code = ""
            if isinstance(body, dict) and isinstance(body.get("error"), dict):
                err_code = str(body["error"].get("code") or "").lower()
            if to_add and status_code == 400 and ("usage location" in msg_lower or "usagelocation" in msg_lower):
                need_loc.append((idx, uid))
            elif status_code in (409, 412, 423) or (status_code == 400 and ("concurrency" in err_code or "concurrency" in msg_lower)):
                retry_concurrency.append((idx, uid))
            else:
                by_idx[idx] = {"id": uid, "success": False, "pending": status_code >= 500, "message": msg}

        sem = asyncio.Semaphore(8)

        if need_loc:
            try:
                default_loc = await get_tenant_country_code(creds)
            except GraphAPIError as exc:
                for idx, uid in need_loc:
                    by_idx[idx] = {"id": uid, "success": False, "pending": exc.error_code == "WriteUncertain", "message": exc.message}
                need_loc = []
        if need_loc:
            patch_specs = [
                {
                    "id": str(idx),
                    "method": "PATCH",
                    "url": f"/users/{encoded_ids[idx]}",
                    "headers": {"Content-Type": "application/json"},
                    "body": {"usageLocation": default_loc},
                }
                for idx, uid in need_loc
            ]
            patch_res = await graph_client.batch_request(creds, patch_specs, chunk_size=20, max_concurrency=3)

            async def _retry_after_loc(idx: int, uid: str) -> None:
                p_code, p_body = patch_res.get(str(idx), (500, None))
                if not (200 <= p_code < 300):
                    by_idx[idx] = {"id": uid, "success": False, "pending": p_code >= 500,
                                   "message": extract_batch_error_message(p_code, p_body)}
                    return
                async with sem:
                    try:
                        await assign_licenses_with_retry(
                            creds,
                            uid,
                            add_sku_ids=to_add,
                            remove_sku_ids=to_rem,
                            usage_location_just_set=True,
                        )
                        by_idx[idx] = {"id": uid, "success": True, "message": "成功"}
                    except GraphAPIError as exc:
                        by_idx[idx] = {"id": uid, "success": False, "pending": exc.error_code == "WriteUncertain", "message": exc.message}

            await asyncio.gather(*[_retry_after_loc(idx, uid) for idx, uid in need_loc])

        if retry_concurrency:
            async def _retry_conc(idx: int, uid: str) -> None:
                async with sem:
                    try:
                        await assign_licenses_with_retry(
                            creds,
                            uid,
                            add_sku_ids=to_add,
                            remove_sku_ids=to_rem,
                        )
                        by_idx[idx] = {"id": uid, "success": True, "message": "成功"}
                    except GraphAPIError as exc:
                        by_idx[idx] = {"id": uid, "success": False, "pending": exc.error_code == "WriteUncertain", "message": exc.message}

            await asyncio.gather(*[_retry_conc(idx, uid) for idx, uid in retry_concurrency])

        results = [by_idx[idx] for idx in range(len(payload.user_ids))]

    ok_count = sum(1 for r in results if r["success"])
    fail_count = len(results) - ok_count
    pending = sum(1 for r in results if r.get("pending"))
    invalidate_org_user_cache(org_id)

    record_audit(
        "user",
        f"列表快捷批量操作: {payload.action}",
        status="success" if fail_count == 0 else "warning",
        actor=admin,
        org_id=org_id,
        org_name=org_name,
        detail=f"共 {len(results)} 个，成功 {ok_count}，失败 {fail_count - pending}，待核实 {pending}",
        ip_address=get_client_ip(request),
    )
    return {"total": len(results), "success": ok_count, "fail": fail_count, "pending": pending, "results": results}


@router.get("/users/export")
async def export_users(
    org_id: str,
    fmt: str = "csv",
    search: str = "",
    role_id: str = "",
    domain: str = "",
    account_enabled: Optional[bool] = None,
    expanded: bool = True,
    page: int = Query(1, ge=1),
    page_size: int = Query(200, ge=10, le=200),
    scope: str = "page",
    ids: str = "",
    admin: str = Depends(get_current_admin),
) -> Response:
    try:
        _, org_name = get_org_credentials(org_id)
        # Exports own their cursors. They never extend or invalidate an interactive list.
        options = dict(search=search, role_id=role_id, domain=domain, account_enabled=account_enabled,
                       page_size=200 if scope == "all" else page_size, expanded=expanded)
        if scope == "all":
            options["page_cache"] = TTLCache(32)
            options["all_role_members"] = bool(role_id)
        with background_reads():
            data = await list_users(org_id, page=page, **options)
    except ValueError as exc:
        raise HTTPException(status_code=404, detail=str(exc))
    except GraphAPIError as exc:
        raise graph_error(exc, 502) from exc

    if scope not in ("all","page","selected"):
        raise HTTPException(400, "请选择导出范围")
    if data.get("incomplete"):
        raise HTTPException(409, "部分角色成员未核实，已停止导出，请检查权限后重试")
    # list_users returns a shared cached page. Never append export rows to it.
    items = list(data.get("items", []))
    if scope == "selected":
        selected = {x.strip() for x in ids.split(",") if x.strip()}
        if not selected:
            raise HTTPException(400, "请至少选择一个用户")
        items = [r for r in items if r["id"] in selected]
        if len(items) != len(selected):
            raise HTTPException(409, "本页名单已变化，请刷新后重新选择")
    elif scope == "all":
        if page != 1:
            raise HTTPException(400,"导出全部请从第一页开始")
        try:
            with background_reads():
                page_num = 1
                while len(items) < data["total"]:
                    page_num += 1
                    part = await list_users(org_id, page=page_num, **options)
                    if not part["items"] or part["total"] != data["total"]:
                        raise HTTPException(409, "名单已变化，请刷新后重新导出")
                    items.extend(part["items"])
        except GraphAPIError as exc:
            raise graph_error(exc) from exc
        if len(items) != data["total"] or len({r["id"] for r in items}) != data["total"]:
            raise HTTPException(409, "名单已变化，请刷新后重新导出")
    record_audit("user","导出用户",actor=admin,org_id=org_id,org_name=org_name,detail=f"{fmt} · {len(items)} 人")
    return await asyncio.to_thread(_render_user_export, items, fmt, page)


def _render_user_export(items: List[Dict[str, Any]], fmt: str, page: int) -> Response:
    # Keep workbook generation off the event loop. Iterate rows once for large exports.
    headers = ["显示名称", "姓", "名", "登录名 (UPN)", "邮箱", "状态", "地区", "目录角色", "许可证", "创建时间"]
    rows = (
        [
            sanitize_spreadsheet_cell(u["display_name"]),
            sanitize_spreadsheet_cell(u["surname"]),
            sanitize_spreadsheet_cell(u["given_name"]),
            sanitize_spreadsheet_cell(u["user_principal_name"]),
            sanitize_spreadsheet_cell(u["mail"]),
            "未核实" if u["account_enabled"] is None else ("启用" if u["account_enabled"] else "禁用"),
            sanitize_spreadsheet_cell(u["usage_location"]),
            "未核实" if u.get("roles_unknown") else sanitize_spreadsheet_cell("; ".join(r["display_name"] for r in u["roles"])),
            "未核实" if u.get("licenses_unknown") else sanitize_spreadsheet_cell("; ".join(l["product_name"] for l in u["licenses"])),
            sanitize_spreadsheet_cell(u.get("created_at") or ""),
        ]
        for u in items
    )

    fmt_clean = fmt.lower().strip()
    if fmt_clean == "txt":
        text = "\n".join(u["user_principal_name"] for u in items) + ("\n" if items else "")
        return Response(
            content=text.encode("utf-8"),
            media_type="text/plain; charset=utf-8",
            headers={"Content-Disposition": f"attachment; filename=users_page{page}.txt"},
        )
    if fmt_clean == "xlsx":
        wb = Workbook(write_only=True)
        ws = wb.create_sheet("用户列表")
        ws.append(headers)
        for r in rows:
            ws.append(r)
        out = io.BytesIO()
        wb.save(out)
        return Response(
            content=out.getvalue(),
            media_type="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
            headers={"Content-Disposition": f"attachment; filename=users_page{page}.xlsx"},
        )

    buf = io.StringIO()
    writer = csv.writer(buf)
    writer.writerow(headers)
    writer.writerows(rows)
    return Response(
        content=("\ufeff" + buf.getvalue()).encode("utf-8"),
        media_type="text/csv; charset=utf-8",
        headers={"Content-Disposition": f"attachment; filename=users_page{page}.csv"},
    )


@router.get("/users/verify")
async def verify_users(org_id: str, ids: str = Query(..., max_length=1700),
                       admin: str = Depends(get_current_admin)) -> List[Dict[str, Any]]:
    user_ids = list(dict.fromkeys(ids.split(",")))
    if len(user_ids) > 20 or not all(re.fullmatch(r"[A-Za-z0-9_-]{1,80}", uid) for uid in user_ids):
        raise HTTPException(400, "一次可核实 1–20 个目录对象 ID")
    try:
        with background_reads():
            return await read_changed_users(org_id, user_ids)
    except ValueError as exc:
        raise HTTPException(404, str(exc))
    except GraphAPIError as exc:
        raise HTTPException(502, exc.message)


@router.get("/users/{user_id}")
async def user_detail(org_id: str, user_id: str, admin: str = Depends(get_current_admin)) -> Dict[str, Any]:
    try:
        return await get_user_detail(org_id, user_id)
    except ValueError as exc:
        raise HTTPException(status_code=404, detail=str(exc))
    except GraphAPIError as exc:
        status_code = 404 if exc.status_code == 404 else 502
        raise graph_error(exc, status_code) from exc


@router.patch("/users/{user_id}")
async def patch_user(
    org_id: str,
    user_id: str,
    payload: UpdateUserRequest,
    request: Request,
    admin: str = Depends(get_current_admin),
) -> Dict[str, Any]:
    clean_pw: Optional[str] = None
    if payload.new_password is not None:
        clean_pw = payload.new_password.strip()
        if not clean_pw:
            raise HTTPException(status_code=400, detail="新密码不能为空")
        ok, msg = check_password_complexity(clean_pw)
        if not ok:
            raise HTTPException(status_code=400, detail=msg or "密码不符合复杂度要求")
    try:
        _, org_name = get_org_credentials(org_id)
        res = await update_user(
            org_id,
            user_id,
            display_name=payload.display_name,
            given_name=payload.given_name,
            surname=payload.surname,
            usage_location=payload.usage_location,
            account_enabled=payload.account_enabled,
            new_password=clean_pw,
            force_change_password=payload.force_change_password,
            original=payload.original,
        )
    except DirectoryConflict as exc:
        raise HTTPException(409, str(exc)) from exc
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))
    except GraphAPIError as exc:
        raise graph_error(exc, 400) from exc

    fields = res.get("fields", [])
    audit_action = "重置用户密码" if fields == ["passwordProfile"] else "更新用户信息"
    audit_target = (payload.target_upn or "").strip() or user_id
    record_audit(
        "user",
        audit_action,
        actor=admin,
        org_id=org_id,
        org_name=org_name,
        target=audit_target,
        detail=f"fields={','.join(fields)}" + (f" | user_id={user_id}" if audit_target != user_id else ""),
        ip_address=get_client_ip(request),
    )
    return res


@router.put("/users/{user_id}/licenses")
async def put_user_licenses(
    org_id: str,
    user_id: str,
    payload: UpdateLicensesRequest,
    request: Request,
    admin: str = Depends(get_current_admin),
) -> Dict[str, Any]:
    try:
        _, org_name = get_org_credentials(org_id)
        res = await update_user_licenses(
            org_id,
            user_id,
            target_sku_ids=payload.target_sku_ids,
            add_sku_ids=payload.add_sku_ids,
            remove_sku_ids=payload.remove_sku_ids,
            ensure_usage_location=payload.ensure_usage_location,
            original_sku_ids=payload.original_sku_ids,
        )
    except DirectoryConflict as exc:
        raise HTTPException(409, str(exc)) from exc
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))
    except GraphAPIError as exc:
        raise graph_error(exc, 400) from exc

    record_audit(
        "user",
        "变更用户许可证",
        actor=admin,
        org_id=org_id,
        org_name=org_name,
        target=user_id,
        detail=f"+{len(res['added'])} / -{len(res['removed'])}",
        ip_address=get_client_ip(request),
    )
    return res


@router.put("/users/{user_id}/roles")
async def put_user_roles(
    org_id: str,
    user_id: str,
    payload: UpdateRolesRequest,
    request: Request,
    admin: str = Depends(get_current_admin),
) -> Dict[str, Any]:
    try:
        _, org_name = get_org_credentials(org_id)
        res = await update_user_roles(org_id, user_id, payload.role_definition_ids, payload.original_role_ids)
    except DirectoryConflict as exc:
        raise HTTPException(409, str(exc)) from exc
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))
    except GraphAPIError as exc:
        raise graph_error(exc, 400) from exc

    record_audit(
        "user",
        "变更用户目录角色",
        actor=admin,
        org_id=org_id,
        org_name=org_name,
        target=user_id,
        detail=f"+{len(res['added'])} / -{len(res['removed'])}",
        ip_address=get_client_ip(request),
    )
    return res


@router.post("/users/{user_id}/revoke-sessions")
async def revoke_sessions(
    org_id: str,
    user_id: str,
    request: Request,
    admin: str = Depends(get_current_admin),
) -> Dict[str, Any]:
    try:
        _, org_name = get_org_credentials(org_id)
        res = await revoke_user_sessions(org_id, user_id)
    except ValueError as exc:
        raise HTTPException(status_code=404, detail=str(exc))
    except GraphAPIError as exc:
        raise graph_error(exc, 400) from exc

    record_audit(
        "user",
        "撤销用户登录会话",
        actor=admin,
        org_id=org_id,
        org_name=org_name,
        target=user_id,
        ip_address=get_client_ip(request),
    )
    return res


@router.delete("/users/{user_id}")
async def remove_user(
    org_id: str,
    user_id: str,
    request: Request,
    admin: str = Depends(get_current_admin),
) -> Dict[str, Any]:
    try:
        _, org_name = get_org_credentials(org_id)
        res = await delete_user(org_id, user_id)
    except ValueError as exc:
        raise HTTPException(status_code=404, detail=str(exc))
    except GraphAPIError as exc:
        raise graph_error(exc, 400) from exc

    record_audit(
        "user",
        "删除用户（移入回收站）",
        actor=admin,
        org_id=org_id,
        org_name=org_name,
        target=user_id,
        ip_address=get_client_ip(request),
    )
    return res


# ---------------------------------------------------------------------------
# Recycle Bin (Deleted Users)
# ---------------------------------------------------------------------------

@router.get("/deleted-users")
async def get_deleted_users(
    org_id: str,
    refresh: bool = False,
    admin: str = Depends(get_current_admin),
) -> List[Dict[str, Any]]:
    try:
        return await list_deleted_users(org_id, force_refresh=refresh)
    except ValueError as exc:
        raise HTTPException(status_code=404, detail=str(exc))
    except GraphAPIError as exc:
        raise graph_error(exc, 502) from exc


@router.post("/deleted-users/{user_id}/restore")
async def restore_user(
    org_id: str,
    user_id: str,
    request: Request,
    admin: str = Depends(get_current_admin),
) -> Dict[str, Any]:
    try:
        _, org_name = get_org_credentials(org_id)
        res = await restore_deleted_user(org_id, user_id)
    except ValueError as exc:
        raise HTTPException(status_code=404, detail=str(exc))
    except GraphAPIError as exc:
        raise graph_error(exc, 400) from exc

    record_audit(
        "recycle_bin",
        "恢复已删除用户",
        actor=admin,
        org_id=org_id,
        org_name=org_name,
        target=user_id,
        ip_address=get_client_ip(request),
    )
    return res


@router.delete("/deleted-users/{user_id}")
async def purge_user(
    org_id: str,
    user_id: str,
    request: Request,
    admin: str = Depends(get_current_admin),
) -> Dict[str, Any]:
    try:
        _, org_name = get_org_credentials(org_id)
        res = await permanent_delete_user(org_id, user_id)
    except ValueError as exc:
        raise HTTPException(status_code=404, detail=str(exc))
    except GraphAPIError as exc:
        raise graph_error(exc, 400) from exc

    record_audit(
        "recycle_bin",
        "彻底清除已删除用户",
        actor=admin,
        org_id=org_id,
        org_name=org_name,
        target=user_id,
        ip_address=get_client_ip(request),
    )
    return res


@router.post("/deleted-users/batch")
async def batch_deleted(
    org_id: str,
    payload: DeletedBatchRequest,
    request: Request,
    admin: str = Depends(get_current_admin),
) -> Dict[str, Any]:
    try:
        _, org_name = get_org_credentials(org_id)
        res = await batch_deleted_users_action(org_id, payload.user_ids, payload.action)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))
    except GraphAPIError as exc:
        raise graph_error(exc, 400) from exc

    record_audit(
        "recycle_bin",
        f"回收站批量操作: {payload.action}",
        status="success" if res["fail"] == 0 else "warning",
        actor=admin,
        org_id=org_id,
        org_name=org_name,
        detail=f"共 {res['total']} 个，成功 {res['success']}，失败 {res['fail']}",
        ip_address=get_client_ip(request),
    )
    return res
