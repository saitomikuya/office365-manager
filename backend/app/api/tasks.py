import json
import hashlib
import secrets
import time
import asyncio
import re
from typing import Any, Dict, List, Optional

from fastapi import APIRouter, Depends, File, Form, HTTPException, Query, Request, UploadFile
from fastapi.responses import Response
from pydantic import BaseModel
from sqlalchemy import func, desc, or_, select
from sqlalchemy.orm import Session

from app.core.security import claim_operation, verify_password, check_password_complexity, login_rate_limiter, build_content_disposition, cipher, get_client_ip, get_current_admin
from app.db.database import get_db
from app.db.models import AdminUser, BatchTask, BatchTaskItem, to_utc_iso, utcnow
from app.services.audit_service import record_audit
from app.services.graph_client import GraphAPIError
from app.services.task_engine import (
    valid_upn,
    create_batch_task,
    csv_create_template,
    export_task_results,
    get_task_failure_summary,
    parse_upn_list,
    preview_create_csv,
    read_task_log_tail,
    serialize_task,
    serialize_tasks,
    uncertain_item,
    task_engine,
)
from app.services.user_service import list_normal_users_for_delete
from app.services.cache import TTLCache
from app.services.org_service import get_org_domains
from app.db.database import db_session

previews = TTLCache(max_entries=128)
submissions = TTLCache(max_entries=1000)

router = APIRouter(prefix="/api/tasks", tags=["批量任务"])


class CreateTaskRequest(BaseModel):
    name: str
    org_id: str
    task_type: str
    concurrency: int = 8
    config: Dict[str, Any] = {}
    upn_text: Optional[str] = None
    csv_rows: Optional[List[Dict[str, Any]]] = None
    auto_start: bool = False
    review_token: Optional[str] = None
    request_id: Optional[str] = None


class UpdateTaskRequest(BaseModel):
    name: Optional[str] = None
    concurrency: Optional[int] = None
    config: Optional[Dict[str, Any]] = None


class PreviewDeleteRequest(BaseModel):
    org_id: str
    exclude_upns: List[str] = []
    upn_text: Optional[str] = None


@router.get("")
def list_tasks(
    org_id: Optional[str] = None,
    status: Optional[str] = None,
    task_type: Optional[str] = None,
    search: Optional[str] = None,
    limit: int = Query(100, ge=1, le=500),
    page: Optional[int] = Query(None, ge=1),
    admin: str = Depends(get_current_admin),
    db: Session = Depends(get_db),
) -> Any:
    stmt = select(BatchTask)
    if org_id:
        stmt = stmt.where(BatchTask.org_id == org_id)
    if status == "review":
        stmt = stmt.where(BatchTask.id.in_(select(BatchTaskItem.task_id).where(
            BatchTaskItem.status == "failed", uncertain_item())))
    elif status:
        stmt = stmt.where(BatchTask.status == status)
    if task_type:
        stmt = stmt.where(BatchTask.task_type == task_type)
    if search and search.strip():
        pattern = f"%{search.strip()}%"
        stmt = stmt.where(
            or_(BatchTask.name.ilike(pattern), BatchTask.org_name_snapshot.ilike(pattern))
        )
    if page:
        count = db.scalar(select(func.count()).select_from(stmt.subquery())) or 0
        tasks = db.scalars(stmt.order_by(desc(BatchTask.id)).offset((page-1)*limit).limit(limit)).all()
        return {"items": serialize_tasks(db, tasks), "total":count, "page":page,
                "total_pages":max(1,(count+limit-1)//limit), "page_size":limit}
    tasks = db.scalars(stmt.order_by(desc(BatchTask.created_at)).limit(limit)).all()
    return serialize_tasks(db, tasks)


@router.get("/csv-template")
def get_csv_template(admin: str = Depends(get_current_admin)) -> Response:
    return Response(
        content=("\ufeff" + csv_create_template()).encode("utf-8"),
        media_type="text/csv; charset=utf-8",
        headers={"Content-Disposition": "attachment; filename=batch_create_template.csv"},
    )


MAX_UPLOAD_BYTES = 10 * 1024 * 1024


@router.post("/preview-csv")
async def preview_csv(
    file: UploadFile = File(...),
    default_domain: str = Form(""),
    default_sku_ids: str = Form(""),
    admin: str = Depends(get_current_admin),
) -> Dict[str, Any]:
    raw = await file.read(MAX_UPLOAD_BYTES + 1)
    if len(raw) > MAX_UPLOAD_BYTES:
        raise HTTPException(status_code=413, detail="上传文件大小不能超过 10 MB")
    sku_list = [s.strip() for s in default_sku_ids.split(",") if s.strip()]
    try:
        return await asyncio.to_thread(preview_create_csv, raw, default_domain, sku_list)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))


@router.post("/preview-delete")
async def preview_delete(
    payload: PreviewDeleteRequest,
    admin: str = Depends(get_current_admin),
) -> Dict[str, Any]:
    for index, upn in enumerate(payload.exclude_upns, start=1):
        if not valid_upn(upn.strip()):
            raise HTTPException(400, f"白名单第 {index} 行格式不正确，请填写完整的登录名")
    try:
        users = await list_normal_users_for_delete(payload.org_id, exclude_upns=payload.exclude_upns)
    except ValueError as exc:
        raise HTTPException(status_code=404, detail=str(exc))
    except GraphAPIError as exc:
        raise HTTPException(status_code=502, detail=exc.message)

    wanted = None
    if payload.upn_text is not None:
        try:
            wanted = sorted(u.lower() for u in parse_upn_list(payload.upn_text))
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc))
        wanted_set = set(wanted)
        users = [u for u in users if u["user_principal_name"].lower() in wanted_set]
        if len(users) != len(wanted):
            raise HTTPException(409, "名单包含管理员、白名单或未找到的账号，请修正后重新预览")
    if not users:
        raise HTTPException(409, "没有可删除的普通用户")
    if len(users) > 5000:
        raise HTTPException(400, "超过 5000 人，请按指定账号分批处理")
    token = secrets.token_urlsafe(24)
    previews.set(token, (admin, payload.org_id, sorted(payload.exclude_upns), wanted, users), 600)
    return {"count": len(users), "sample": users, "review_token": token}


@router.post("")
async def create_task(
    payload: CreateTaskRequest,
    request: Request,
    admin: str = Depends(get_current_admin),
    db: Session = Depends(get_db),
) -> Dict[str, Any]:
    prebuilt_items: List[Dict[str, Any]] = []
    config = {k: v for k,v in payload.config.items() if not k.startswith("_") and not k.endswith("_enc")}
    submission_key: Optional[str] = None
    if payload.request_id:
        submission_key = admin + ":" + payload.request_id
        if submissions.get(submission_key):
            raise HTTPException(409, "该提交已收到，请查看任务列表")
        submissions.set(submission_key, True, 300)

    def _clear_submission_key() -> None:
        if submission_key:
            submissions.delete(submission_key)

    try:
        if payload.task_type == "batch_delete":
            snap = previews.get(payload.review_token or "")
            try:
                wanted = None if config.get("delete_all_normal") else sorted(u.lower() for u in parse_upn_list(payload.upn_text or ""))
            except ValueError as exc:
                raise HTTPException(400, str(exc))
            if not snap or snap[:4] != (admin, payload.org_id, sorted(config.get("exclude_upns") or []), wanted):
                raise HTTPException(409, "请重新预览和确认本组织的删除名单")
            previews.delete(payload.review_token)
            prebuilt_items = [{"target_upn":u["user_principal_name"], "display_name":u["display_name"],
                               "extra":{"user_id":u["id"]}} for u in snap[4]]
            config["preview_count"] = len(prebuilt_items)
            config["_reviewed_at"] = int(time.time())
        if payload.task_type in ("batch_create_csv","batch_create_rule"):
            try:
                domains = {d["id"].lower() for d in (await get_org_domains(payload.org_id))["domains"] if d["is_verified"]}
            except (GraphAPIError, ValueError) as exc:
                raise HTTPException(409, "当前组织域名未核实，请重新加载") from exc
            if payload.task_type == "batch_create_rule" and str(config.get("domain") or "").lower() not in domains:
                raise HTTPException(400, "请选择当前组织已验证的域名")
    except BaseException:
        _clear_submission_key()
        raise

    try:
        if payload.task_type == "batch_create_csv":
            if not payload.csv_rows:
                raise HTTPException(status_code=400, detail="请先上传并预览 CSV 数据")
            seen = set()
            for r in payload.csv_rows:
                if not r.get("valid", True):
                    continue
                upn = (r.get("upn") or "").strip()
                if not valid_upn(upn) or upn.lower() in seen or upn.split("@")[-1].lower() not in domains:
                    raise HTTPException(400, "CSV 存在无效、重复或非本组织的登录名，请重新预览")
                seen.add(upn.lower())
                if r.get("password") and not check_password_complexity(r["password"])[0]:
                    raise HTTPException(400, "CSV 中有密码不符合规则")
                if r.get("usage_location") and not re.fullmatch("[A-Za-z]{2}", r["usage_location"]):
                    raise HTTPException(400, "地区代码应为两位字母")
                prebuilt_items.append(
                    {
                        "target_upn": upn,
                        "display_name": r.get("display_name") or upn.split("@")[0],
                        "given_name": r.get("given_name") or None,
                        "surname": r.get("surname") or None,
                        "password": r.get("password") or None,
                        "extra": {
                            "sku_ids": r.get("sku_ids") or [],
                            "usage_location": r.get("usage_location") or "",
                        },
                    }
                )

        elif payload.task_type in ("batch_reset_password", "batch_license", "batch_status"):
            try:
                upns = parse_upn_list(payload.upn_text or "")
            except ValueError as exc:
                raise HTTPException(400, str(exc))
            prebuilt_items = [{"target_upn": u} for u in upns]

        def persist_task() -> int:
            with db_session() as session:
                if submission_key:
                    # Persist the logical request ID in the same transaction as the task.
                    claim_operation(session, "task", hashlib.sha256(submission_key.encode()).hexdigest())
                return create_batch_task(
                    session,
                    org_id=payload.org_id,
                    name=payload.name,
                    task_type=payload.task_type,
                    config=config,
                    concurrency=payload.concurrency,
                    prebuilt_items=prebuilt_items or None,
                ).id

        try:
            task_id = await asyncio.to_thread(persist_task)
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc))
    except BaseException:
        _clear_submission_key()
        raise
    task = db.get(BatchTask, task_id)
    if not task:
        raise HTTPException(409, "任务已移除，请刷新列表")

    record_audit(
        "task",
        "创建批量任务",
        actor=admin,
        org_id=task.org_id,
        org_name=task.org_name_snapshot,
        target=f"#{task.id} {task.name}",
        detail=f"type={task.task_type}, total={task.total_count}, auto_start={payload.auto_start}",
        ip_address=get_client_ip(request),
        db=db,
    )
    if payload.auto_start:
        try:
            await task_engine.start_or_resume(task.id)
            db.expire_all()
            refreshed = db.get(BatchTask, task.id)
            if refreshed:
                return serialize_task(refreshed)
        except ValueError as exc:
            db.refresh(task)
            task.last_error = str(exc)
            db.commit()
            return serialize_task(task)
    return serialize_task(task)


@router.get("/{task_id}")
def get_task_detail(
    task_id: int,
    log_limit: int = Query(120, ge=20, le=500),
    item_limit: int = Query(100, ge=10, le=500),
    failed_only: bool = False,
    item_status: Optional[str] = Query(None),
    admin: str = Depends(get_current_admin),
    db: Session = Depends(get_db),
) -> Dict[str, Any]:
    task = db.get(BatchTask, task_id)
    if not task:
        raise HTTPException(status_code=404, detail="任务不存在")

    data = serialize_tasks(db, [task])[0]
    data["failures"] = get_task_failure_summary(db, task_id)
    logs, truncated = read_task_log_tail(task.task_dir, limit=log_limit)
    data["logs"] = logs
    data["log_truncated"] = truncated

    if item_status == "review":
        status_filter = (BatchTaskItem.status == "failed") & uncertain_item()
    elif item_status == "retryable":
        status_filter = (BatchTaskItem.status == "failed") & ~uncertain_item()
    elif failed_only or item_status == "failed":
        status_filter = BatchTaskItem.status == "failed"
    elif item_status == "success":
        status_filter = BatchTaskItem.status == "success"
    else:
        status_filter = BatchTaskItem.status.in_(["success", "failed"])

    # Recent successful/processed items preview
    items = list(
        db.scalars(
            select(BatchTaskItem)
            .where(BatchTaskItem.task_id == task_id, status_filter)
            .order_by(desc(BatchTaskItem.processed_at), desc(BatchTaskItem.id))
            .limit(item_limit)
        ).all()
    )
    preview_items: List[Dict[str, Any]] = []
    for it in items:
        preview_items.append(
            {
                "id": it.id,
                "seq": it.seq,
                "target_upn": it.target_upn,
                "display_name": it.display_name,
                "password": None,
                "status": it.status,
                "pending_review": bool(json.loads(it.extra_json or "{}").get("uncertain")),
                "message": it.message,
                "processed_at": to_utc_iso(it.processed_at),
            }
        )
    data["recent_items"] = preview_items
    return data


@router.get("/{task_id}/deletion-targets")
def deletion_targets(task_id: int, retry: bool = False, admin: str = Depends(get_current_admin),
                     db: Session = Depends(get_db)) -> List[str]:
    task = db.get(BatchTask, task_id)
    if not task or task.task_type != "batch_delete":
        raise HTTPException(404, "删除任务不存在")
    return list(db.scalars(select(BatchTaskItem.target_upn).where(
        BatchTaskItem.task_id == task_id,
        BatchTaskItem.status == ("failed" if retry else "pending"),
        ~uncertain_item() if retry else True,
    ).order_by(BatchTaskItem.seq)))


@router.put("/{task_id}")
def edit_task(
    task_id: int,
    payload: UpdateTaskRequest,
    admin: str = Depends(get_current_admin),
    db: Session = Depends(get_db),
) -> Dict[str, Any]:
    task = db.get(BatchTask, task_id)
    if not task:
        raise HTTPException(status_code=404, detail="任务不存在")
    if task.status != "pending":
        raise HTTPException(status_code=400, detail="仅未启动状态的任务可编辑")

    if payload.name is not None and payload.name.strip():
        task.name = payload.name.strip()
    if payload.concurrency is not None:
        task.concurrency = max(1, min(int(payload.concurrency), 20))
    if payload.config is not None:
        if task.task_type == "batch_delete" or any(k.startswith("_") or k.endswith("_enc") for k in payload.config):
            raise HTTPException(400, "删除范围与内部字段不可编辑，请重新预览")
        if task.task_type == "batch_status" and any(
            key in payload.config and not isinstance(payload.config[key], bool)
            for key in ("account_enabled", "revoke_sessions")
        ):
            raise HTTPException(400, "请明确选择启用或禁用")
        current_cfg = json.loads(task.config_json or "{}")
        merged = dict(current_cfg)
        for k, v in payload.config.items():
            if k == "custom_password" and v:
                clean_pw = str(v).strip()
                if not check_password_complexity(clean_pw)[0]:
                    raise HTTPException(400, "新密码不符合复杂度要求")
                merged["custom_password_enc"] = cipher.encrypt(clean_pw)
            elif k != "custom_password":
                merged[k] = v
        if task.task_type in ("batch_create_rule", "batch_reset_password"):
            if merged.get("password_rule") == "random":
                merged.pop("custom_password_enc", None)
            elif merged.get("password_rule") == "same" and not merged.get("custom_password_enc"):
                raise HTTPException(400, "选择统一密码时请填写符合复杂度的新密码")
        if task.task_type == "batch_create_rule":
            if merged.get("domain") != current_cfg.get("domain"):
                raise HTTPException(400, "修改域名请重新建任务")
            if not str(merged.get("total_count")).isdigit() or not 1 <= int(merged["total_count"]) <= 5000:
                raise HTTPException(400, "数量必须在 1 至 5000 之间")
            if merged.get("prefix_type") == "custom" and merged.get("suffix_type") == "none" and int(merged["total_count"]) > 1:
                raise HTTPException(400, "多个账号使用相同前缀时，请添加后缀")
            task.total_count = int(merged["total_count"])
        if task.task_type == "batch_status" and not isinstance(merged.get("account_enabled"), bool):
            raise HTTPException(400, "请明确选择启用或禁用")
        if task.task_type == "batch_license":
            add_s = [s for s in (merged.get("add_sku_ids") or []) if s]
            rem_s = [s for s in (merged.get("remove_sku_ids") or []) if s]
            if not add_s and not rem_s:
                raise HTTPException(400, "请至少选择一个要添加或移除的许可证")
        if set(merged.get("add_sku_ids", [])) & set(merged.get("remove_sku_ids", [])):
            raise HTTPException(400, "同一许可不可同时分配与回收")
        task.config_json = json.dumps(merged, ensure_ascii=False)
    task.updated_at = utcnow()
    db.commit()
    db.refresh(task)
    return serialize_task(task)


@router.post("/{task_id}/start")
async def start_task(task_id: int, request: Request, admin: str = Depends(get_current_admin)) -> Dict[str, Any]:
    try:
        await task_engine.start_or_resume(task_id)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))
    record_audit("task", "启动批量任务", actor=admin, target=f"#{task_id}", ip_address=get_client_ip(request))
    return {"ok": True}


@router.post("/{task_id}/pause")
async def pause_task(task_id: int, request: Request, admin: str = Depends(get_current_admin)) -> Dict[str, Any]:
    try:
        await task_engine.pause(task_id)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))
    record_audit("task", "暂停批量任务", actor=admin, target=f"#{task_id}", ip_address=get_client_ip(request))
    return {"ok": True}


@router.post("/{task_id}/resume")
async def resume_task(task_id: int, request: Request, admin: str = Depends(get_current_admin)) -> Dict[str, Any]:
    try:
        await task_engine.start_or_resume(task_id)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))
    record_audit("task", "继续批量任务", actor=admin, target=f"#{task_id}", ip_address=get_client_ip(request))
    return {"ok": True}


@router.post("/{task_id}/cancel")
async def cancel_task(task_id: int, request: Request, admin: str = Depends(get_current_admin)) -> Dict[str, Any]:
    try:
        await task_engine.cancel(task_id)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))
    record_audit("task", "终止批量任务", actor=admin, target=f"#{task_id}", ip_address=get_client_ip(request))
    return {"ok": True}


@router.post("/{task_id}/retry-failed")
async def retry_failed_task(task_id: int, request: Request, admin: str = Depends(get_current_admin)) -> Dict[str, Any]:
    try:
        count = await task_engine.retry_failed_items(task_id)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))
    record_audit(
        "task",
        "重试失败任务项",
        actor=admin,
        target=f"#{task_id}",
        detail=f"重置失败项 {count} 条并启动重试",
        ip_address=get_client_ip(request),
    )
    return {"ok": True, "retried": count}


@router.delete("/{task_id}")
async def delete_task(task_id: int, request: Request, admin: str = Depends(get_current_admin)) -> Dict[str, Any]:
    try:
        await task_engine.delete_task_artifacts(task_id)
    except ValueError as exc:
        raise HTTPException(status_code=404, detail=str(exc))
    record_audit("task", "删除批量任务", actor=admin, target=f"#{task_id}", ip_address=get_client_ip(request))
    return {"ok": True}


@router.get("/{task_id}/export")
def export_task(
    task_id: int,
    fmt: str = Query("txt"),
    separator: str = Query(" ---- "),
    admin: str = Depends(get_current_admin),
    db: Session = Depends(get_db),
) -> Response:
    try:
        content, media_type, filename = export_task_results(db, task_id, fmt=fmt, separator=separator)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))
    return Response(
        content=content,
        media_type=media_type,
        headers={"Content-Disposition": build_content_disposition(filename)},
    )


class CredentialRequest(BaseModel):
    password: str
    fmt: str = "txt"
    separator: str = " ---- "


@router.post("/{task_id}/credentials")
def get_credentials(task_id: int, payload: CredentialRequest, request: Request,
                    admin: str = Depends(get_current_admin), db: Session = Depends(get_db)):
    ip = "credentials:" + get_client_ip(request)
    login_rate_limiter.check(ip)
    account = db.scalar(select(AdminUser).where(AdminUser.username == admin))
    if not account or not verify_password(payload.password, account.password_hash):
        login_rate_limiter.record_failure(ip)
        record_audit("task","领取账密验证失败",status="failed",actor=admin,target=f"#{task_id}",db=db)
        raise HTTPException(400, "管理员密码不正确")
    login_rate_limiter.reset(ip)
    task = db.get(BatchTask, task_id)
    if not task or task.task_type not in ("batch_create_rule","batch_create_csv","batch_reset_password"):
        raise HTTPException(400, "该任务没有可领取的凭据")
    try:
        content, media_type, filename = export_task_results(db, task_id, payload.fmt, payload.separator, sensitive=True)
    except ValueError as exc:
        raise HTTPException(400, str(exc))
    record_audit("task","领取任务账密",actor=admin,org_id=task.org_id,org_name=task.org_name_snapshot,
                 target=f"#{task_id}",detail=f"格式 {payload.fmt}，已处理 {task.processed_count}",db=db)
    return Response(content, media_type=media_type, headers={"Content-Disposition":build_content_disposition(filename)})
