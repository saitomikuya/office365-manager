import asyncio
from typing import Any, Dict, List, Optional

from fastapi import APIRouter, Depends, File, HTTPException, Request, UploadFile
from fastapi.responses import Response
from pydantic import BaseModel
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.core.security import get_client_ip, get_current_admin, login_rate_limiter, verify_password
from app.db.database import get_db
from app.db.models import AdminUser, Organization
from app.services.audit_service import record_audit
from app.services.graph_client import GraphAPIError
from app.services.org_service import (
    DuplicateTenantWarningError,
    check_all_organizations_permissions,
    check_organization_permissions,
    create_organization,
    delete_organization,
    export_inventory,
    export_orgs_csv,
    export_orgs_json,
    get_org_domains,
    get_org_skus,
    get_tenant_summary,
    import_orgs_file,
    org_csv_template,
    serialize_org,
    test_all_organizations,
    test_credentials,
    test_organization,
    update_organization,
)
from app.services.org_service import get_org_credentials
from app.services.user_service import list_activated_roles, list_directory_roles

router = APIRouter(prefix="/api/orgs", tags=["组织管理"])


class OrgCreateRequest(BaseModel):
    name: str
    cloud_env: str = "global"
    tenant_id: str
    client_id: str
    client_secret: str
    notes: str = ""
    allow_duplicate_tenant: bool = False


class OrgUpdateRequest(BaseModel):
    name: Optional[str] = None
    cloud_env: Optional[str] = None
    tenant_id: Optional[str] = None
    client_id: Optional[str] = None
    client_secret: Optional[str] = None
    notes: Optional[str] = None
    allow_duplicate_tenant: bool = False


class TestCredentialsRequest(BaseModel):
    cloud_env: str = "global"
    tenant_id: str
    client_id: str
    client_secret: Optional[str] = None
    org_id: Optional[str] = None


@router.get("")
def list_orgs(admin: str = Depends(get_current_admin), db: Session = Depends(get_db)) -> List[Dict[str, Any]]:
    orgs = db.scalars(select(Organization).order_by(Organization.name.asc())).all()
    return [serialize_org(o) for o in orgs]


@router.post("")
def create_org(
    payload: OrgCreateRequest,
    request: Request,
    admin: str = Depends(get_current_admin),
    db: Session = Depends(get_db),
) -> Dict[str, Any]:
    try:
        org = create_organization(
            db,
            name=payload.name,
            cloud_env=payload.cloud_env,
            tenant_id=payload.tenant_id,
            client_id=payload.client_id,
            client_secret=payload.client_secret,
            notes=payload.notes,
            allow_duplicate_tenant=payload.allow_duplicate_tenant,
        )
    except DuplicateTenantWarningError as exc:
        raise HTTPException(status_code=409, detail=str(exc))
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))

    record_audit(
        "organization",
        "新增组织",
        actor=admin,
        org_id=org.id,
        org_name=org.name,
        detail=f"cloud_env={org.cloud_env}",
        ip_address=get_client_ip(request),
        db=db,
    )
    return serialize_org(org)


@router.get("/template")
def download_template(admin: str = Depends(get_current_admin)) -> Response:
    return Response(
        content=org_csv_template().encode("utf-8"),
        media_type="text/csv; charset=utf-8",
        headers={"Content-Disposition": "attachment; filename=organizations_template.csv"},
    )


@router.get("/export")
def export_orgs(
    request: Request,
    fmt: str = "csv",
    admin: str = Depends(get_current_admin),
    db: Session = Depends(get_db),
) -> Response:
    fmt_clean = (fmt or "csv").strip().lower()
    if fmt_clean not in ("csv", "json"):
        raise HTTPException(status_code=400, detail="导出格式仅支持 csv 或 json")
    record_audit("organization", "导出组织清单", actor=admin,
                 detail="不含密钥", ip_address=get_client_ip(request), db=db)
    return Response(content=export_inventory(db, fmt_clean).encode("utf-8"),
                    media_type="application/json" if fmt_clean == "json" else "text/csv",
                    headers={"Content-Disposition": f"attachment; filename=organizations.{fmt_clean}"})


class BackupRequest(BaseModel):
    password: str
    fmt: str = "json"
    count: int


@router.post("/backup")
def backup_orgs(payload: BackupRequest, request: Request, admin: str = Depends(get_current_admin),
                db: Session = Depends(get_db)) -> Response:
    fmt_clean = payload.fmt.lower()
    if fmt_clean not in ("json", "csv"):
        raise HTTPException(400, "请选择 CSV 或 JSON")
    ip = get_client_ip(request)
    scope = "credentials:" + ip
    login_rate_limiter.check(scope)
    account = db.scalar(select(AdminUser).where(AdminUser.username == admin))
    if not account or not verify_password(payload.password, account.password_hash):
        login_rate_limiter.record_failure(scope)
        record_audit("organization", "迁移备份验证失败", actor=admin, status="failed", ip_address=ip, db=db)
        raise HTTPException(400, "管理员密码错误，未下载备份")
    login_rate_limiter.reset(scope)
    # Keep count and encrypted rows in one SQLite snapshot.
    connection = db.connection()
    if not connection.connection.driver_connection.in_transaction:
        connection.exec_driver_sql("BEGIN")
    count = db.scalar(select(func.count(Organization.id))) or 0
    if payload.count != count:
        raise HTTPException(409, "组织数量已变化，请刷新后重新确认")
    content = export_orgs_json(db) if fmt_clean == "json" else export_orgs_csv(db)
    db.commit()
    record_audit(
        "organization",
        "导出组织迁移备份",
        actor=admin,
        detail=f"格式 {fmt_clean.upper()}，共 {count} 个组织",
        ip_address=get_client_ip(request),
        db=db,
    )
    if fmt_clean == "json":
        return Response(
            content=content.encode("utf-8"),
            media_type="application/json; charset=utf-8",
            headers={"Content-Disposition": "attachment; filename=organizations_backup.json"},
        )
    return Response(
        content=content.encode("utf-8"),
        media_type="text/csv; charset=utf-8",
        headers={"Content-Disposition": "attachment; filename=organizations_backup.csv"},
    )


MAX_UPLOAD_BYTES = 10 * 1024 * 1024


@router.post("/import")
def import_orgs(
    request: Request,
    preview: bool = False,
    file: UploadFile = File(...),
    admin: str = Depends(get_current_admin),
    db: Session = Depends(get_db),
) -> Dict[str, Any]:
    raw = file.file.read(MAX_UPLOAD_BYTES + 1)
    if len(raw) > MAX_UPLOAD_BYTES:
        raise HTTPException(status_code=413, detail="上传文件大小不能超过 10 MB")
    try:
        result = import_orgs_file(db, raw, file.filename or "", preview)
        if preview:
            return result
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))
    record_audit(
        "organization",
        "批量导入组织 (CSV/JSON)",
        actor=admin,
        detail=f"成功 {result['added']} 个，错误 {len(result['errors'])} 条",
        ip_address=get_client_ip(request),
        db=db,
    )
    return result


@router.post("/test-credentials")
async def test_org_credentials(
    payload: TestCredentialsRequest,
    admin: str = Depends(get_current_admin),
) -> Dict[str, Any]:
    try:
        return await test_credentials(
            cloud_env=payload.cloud_env,
            tenant_id=payload.tenant_id,
            client_id=payload.client_id,
            client_secret=payload.client_secret,
            org_id=payload.org_id,
        )
    except LookupError as exc:
        raise HTTPException(status_code=404, detail=str(exc))
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))


@router.post("/test-all")
async def test_all(request: Request, admin: str = Depends(get_current_admin)) -> Dict[str, Any]:
    res = await test_all_organizations()
    record_audit(
        "organization",
        "批量检测全部组织 API",
        actor=admin,
        detail=f"共 {res['total']} 个，可用 {res['ok']}，异常 {res['error']}",
        ip_address=get_client_ip(request),
    )
    return res


@router.post("/check-permissions-all")
async def check_permissions_all(request: Request, admin: str = Depends(get_current_admin)) -> Dict[str, Any]:
    res = await check_all_organizations_permissions()
    record_audit(
        "organization",
        "批量检测组织连接与权限",
        status="success" if res["error"] == 0 and res["partial"] == 0 else "warning",
        actor=admin,
        detail=f"共 {res['total']} 个，完整 {res['full']}，缺权 {res['partial']}，异常 {res['error']}",
        ip_address=get_client_ip(request),
    )
    return res


@router.put("/{org_id}")
def edit_org(
    org_id: str,
    payload: OrgUpdateRequest,
    request: Request,
    admin: str = Depends(get_current_admin),
    db: Session = Depends(get_db),
) -> Dict[str, Any]:
    try:
        org = update_organization(
            db,
            org_id,
            name=payload.name,
            cloud_env=payload.cloud_env,
            tenant_id=payload.tenant_id,
            client_id=payload.client_id,
            client_secret=payload.client_secret,
            notes=payload.notes,
            allow_duplicate_tenant=payload.allow_duplicate_tenant,
        )
    except DuplicateTenantWarningError as exc:
        raise HTTPException(status_code=409, detail=str(exc))
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))

    record_audit(
        "organization",
        "更新组织配置",
        actor=admin,
        org_id=org.id,
        org_name=org.name,
        ip_address=get_client_ip(request),
        db=db,
    )
    return serialize_org(org)


@router.delete("/{org_id}")
def remove_org(
    org_id: str,
    request: Request,
    admin: str = Depends(get_current_admin),
    db: Session = Depends(get_db),
) -> Dict[str, Any]:
    try:
        name = delete_organization(db, org_id)
    except ValueError as exc:
        raise HTTPException(409, str(exc))
    if not name:
        raise HTTPException(status_code=404, detail="组织不存在")
    record_audit(
        "organization",
        "删除组织",
        actor=admin,
        org_id=org_id,
        org_name=name,
        ip_address=get_client_ip(request),
        db=db,
    )
    return {"ok": True}


@router.post("/{org_id}/test")
async def test_one(org_id: str, request: Request, admin: str = Depends(get_current_admin)) -> Dict[str, Any]:
    try:
        res = await test_organization(org_id)
    except ValueError as exc:
        raise HTTPException(status_code=404, detail=str(exc))
    record_audit(
        "organization",
        "检测组织 API 连通性",
        status="success" if res["api_status"] == "ok" else "failed",
        actor=admin,
        org_id=org_id,
        org_name=res["name"],
        detail=res.get("api_last_error") or f"延迟 {res.get('api_latency_ms')} ms",
        ip_address=get_client_ip(request),
    )
    return res


@router.post("/{org_id}/check-permissions")
async def check_one_permissions(org_id: str, request: Request, admin: str = Depends(get_current_admin)) -> Dict[str, Any]:
    try:
        res = await check_organization_permissions(org_id)
    except ValueError as exc:
        raise HTTPException(status_code=404, detail=str(exc))
    detail = res.get("error") or (
        "授权完整"
        if res["fully_authorized"]
        else f"缺失必填项: {', '.join(res['missing_required']) or '角色未核实'}"
    )
    record_audit(
        "organization",
        "检测组织授权权限",
        status="success" if res["fully_authorized"] else ("failed" if not res["ok"] else "warning"),
        actor=admin,
        org_id=org_id,
        org_name=res["org_name"],
        detail=detail,
        ip_address=get_client_ip(request),
    )
    return res


@router.get("/{org_id}/meta")
async def org_meta(
    org_id: str,
    refresh: bool = False,
    admin: str = Depends(get_current_admin),
) -> Dict[str, Any]:
    try:
        get_org_credentials(org_id)
    except ValueError as exc:
        raise HTTPException(status_code=404, detail=str(exc))

    async def _run(coro):
        try:
            return await coro, None
        except GraphAPIError as exc:
            return None, exc.message
        except Exception as exc:
            return None, str(exc)

    (dom_res, dom_err), (sku_res, sku_err), (role_res, role_err) = await asyncio.gather(
        _run(get_org_domains(org_id, force_refresh=refresh)),
        _run(get_org_skus(org_id, force_refresh=refresh)),
        _run(list_activated_roles(org_id, force_refresh=refresh)),
    )
    errors: Dict[str, str] = {}
    if dom_err:
        errors["domains"] = dom_err
    if sku_err:
        errors["skus"] = sku_err
    if role_err:
        errors["roles"] = role_err

    return {
        "domains": (dom_res or {}).get("domains", []),
        "default_domain": (dom_res or {}).get("default_domain"),
        "skus": sku_res or [],
        "roles": role_res or [],
        "errors": errors,
    }


@router.get("/{org_id}/summary")
async def org_summary(
    org_id: str,
    refresh: bool = False,
    admin: str = Depends(get_current_admin),
) -> Dict[str, Any]:
    try:
        return await get_tenant_summary(org_id, force_refresh=refresh)
    except ValueError as exc:
        raise HTTPException(status_code=404, detail=str(exc))
    except GraphAPIError as exc:
        raise HTTPException(status_code=502, detail=exc.message)


@router.get("/{org_id}/domains")
async def org_domains(
    org_id: str,
    refresh: bool = False,
    admin: str = Depends(get_current_admin),
) -> Dict[str, Any]:
    try:
        return await get_org_domains(org_id, force_refresh=refresh)
    except ValueError as exc:
        raise HTTPException(status_code=404, detail=str(exc))
    except GraphAPIError as exc:
        raise HTTPException(status_code=502, detail=exc.message)


@router.get("/{org_id}/skus")
async def org_skus(
    org_id: str,
    refresh: bool = False,
    admin: str = Depends(get_current_admin),
) -> List[Dict[str, Any]]:
    try:
        return await get_org_skus(org_id, force_refresh=refresh)
    except ValueError as exc:
        raise HTTPException(status_code=404, detail=str(exc))
    except GraphAPIError as exc:
        raise HTTPException(status_code=502, detail=exc.message)


@router.get("/{org_id}/roles")
async def org_roles(
    org_id: str,
    activated_only: bool = False,
    refresh: bool = False,
    admin: str = Depends(get_current_admin),
) -> List[Dict[str, Any]]:
    try:
        if activated_only:
            return await list_activated_roles(org_id, force_refresh=refresh)
        return await list_directory_roles(org_id, force_refresh=refresh)
    except ValueError as exc:
        raise HTTPException(status_code=404, detail=str(exc))
    except GraphAPIError as exc:
        raise HTTPException(status_code=502, detail=exc.message)
