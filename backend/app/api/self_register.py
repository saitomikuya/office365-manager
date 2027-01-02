from typing import Any, Dict, List, Optional

from fastapi import APIRouter, Depends, HTTPException, Query, Request
from fastapi.responses import Response
from pydantic import BaseModel
from sqlalchemy.orm import Session

from app.core.security import build_content_disposition, get_client_ip, get_current_admin
from app.db.database import get_db
from app.services.audit_service import record_audit
from app.services.graph_client import GraphAPIError
from app.services.registration_review import review
from app.services.self_register_service import (
    batch_generate_codes,
    check_prefix_availability,
    clone_campaign,
    create_campaign,
    create_shared_code,
    delete_campaign,
    delete_codes,
    export_codes,
    export_records_csv,
    get_campaign_detail,
    get_public_campaign_info,
    list_campaigns,
    list_codes,
    list_records,
    revoke_codes,
    submit_public_registration,
    update_campaign,
    update_code,
    validate_publication,
)

router = APIRouter(prefix="/api", tags=["自助注册"])


class CampaignPayload(BaseModel):
    expected_updated_at: Optional[str] = None
    name: Optional[str] = None
    slug: Optional[str] = None
    org_id: Optional[str] = None
    enabled: Optional[bool] = None
    allowed_domains: Optional[List[str]] = None
    default_domain: Optional[str] = None
    sku_ids: Optional[List[str]] = None
    check_license_quota: Optional[bool] = None
    usage_location: Optional[str] = None
    password_mode: Optional[str] = None
    force_change_password: Optional[bool] = None
    display_name_mode: Optional[str] = None
    prefix_min_len: Optional[int] = None
    prefix_max_len: Optional[int] = None
    reserved_prefixes: Optional[List[str]] = None
    max_registrations: Optional[int] = None
    starts_at: Optional[str] = None
    expires_at: Optional[str] = None
    turnstile_enabled: Optional[bool] = None
    public_title: Optional[str] = None
    public_description: Optional[str] = None
    success_message: Optional[str] = None


class SharedCodeRequest(BaseModel):
    code: str
    max_uses: Optional[int] = None
    expires_at: Optional[str] = None
    batch_note: str = ""


class UpdateCodeRequest(BaseModel):
    add_uses: Optional[int] = None
    max_uses: Optional[int] = None
    clear_max_uses: bool = False
    expires_at: Optional[str] = None
    clear_expires_at: bool = False
    batch_note: Optional[str] = None
    version: Optional[str] = None


class BatchGenerateCodesRequest(BaseModel):
    count: int = 10
    prefix: str = ""
    code_length: int = 10
    max_uses: int = 1
    expires_at: Optional[str] = None
    batch_note: str = ""


class CodeIdsRequest(BaseModel):
    code_ids: List[int]
    versions: Optional[Dict[int, str]] = None
    revoked: bool = True


class PublicCheckRequest(BaseModel):
    code: str
    prefix: str
    domain: str = ""


class PublicSubmitRequest(BaseModel):
    code: str
    prefix: str
    domain: str = ""
    display_name: Optional[str] = None
    password: Optional[str] = None
    turnstile_token: Optional[str] = None


# ---------------------------------------------------------------------------
# Admin Endpoints
# ---------------------------------------------------------------------------


@router.get("/self-register/campaigns")
def api_list_campaigns(
    admin: str = Depends(get_current_admin), db: Session = Depends(get_db)
) -> List[Dict[str, Any]]:
    return list_campaigns(db)


@router.post("/self-register/campaigns")
async def api_create_campaign(
    payload: CampaignPayload,
    request: Request,
    admin: str = Depends(get_current_admin),
    db: Session = Depends(get_db),
) -> Dict[str, Any]:
    try:
        data = payload.model_dump(exclude_unset=True)
        await validate_publication(db, data)
        created = create_campaign(db, data)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    record_audit(
        "self_register",
        "创建自助注册入口",
        actor=admin,
        org_id=created.get("org_id"),
        org_name=created.get("org_name"),
        target=f"/r/{created['slug']}",
        detail=f"名称: {created['name']}",
        ip_address=get_client_ip(request),
        db=db,
    )
    return created


@router.get("/self-register/campaigns/{campaign_id}")
def api_get_campaign(
    campaign_id: str,
    admin: str = Depends(get_current_admin),
    db: Session = Depends(get_db),
) -> Dict[str, Any]:
    try:
        return get_campaign_detail(db, campaign_id)
    except LookupError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc


@router.put("/self-register/campaigns/{campaign_id}")
async def api_update_campaign(
    campaign_id: str,
    payload: CampaignPayload,
    request: Request,
    admin: str = Depends(get_current_admin),
    db: Session = Depends(get_db),
) -> Dict[str, Any]:
    try:
        data = payload.model_dump(exclude_unset=True)
        await validate_publication(db, data, campaign_id)
        updated = update_campaign(db, campaign_id, data)
    except LookupError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    record_audit(
        "self_register",
        "更新自助注册入口",
        actor=admin,
        org_id=updated.get("org_id"),
        org_name=updated.get("org_name"),
        target=f"/r/{updated['slug']}",
        detail=f"名称: {updated['name']} | 启用: {updated['enabled']}",
        ip_address=get_client_ip(request),
        db=db,
    )
    return updated


@router.post("/self-register/campaigns/{campaign_id}/clone")
def api_clone_campaign(
    campaign_id: str,
    request: Request,
    admin: str = Depends(get_current_admin),
    db: Session = Depends(get_db),
) -> Dict[str, Any]:
    try:
        cloned = clone_campaign(db, campaign_id)
    except LookupError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    record_audit(
        "self_register",
        "克隆自助注册入口",
        actor=admin,
        org_id=cloned.get("org_id"),
        org_name=cloned.get("org_name"),
        target=f"/r/{cloned['slug']}",
        detail=f"新入口: {cloned['name']}",
        ip_address=get_client_ip(request),
        db=db,
    )
    return cloned


@router.delete("/self-register/campaigns/{campaign_id}")
def api_delete_campaign(
    campaign_id: str,
    request: Request,
    admin: str = Depends(get_current_admin),
    db: Session = Depends(get_db),
) -> Dict[str, Any]:
    try:
        info = delete_campaign(db, campaign_id)
    except LookupError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    record_audit(
        "self_register",
        "删除自助注册入口",
        actor=admin,
        target=f"/r/{info['slug']}",
        detail=f"名称: {info['name']}",
        ip_address=get_client_ip(request),
        db=db,
    )
    return {"ok": True}


@router.get("/self-register/campaigns/{campaign_id}/codes")
def api_list_codes(
    campaign_id: str,
    status_filter: Optional[str] = Query(default=None, alias="status"),
    code_type: Optional[str] = Query(default=None),
    search: Optional[str] = Query(default=None),
    page: int = Query(default=1, ge=1),
    page_size: int = Query(default=50, ge=1, le=200),
    admin: str = Depends(get_current_admin),
    db: Session = Depends(get_db),
) -> Dict[str, Any]:
    try:
        return list_codes(db, campaign_id, status_filter, code_type, search, page, page_size)
    except LookupError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc


@router.post("/self-register/campaigns/{campaign_id}/codes/shared")
def api_create_shared_code(
    campaign_id: str,
    payload: SharedCodeRequest,
    request: Request,
    admin: str = Depends(get_current_admin),
    db: Session = Depends(get_db),
) -> Dict[str, Any]:
    try:
        created = create_shared_code(
            db, campaign_id, payload.code, payload.max_uses, payload.expires_at, payload.batch_note
        )
    except LookupError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    record_audit(
        "self_register",
        "创建通用注册口令",
        actor=admin,
        target=f"口令 #{created['id']}",
        detail=f"入口 ID: {campaign_id} | 上限: {payload.max_uses or '不限'}",
        ip_address=get_client_ip(request),
        db=db,
    )
    return created


@router.patch("/self-register/campaigns/{campaign_id}/codes/{code_id}")
def api_update_code(
    campaign_id: str,
    code_id: int,
    payload: UpdateCodeRequest,
    request: Request,
    admin: str = Depends(get_current_admin),
    db: Session = Depends(get_db),
) -> Dict[str, Any]:
    try:
        updated = update_code(
            db,
            campaign_id,
            code_id,
            add_uses=payload.add_uses,
            max_uses=payload.max_uses,
            clear_max_uses=payload.clear_max_uses,
            expires_at=payload.expires_at,
            clear_expires_at=payload.clear_expires_at,
            batch_note=payload.batch_note,
            version=payload.version,
        )
    except LookupError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    old_max = updated.pop("_old_max_uses", None)
    new_max = updated.get("max_uses")
    record_audit(
        "self_register",
        "更新注册码额度",
        actor=admin,
        target=f"注册码 #{updated['id']} ({updated['code']})",
        detail=f"入口 ID: {campaign_id} | 上限: {old_max if old_max is not None else '不限'} -> {new_max if new_max is not None else '不限'}",
        ip_address=get_client_ip(request),
        db=db,
    )
    return updated


@router.post("/self-register/campaigns/{campaign_id}/codes/batch")
def api_batch_generate_codes(
    campaign_id: str,
    payload: BatchGenerateCodesRequest,
    request: Request,
    admin: str = Depends(get_current_admin),
    db: Session = Depends(get_db),
) -> Dict[str, Any]:
    try:
        result = batch_generate_codes(
            db,
            campaign_id,
            count=payload.count,
            prefix=payload.prefix,
            code_length=payload.code_length,
            max_uses=payload.max_uses,
            expires_at=payload.expires_at,
            batch_note=payload.batch_note,
        )
    except LookupError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    record_audit(
        "self_register",
        "批量生成邀请码",
        actor=admin,
        target=f"数量: {result['created']}",
        detail=f"入口 ID: {campaign_id} | 前缀: {payload.prefix or '无'} | 单码上限: {payload.max_uses} | 备注: {payload.batch_note or '无'}",
        ip_address=get_client_ip(request),
        db=db,
    )
    return result


@router.post("/self-register/campaigns/{campaign_id}/codes/revoke")
def api_revoke_codes(
    campaign_id: str,
    payload: CodeIdsRequest,
    request: Request,
    admin: str = Depends(get_current_admin),
    db: Session = Depends(get_db),
) -> Dict[str, Any]:
    try:
        count = revoke_codes(db, campaign_id, payload.code_ids, revoked=payload.revoked, versions=payload.versions)
    except LookupError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    record_audit(
        "self_register",
        "作废邀请码" if payload.revoked else "恢复邀请码",
        actor=admin,
        target=f"数量: {count}",
        detail=f"入口 ID: {campaign_id}",
        ip_address=get_client_ip(request),
        db=db,
    )
    return {"ok": True, "updated": count}


@router.post("/self-register/campaigns/{campaign_id}/codes/delete")
def api_delete_codes(
    campaign_id: str,
    payload: CodeIdsRequest,
    request: Request,
    admin: str = Depends(get_current_admin),
    db: Session = Depends(get_db),
) -> Dict[str, Any]:
    try:
        count = delete_codes(db, campaign_id, payload.code_ids, versions=payload.versions)
    except LookupError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    record_audit(
        "self_register",
        "删除邀请码",
        actor=admin,
        target=f"数量: {count}",
        detail=f"入口 ID: {campaign_id}",
        ip_address=get_client_ip(request),
        db=db,
    )
    return {"ok": True, "deleted": count}


@router.get("/self-register/campaigns/{campaign_id}/codes/export")
def api_export_codes(
    campaign_id: str,
    request: Request,
    fmt: str = Query(default="csv", alias="format"),
    status_filter: Optional[str] = Query(default=None, alias="status"),
    code_type: Optional[str] = Query(default=None),
    search: Optional[str] = Query(default=None),
    admin: str = Depends(get_current_admin),
    db: Session = Depends(get_db),
):
    eff_fmt = "txt" if fmt.lower() == "txt" else "csv"
    try:
        content, media_type, filename = export_codes(db, campaign_id, eff_fmt, status_filter, code_type, search)
    except LookupError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    record_audit(
        "self_register",
        "导出邀请码",
        actor=admin,
        target=filename,
        detail=f"入口 ID: {campaign_id} | 格式: {eff_fmt}",
        ip_address=get_client_ip(request),
        db=db,
    )
    return Response(
        content=content.encode("utf-8"),
        media_type=media_type,
        headers={"Content-Disposition": build_content_disposition(filename)},
    )


@router.get("/self-register/records")
def api_list_records(
    campaign_id: Optional[str] = Query(default=None),
    status_filter: Optional[str] = Query(default=None, alias="status"),
    search: Optional[str] = Query(default=None),
    page: int = Query(default=1, ge=1),
    page_size: int = Query(default=50, ge=1, le=200),
    admin: str = Depends(get_current_admin),
    db: Session = Depends(get_db),
) -> Dict[str, Any]:
    return list_records(db, campaign_id, status_filter, search, page, page_size)


class ReviewRequest(BaseModel):
    action: str = "check"
    confirmation: str = ""
    object_id: str = ""


@router.post("/self-register/records/{record_id}/review")
async def review_registration(record_id: int, payload: ReviewRequest, admin: str = Depends(get_current_admin)):
    try:
        return await review(record_id, actor=admin, **payload.model_dump())
    except GraphAPIError as exc:
        raise HTTPException(409, exc.message) from exc
    except ValueError as exc:
        raise HTTPException(400, str(exc)) from exc


@router.get("/self-register/records/export")
def api_export_records(
    request: Request,
    campaign_id: Optional[str] = Query(default=None),
    status_filter: Optional[str] = Query(default=None, alias="status"),
    search: Optional[str] = Query(default=None),
    admin: str = Depends(get_current_admin),
    db: Session = Depends(get_db),
):
    content = export_records_csv(db, campaign_id, status_filter, search)
    filename = "self-register-records.csv"
    record_audit(
        "self_register",
        "导出自助注册记录",
        actor=admin,
        target=filename,
        ip_address=get_client_ip(request),
        db=db,
    )
    return Response(
        content=content.encode("utf-8"),
        media_type="text/csv; charset=utf-8",
        headers={"Content-Disposition": build_content_disposition(filename)},
    )


# ---------------------------------------------------------------------------
# Public Endpoints (no admin session required)
# ---------------------------------------------------------------------------


@router.get("/public/register/{slug}")
def api_public_get_campaign(slug: str, db: Session = Depends(get_db)) -> Dict[str, Any]:
    try:
        return get_public_campaign_info(db, slug)
    except LookupError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc


@router.post("/public/register/{slug}/check-availability")
async def api_public_check_availability(
    slug: str,
    payload: PublicCheckRequest,
    request: Request,
) -> Dict[str, Any]:
    return await check_prefix_availability(
        slug=slug,
        code_raw=payload.code,
        prefix_raw=payload.prefix,
        domain_raw=payload.domain,
        client_ip=get_client_ip(request),
    )


@router.post("/public/register/{slug}/submit")
async def api_public_submit_registration(
    slug: str,
    payload: PublicSubmitRequest,
    request: Request,
) -> Dict[str, Any]:
    return await submit_public_registration(
        slug=slug,
        code_raw=payload.code,
        prefix_raw=payload.prefix,
        domain_raw=payload.domain,
        display_name_raw=payload.display_name,
        password_raw=payload.password,
        turnstile_token=payload.turnstile_token,
        operation_id=request.headers.get("idempotency-key"),
        client_ip=get_client_ip(request),
    )
