import csv
import tempfile
from typing import Any, Dict, List, Optional
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

from fastapi import APIRouter, Depends, File, HTTPException, Query, Request, UploadFile
from fastapi.responses import Response, StreamingResponse
from starlette.background import BackgroundTask
from pydantic import BaseModel
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core.security import build_content_disposition, cipher, get_client_ip, get_current_admin, sanitize_spreadsheet_cell
from app.db.database import get_db
from app.db.models import SystemSetting, to_utc_iso, utcnow
from app.services.cache import expire_inventory, org_cache
from app.services.audit_service import list_audit_logs, masked_detail, masked_target, record_audit
from app.services.sku_service import (
    delete_sku_mapping,
    export_sku_mappings_json,
    get_builtin_sku_seed,
    import_sku_mappings_csv,
    import_sku_mappings_json,
    list_sku_mappings,
    upsert_sku_mapping,
)

router = APIRouter(prefix="/api", tags=["设置、SKU 与审计"])


class UpdateSettingsRequest(BaseModel):
    settings: Dict[str, str]


class SkuUpsertRequest(BaseModel):
    sku_part_number: str
    product_name: str


def _public_settings_dict(db: Session) -> Dict[str, str]:
    rows = db.scalars(select(SystemSetting)).all()
    return {
        r.key: r.value
        for r in rows
        if not r.key.endswith("_enc") and not r.key.startswith("turnstile_")
    }


@router.get("/settings")
def get_settings(admin: str = Depends(get_current_admin), db: Session = Depends(get_db)) -> Dict[str, str]:
    return _public_settings_dict(db)


class TurnstileSettingsRequest(BaseModel):
    site_key: str = ""
    secret_key: Optional[str] = None
    clear_secret: bool = False


@router.get("/settings/turnstile")
def get_turnstile_settings(
    admin: str = Depends(get_current_admin), db: Session = Depends(get_db)
) -> Dict[str, Any]:
    site_row = db.get(SystemSetting, "turnstile_site_key")
    sec_row = db.get(SystemSetting, "turnstile_secret_key_enc")
    return {
        "site_key": (site_row.value if site_row else "").strip(),
        "secret_configured": bool(sec_row and (sec_row.value or "").strip()),
    }


@router.put("/settings/turnstile")
def put_turnstile_settings(
    payload: TurnstileSettingsRequest,
    request: Request,
    admin: str = Depends(get_current_admin),
    db: Session = Depends(get_db),
) -> Dict[str, Any]:
    now = utcnow()
    site_key = (payload.site_key or "").strip()
    site_row = db.get(SystemSetting, "turnstile_site_key")
    if site_row:
        site_row.value = site_key
        site_row.updated_at = now
    else:
        db.add(SystemSetting(key="turnstile_site_key", value=site_key, updated_at=now))

    action_detail = f"site_key={'已设置' if site_key else '未设置'}"
    if payload.clear_secret:
        sec_row = db.get(SystemSetting, "turnstile_secret_key_enc")
        if sec_row:
            sec_row.value = ""
            sec_row.updated_at = now
        action_detail += ", secret_key=已清除"
    elif payload.secret_key is not None and payload.secret_key.strip():
        enc = cipher.encrypt(payload.secret_key.strip())
        sec_row = db.get(SystemSetting, "turnstile_secret_key_enc")
        if sec_row:
            sec_row.value = enc
            sec_row.updated_at = now
        else:
            db.add(SystemSetting(key="turnstile_secret_key_enc", value=enc, updated_at=now))
        action_detail += ", secret_key=已更新"

    db.commit()
    record_audit(
        "settings",
        "更新 Cloudflare Turnstile 配置",
        actor=admin,
        detail=action_detail,
        ip_address=get_client_ip(request),
        db=db,
    )
    sec_row = db.get(SystemSetting, "turnstile_secret_key_enc")
    return {
        "site_key": site_key,
        "secret_configured": bool(sec_row and (sec_row.value or "").strip()),
    }


MAX_UPLOAD_BYTES = 10 * 1024 * 1024


def _validate_setting(key: str, raw_val: str) -> str:
    clean_val = str(raw_val).strip()
    if key == "license_low_threshold":
        try:
            v = int(clean_val)
        except ValueError:
            raise HTTPException(status_code=400, detail="许可证余量阈值必须为整数")
        if v < 0:
            raise HTTPException(status_code=400, detail="许可证余量阈值不能为负数")
        return str(v)
    if key == "license_low_percent":
        try:
            v = int(clean_val)
        except ValueError:
            raise HTTPException(status_code=400, detail="许可证百分比阈值必须为整数")
        if not (0 <= v <= 100):
            raise HTTPException(status_code=400, detail="许可证百分比阈值需在 0-100 之间")
        return str(v)
    if key == "license_expiry_warning_days":
        try:
            v = int(clean_val)
        except ValueError:
            raise HTTPException(status_code=400, detail="到期提醒天数必须为整数")
        if v < 0:
            raise HTTPException(status_code=400, detail="到期提醒天数不能为负数")
        return str(v)
    if key == "password_change_policy":
        if clean_val not in ("preserve", "always", "never"):
            raise HTTPException(400, "请选择首次登录密码策略")
        return clean_val
    if key == "default_concurrency":
        try:
            v = int(clean_val)
        except ValueError:
            raise HTTPException(status_code=400, detail="默认并发数必须为整数")
        if not (1 <= v <= 20):
            raise HTTPException(status_code=400, detail="默认并发数需在 1-20 之间")
        return str(v)
    if key == "timezone":
        if not clean_val:
            raise HTTPException(status_code=400, detail="时区不能为空")
        try:
            ZoneInfo(clean_val)
        except (ZoneInfoNotFoundError, Exception):
            raise HTTPException(status_code=400, detail="无效的时区名称")
        return clean_val
    return clean_val


@router.put("/settings")
def put_settings(
    payload: UpdateSettingsRequest,
    request: Request,
    admin: str = Depends(get_current_admin),
    db: Session = Depends(get_db),
) -> Dict[str, str]:
    allowed_keys = {
        "license_low_threshold",
        "license_low_percent",
        "license_expiry_warning_days",
        "default_concurrency",
        "password_change_policy",
        "timezone",
    }
    validated: Dict[str, str] = {}
    for key, val in payload.settings.items():
        if key not in allowed_keys:
            continue
        validated[key] = _validate_setting(key, val)

    now = utcnow()
    changed = {}
    for key, clean_val in validated.items():
        row = db.get(SystemSetting, key)
        if row and row.value == clean_val:
            continue
        changed[key] = clean_val
        if row:
            row.value = clean_val
            row.updated_at = now
        else:
            db.add(SystemSetting(key=key, value=clean_val, updated_at=now))
    db.commit()

    if any(k.startswith("license_") for k in changed):
        expire_inventory(mappings=False)
    record_audit(
        "settings",
        "更新系统与预警配置",
        actor=admin,
        detail=", ".join(f"{k}={v}" for k, v in changed.items()) or "设置未变化",
        ip_address=get_client_ip(request),
        db=db,
    )
    return _public_settings_dict(db)


# ---------------------------------------------------------------------------
# SKU mappings
# ---------------------------------------------------------------------------

@router.get("/skus")
def get_skus(
    search: str = "",
    custom_only: bool = False,
    page: int = Query(1, ge=1),
    page_size: int = Query(50, ge=10, le=200),
    admin: str = Depends(get_current_admin),
    db: Session = Depends(get_db),
) -> Dict[str, Any]:
    items, total = list_sku_mappings(db, search=search, page=page, page_size=page_size, custom_only=custom_only)
    seed_map = get_builtin_sku_seed()
    return {
        "items": [
            {
                "sku_part_number": it.sku_part_number,
                "product_name": it.product_name,
                "is_custom": bool(it.is_custom),
                "is_builtin": it.sku_part_number in seed_map,
                "updated_at": to_utc_iso(it.updated_at),
            }
            for it in items
        ],
        "total": total,
        "page": page,
        "page_size": page_size,
        "total_pages": max(1, (total + page_size - 1) // page_size),
    }


@router.post("/skus")
def save_sku(
    payload: SkuUpsertRequest,
    request: Request,
    admin: str = Depends(get_current_admin),
    db: Session = Depends(get_db),
) -> Dict[str, Any]:
    try:
        it = upsert_sku_mapping(db, payload.sku_part_number, payload.product_name, is_custom=True)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))
    seed_map = get_builtin_sku_seed()
    org_cache.delete("local:sku_mapping")
    expire_inventory()
    record_audit(
        "sku",
        "保存 SKU 中文映射",
        actor=admin,
        target=it.sku_part_number,
        detail=it.product_name,
        ip_address=get_client_ip(request),
        db=db,
    )
    return {
        "sku_part_number": it.sku_part_number,
        "product_name": it.product_name,
        "is_custom": bool(it.is_custom),
        "is_builtin": it.sku_part_number in seed_map,
        "updated_at": to_utc_iso(it.updated_at),
    }


@router.delete("/skus/{sku_part_number}")
def remove_sku(
    sku_part_number: str,
    request: Request,
    admin: str = Depends(get_current_admin),
    db: Session = Depends(get_db),
) -> Dict[str, Any]:
    try:
        action = delete_sku_mapping(db, sku_part_number)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))
    if not action:
        raise HTTPException(status_code=404, detail="SKU 映射不存在")
    org_cache.delete("local:sku_mapping")
    expire_inventory()
    record_audit(
        "sku",
        "恢复 SKU 默认映射" if action == "reset" else "删除 SKU 映射",
        actor=admin,
        target=sku_part_number,
        ip_address=get_client_ip(request),
        db=db,
    )
    return {"ok": True, "action": action}


@router.get("/skus/export")
def export_skus(admin: str = Depends(get_current_admin), db: Session = Depends(get_db)) -> Response:
    content = export_sku_mappings_json(db)
    return Response(
        content=content.encode("utf-8"),
        media_type="application/json; charset=utf-8",
        headers={"Content-Disposition": "attachment; filename=sku_product_mapping.json"},
    )


@router.post("/skus/import")
async def import_skus(
    request: Request,
    file: UploadFile = File(...),
    admin: str = Depends(get_current_admin),
    db: Session = Depends(get_db),
) -> Dict[str, int]:
    raw = await file.read(MAX_UPLOAD_BYTES + 1)
    if len(raw) > MAX_UPLOAD_BYTES:
        raise HTTPException(status_code=413, detail="上传文件大小不能超过 10 MB")
    filename = (file.filename or "").lower()
    try:
        if filename.endswith(".csv"):
            res = import_sku_mappings_csv(db, raw)
        else:
            res = import_sku_mappings_json(db, raw)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))

    org_cache.delete("local:sku_mapping")
    expire_inventory()
    record_audit(
        "sku",
        "导入 SKU 映射表",
        actor=admin,
        target=file.filename or "upload",
        detail=f"新增 {res['added']}，更新 {res['updated']}，跳过 {res['skipped']}",
        ip_address=get_client_ip(request),
        db=db,
    )
    return res


# ---------------------------------------------------------------------------
# Audit logs
# ---------------------------------------------------------------------------

@router.get("/audit-logs/export")
def export_audit_logs(
    expected_count: Optional[int] = Query(None, ge=0),
    category: Optional[str] = None,
    org_id: Optional[str] = None,
    status: Optional[str] = None,
    search: Optional[str] = None,
    admin: str = Depends(get_current_admin),
    db: Session = Depends(get_db),
) -> Response:
    # Count and enumerate the same WAL snapshot even if another request writes an audit event.
    items = None
    buf = None
    count = 0
    try:
        db.connection().exec_driver_sql("BEGIN")
        items, _total = list_audit_logs(
            db,
            category=category or None,
            org_id=org_id or None,
            status=status or None,
            search=search or None,
            page=1,
            page_size=None,
            expected_count=expected_count,
        )
        if expected_count is not None and expected_count != _total:
            raise HTTPException(409, "匹配条数已变化，请刷新后重新导出")
        # Small reports stay in memory. Large exports spill to an anonymous, short-lived file.
        buf = tempfile.SpooledTemporaryFile(max_size=1024 * 1024, mode="w+", encoding="utf-8", newline="")
        try:
            buf.write("\ufeff")
            writer = csv.writer(buf)
            writer.writerow(["时间 (UTC)", "操作人", "分类", "操作", "组织", "目标", "详情", "状态", "来源 IP"])
            for it in items:
                count += 1
                writer.writerow([
                    sanitize_spreadsheet_cell(v)
                    for v in (
                        to_utc_iso(it.timestamp) or "",
                        it.actor,
                        it.category,
                        it.action,
                        it.org_name or "",
                        masked_target(it) or "",
                        masked_detail(it) or "",
                        it.status,
                        it.ip_address or "",
                    )
                ])
            if count != _total:
                raise HTTPException(409, "记录数不一致，导出已中止")
            buf.seek(0)
        except BaseException:
            buf.close()
            raise
    finally:
        close_items = getattr(items, "close", None)
        if callable(close_items):
            close_items()
        db.rollback()  # Release the read transaction and cursor before the client begins downloading.

    def chunks():
        try:
            while chunk := buf.read(64 * 1024):
                yield chunk.encode("utf-8")
        finally:
            buf.close()

    return StreamingResponse(
        chunks(), media_type="text/csv; charset=utf-8",
        headers={"Content-Disposition": build_content_disposition("audit_logs.csv"),
                 "X-Record-Count": str(count)},
        background=BackgroundTask(buf.close),
    )


@router.get("/audit-logs")
def get_audit_logs(
    category: Optional[str] = None,
    org_id: Optional[str] = None,
    status: Optional[str] = None,
    search: Optional[str] = None,
    page: int = Query(1, ge=1),
    page_size: int = Query(50, ge=10, le=200),
    admin: str = Depends(get_current_admin),
    db: Session = Depends(get_db),
) -> Dict[str, Any]:
    items, total = list_audit_logs(
        db, category=category, org_id=org_id, status=status, search=search, page=page, page_size=page_size
    )
    return {
        "items": [
            {
                "id": it.id,
                "timestamp": to_utc_iso(it.timestamp),
                "actor": it.actor,
                "category": it.category,
                "action": it.action,
                "org_id": it.org_id,
                "org_name": it.org_name,
                "target": masked_target(it),
                "detail": masked_detail(it),
                "status": it.status,
                "ip_address": it.ip_address,
            }
            for it in items
        ],
        "total": total,
        "page": page,
        "page_size": page_size,
        "total_pages": max(1, (total + page_size - 1) // page_size),
    }
