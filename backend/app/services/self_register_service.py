import csv
import hashlib
import io
import json
import re
import secrets
import uuid
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Tuple

import httpx
from fastapi import HTTPException, status
from sqlalchemy import case, desc, func, or_, select, update
from sqlalchemy.orm import Session

from app.core.security import (
    check_password_complexity,
    cipher,
    generate_strong_password,
    public_check_rate_limiter,
    public_invalid_code_rate_limiter,
    public_submit_rate_limiter,
    sanitize_spreadsheet_cell,
)
from app.db.database import db_session
from app.db.models import (
    Organization,
    RegistrationCampaign,
    RegistrationCode,
    RegistrationRecord,
    RegistrationHold,
    SystemSetting,
    to_utc_iso,
    utcnow,
)
from app.services import registration_review as review
from app.services.audit_service import record_audit
from app.services.cache import TTLCache, get_or_load_async, invalidate_org_user_cache
from app.services.graph_client import GraphAPIError, GraphCredentials, graph_client
from app.services.org_service import get_org_credentials, get_org_domains, get_org_skus
from app.services.user_service import (
    _safe_mail_nickname,
    assign_licenses_with_retry,
    get_tenant_country_code,
    list_deleted_users,
)

DEFAULT_RESERVED_PREFIXES: List[str] = [
    "admin",
    "administrator",
    "root",
    "postmaster",
    "hostmaster",
    "webmaster",
    "abuse",
    "support",
    "system",
    "sysadmin",
    "noreply",
    "no-reply",
    "security",
    "info",
    "help",
    "service",
    "billing",
    "hr",
    "it",
    "office",
    "microsoft",
    "azure",
    "entra",
]

SLUG_RE = re.compile(r"^[a-z0-9][a-z0-9-]{1,46}[a-z0-9]$")
_PREFIX_CHARS_RE = re.compile(r"^[A-Za-z0-9._-]+$")
_CODE_ALPHABET = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789"
_SLUG_ALPHABET = "abcdefghjkmnpqrstuvwxyz23456789"

_CAMPAIGN_STATUS_LABELS: Dict[str, str] = {
    "verification_missing": "验证未配置",
    "active": "运行中",
    "disabled": "已停用",
    "org_missing": "组织已删除",
    "not_started": "未开始",
    "expired": "已过期",
    "exhausted": "名额已满",
}

_CODE_STATUS_LABELS: Dict[str, str] = {
    "unused": "未使用",
    "active": "使用中",
    "exhausted": "已用完",
    "revoked": "已作废",
    "expired": "已过期",
}

_TURNSTILE_VERIFY_URL = "https://challenges.cloudflare.com/turnstile/v0/siteverify"


def _ensure_utc(dt: Optional[datetime]) -> Optional[datetime]:
    if dt is None:
        return None
    if dt.tzinfo is None:
        return dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def parse_optional_datetime(raw: Optional[str]) -> Optional[datetime]:
    if raw is None:
        return None
    s = str(raw).strip()
    if not s:
        return None
    if s.endswith("Z"):
        s = s[:-1] + "+00:00"
    try:
        dt = datetime.fromisoformat(s)
    except ValueError as exc:
        raise ValueError("时间格式无效，请使用 ISO-8601 格式") from exc
    return _ensure_utc(dt)


def _json_list(raw: Optional[str]) -> List[str]:
    if not raw:
        return []
    try:
        data = json.loads(raw)
        if isinstance(data, list):
            return [str(x).strip() for x in data if str(x).strip()]
    except Exception:
        pass
    return []


def _normalize_reserved_prefixes(items: Optional[List[str]]) -> List[str]:
    if items is None:
        return list(DEFAULT_RESERVED_PREFIXES)
    seen = set()
    cleaned: List[str] = []
    for item in items:
        v = str(item or "").strip().lower()
        if v and v not in seen:
            seen.add(v)
            cleaned.append(v)
    return cleaned


def generate_slug(length: int = 8) -> str:
    return "".join(secrets.choice(_SLUG_ALPHABET) for _ in range(max(6, min(length, 24))))


def generate_invite_code(prefix: str = "", length: int = 10) -> str:
    clean_len = max(6, min(int(length or 10), 24))
    body = "".join(secrets.choice(_CODE_ALPHABET) for _ in range(clean_len))
    return f"{prefix}{body}" if prefix else body


def get_turnstile_config(db: Session) -> Tuple[str, str]:
    config = dict(db.execute(select(SystemSetting.key, SystemSetting.value).where(
        SystemSetting.key.in_(["turnstile_site_key", "turnstile_secret_key_enc"]))).all())
    site_key = (config.get("turnstile_site_key") or "").strip()
    secret_plain = ""
    encrypted = (config.get("turnstile_secret_key_enc") or "").strip()
    if encrypted:
        try:
            secret_plain = cipher.decrypt(encrypted)
        except Exception:
            secret_plain = ""
    return site_key, secret_plain


async def verify_turnstile_token(token: str, remote_ip: str, secret_key: str) -> bool:
    if not token or not secret_key:
        return False
    try:
        async with httpx.AsyncClient(timeout=10.0) as client:
            resp = await client.post(
                _TURNSTILE_VERIFY_URL,
                data={
                    "secret": secret_key,
                    "response": token,
                    "remoteip": remote_ip if remote_ip and remote_ip != "unknown" else "",
                },
            )
            if resp.status_code != 200:
                return False
            data = resp.json()
            return bool(isinstance(data, dict) and data.get("success") is True)
    except Exception:
        return False


def compute_campaign_availability(
    campaign: RegistrationCampaign, org_exists: bool
) -> Tuple[bool, str, str]:
    now = utcnow()
    if not campaign.enabled:
        return False, "disabled", "该注册入口已暂停开放"
    if not org_exists or not campaign.org_id:
        return False, "org_missing", "该注册入口关联的组织暂不可用"
    starts_at = _ensure_utc(campaign.starts_at)
    if starts_at is not None and now < starts_at:
        return False, "not_started", "该注册入口尚未开始开放"
    expires_at = _ensure_utc(campaign.expires_at)
    if expires_at is not None and now >= expires_at:
        return False, "expired", "该注册入口已过期"
    if campaign.max_registrations is not None and campaign.used_count >= campaign.max_registrations:
        return False, "exhausted", "该注册入口名额已满"
    return True, "active", ""


def _compute_code_status(code: RegistrationCode, now: Optional[datetime] = None) -> str:
    now = now or utcnow()
    if code.is_revoked:
        return "revoked"
    exp = _ensure_utc(code.expires_at)
    if exp is not None and now >= exp:
        return "expired"
    if code.max_uses is not None and code.used_count >= code.max_uses:
        return "exhausted"
    if code.used_count > 0:
        return "active"
    return "unused"


def _validate_slug(slug: str) -> str:
    clean = (slug or "").strip().lower()
    if not clean:
        return generate_slug(8)
    if not SLUG_RE.match(clean):
        raise ValueError("链接短码仅支持 3-48 位小写字母、数字和连字符，且不能以连字符开头或结尾")
    return clean


def _validate_campaign_payload(
    db: Session,
    data: Dict[str, Any],
    *,
    existing: Optional[RegistrationCampaign] = None,
) -> Dict[str, Any]:
    name = str(data.get("name") if "name" in data else (existing.name if existing else "")).strip()
    if not name:
        raise ValueError("入口名称不能为空")

    raw_slug = data.get("slug") if "slug" in data else (existing.slug if existing else "")
    slug = _validate_slug(str(raw_slug or ""))
    dup_q = select(RegistrationCampaign).where(RegistrationCampaign.slug == slug)
    if existing is not None:
        dup_q = dup_q.where(RegistrationCampaign.id != existing.id)
    if db.scalar(dup_q):
        raise ValueError(f"链接短码「{slug}」已被占用，请更换")

    org_id = str(data.get("org_id") if "org_id" in data else (existing.org_id if existing else "") or "").strip()
    if not org_id:
        raise ValueError("请选择目标组织")
    org = db.get(Organization, org_id)
    if not org:
        raise ValueError("所选组织不存在")

    allowed_domains_raw = (
        data.get("allowed_domains")
        if "allowed_domains" in data
        else (_json_list(existing.allowed_domains_json) if existing else [])
    )
    allowed_domains: List[str] = []
    seen_dom = set()
    for d in allowed_domains_raw or []:
        clean_d = str(d or "").strip().lower()
        if clean_d and clean_d not in seen_dom:
            seen_dom.add(clean_d)
            allowed_domains.append(clean_d)
    if not allowed_domains:
        raise ValueError("请至少选择一个允许注册的域名")

    default_domain = str(
        data.get("default_domain") if "default_domain" in data else (existing.default_domain if existing else "") or ""
    ).strip().lower()
    if not default_domain or default_domain not in seen_dom:
        default_domain = allowed_domains[0]

    sku_ids_raw = (
        data.get("sku_ids")
        if "sku_ids" in data
        else (_json_list(existing.sku_ids_json) if existing else [])
    )
    sku_ids: List[str] = []
    seen_sku = set()
    for sid in sku_ids_raw or []:
        s = str(sid or "").strip()
        if s and s not in seen_sku:
            seen_sku.add(s)
            sku_ids.append(s)

    password_mode = str(
        data.get("password_mode")
        if "password_mode" in data
        else (existing.password_mode if existing else "auto_generate")
    ).strip()
    if password_mode not in ("auto_generate", "user_defined"):
        raise ValueError("password_mode 仅支持 auto_generate 或 user_defined")

    display_name_mode = str(
        data.get("display_name_mode")
        if "display_name_mode" in data
        else (existing.display_name_mode if existing else "optional")
    ).strip()
    if display_name_mode not in ("hidden", "optional", "required"):
        raise ValueError("display_name_mode 仅支持 hidden、optional 或 required")

    prefix_min_len = int(
        data.get("prefix_min_len")
        if data.get("prefix_min_len") is not None
        else (existing.prefix_min_len if existing else 3)
    )
    prefix_max_len = int(
        data.get("prefix_max_len")
        if data.get("prefix_max_len") is not None
        else (existing.prefix_max_len if existing else 32)
    )
    if prefix_min_len < 1 or prefix_min_len > 64:
        raise ValueError("邮箱前缀最小长度需在 1-64 之间")
    if prefix_max_len < prefix_min_len or prefix_max_len > 64:
        raise ValueError("邮箱前缀最大长度需大于等于最小长度且不超过 64")

    reserved_raw = (
        data.get("reserved_prefixes")
        if "reserved_prefixes" in data
        else (_json_list(existing.reserved_prefixes_json) if existing else None)
    )
    reserved_prefixes = _normalize_reserved_prefixes(reserved_raw)

    raw_max_reg = (
        data.get("max_registrations")
        if "max_registrations" in data
        else (existing.max_registrations if existing else None)
    )
    max_registrations: Optional[int] = None
    if raw_max_reg is not None and str(raw_max_reg).strip() != "":
        max_registrations = int(raw_max_reg)
        if max_registrations < 1:
            raise ValueError("总注册人数上限必须大于 0")

    starts_at = (
        parse_optional_datetime(data.get("starts_at"))
        if "starts_at" in data
        else _ensure_utc(existing.starts_at if existing else None)
    )
    expires_at = (
        parse_optional_datetime(data.get("expires_at"))
        if "expires_at" in data
        else _ensure_utc(existing.expires_at if existing else None)
    )
    if starts_at and expires_at and expires_at <= starts_at:
        raise ValueError("结束时间必须晚于开始时间")

    usage_location = str(
        data.get("usage_location") if "usage_location" in data else (existing.usage_location if existing else "") or ""
    ).strip().upper()
    if usage_location and (len(usage_location) != 2 or not usage_location.isalpha()):
        raise ValueError("usageLocation 需为 2 位国家/地区字母代码（如 US、CN、HK）")

    return {
        "name": name,
        "slug": slug,
        "org_id": org.id,
        "org_name_snapshot": org.name,
        "enabled": bool(data.get("enabled") if "enabled" in data else (existing.enabled if existing else True)),
        "allowed_domains_json": json.dumps(allowed_domains, ensure_ascii=False),
        "default_domain": default_domain,
        "sku_ids_json": json.dumps(sku_ids, ensure_ascii=False),
        "check_license_quota": bool(
            data.get("check_license_quota")
            if "check_license_quota" in data
            else (existing.check_license_quota if existing else True)
        ),
        "usage_location": usage_location,
        "password_mode": password_mode,
        "force_change_password": bool(
            data.get("force_change_password")
            if "force_change_password" in data
            else (existing.force_change_password if existing else True)
        ),
        "display_name_mode": display_name_mode,
        "prefix_min_len": prefix_min_len,
        "prefix_max_len": prefix_max_len,
        "reserved_prefixes_json": json.dumps(reserved_prefixes, ensure_ascii=False),
        "max_registrations": max_registrations,
        "starts_at": starts_at,
        "expires_at": expires_at,
        "turnstile_enabled": bool(
            data.get("turnstile_enabled")
            if "turnstile_enabled" in data
            else (existing.turnstile_enabled if existing else False)
        ),
        "public_title": str(
            data.get("public_title") if "public_title" in data else (existing.public_title if existing else "") or ""
        ).strip()[:160],
        "public_description": str(
            data.get("public_description")
            if "public_description" in data
            else (existing.public_description if existing else "") or ""
        ).strip(),
        "success_message": str(
            data.get("success_message")
            if "success_message" in data
            else (existing.success_message if existing else "") or ""
        ).strip(),
    }


def _code_status_sql(now):
    return case(
        (RegistrationCode.is_revoked.is_(True), "revoked"),
        (RegistrationCode.expires_at <= now, "expired"),
        (RegistrationCode.used_count >= RegistrationCode.max_uses, "exhausted"),
        (RegistrationCode.used_count > 0, "active"),
        else_="unused",
    )


def _campaign_totals(db, campaign_id=None):
    codes = select(
        RegistrationCode.campaign_id, func.count(),
        func.sum(case((_code_status_sql(utcnow()).in_(("active", "unused")), 1), else_=0)),
    ).group_by(RegistrationCode.campaign_id)
    records = select(
        RegistrationRecord.campaign_id,
        func.sum(case((RegistrationRecord.status == "success", 1), else_=0)),
        func.sum(case((RegistrationRecord.status == "failed", 1), else_=0)),
        func.sum(case((RegistrationRecord.status.in_(("pending", "partial")), 1), else_=0)),
    ).group_by(RegistrationRecord.campaign_id)
    if campaign_id is not None:
        codes = codes.where(RegistrationCode.campaign_id == campaign_id)
        records = records.where(RegistrationRecord.campaign_id == campaign_id)
    return ({row[0]: row[1:] for row in db.execute(codes)},
            {row[0]: row[1:] for row in db.execute(records)})


def serialize_campaign(db: Session, campaign: RegistrationCampaign, totals=None, org_ids=None, verification=None) -> Dict[str, Any]:
    org_exists = (campaign.org_id in org_ids if org_ids is not None
                  else bool(campaign.org_id and db.get(Organization, campaign.org_id) is not None))
    available, status_code, status_reason = compute_campaign_availability(campaign, org_exists)
    if available and campaign.turnstile_enabled:
        if verification is None:
            verification = all(get_turnstile_config(db))
        if not verification:
            available, status_code, status_reason = False, "verification_missing", "请在安全设置补全 Turnstile 配置"
    codes, records = totals or _campaign_totals(db, campaign.id)
    total_codes, active_codes = codes.get(campaign.id, (0, 0))
    success_count, failed_count, pending_count = records.get(campaign.id, (0, 0, 0))

    return {
        "id": campaign.id,
        "slug": campaign.slug,
        "name": campaign.name,
        "org_id": campaign.org_id,
        "org_name": campaign.org_name_snapshot,
        "org_exists": org_exists,
        "enabled": campaign.enabled,
        "available": available,
        "status_code": status_code,
        "status_label": _CAMPAIGN_STATUS_LABELS.get(status_code, status_code),
        "status_reason": status_reason,
        "allowed_domains": _json_list(campaign.allowed_domains_json),
        "default_domain": campaign.default_domain,
        "sku_ids": _json_list(campaign.sku_ids_json),
        "check_license_quota": campaign.check_license_quota,
        "usage_location": campaign.usage_location,
        "password_mode": campaign.password_mode,
        "force_change_password": campaign.force_change_password,
        "display_name_mode": campaign.display_name_mode,
        "prefix_min_len": campaign.prefix_min_len,
        "prefix_max_len": campaign.prefix_max_len,
        "reserved_prefixes": _json_list(campaign.reserved_prefixes_json),
        "max_registrations": campaign.max_registrations,
        "used_count": campaign.used_count,
        "starts_at": to_utc_iso(campaign.starts_at),
        "expires_at": to_utc_iso(campaign.expires_at),
        "turnstile_enabled": campaign.turnstile_enabled,
        "public_title": campaign.public_title,
        "public_description": campaign.public_description,
        "success_message": campaign.success_message,
        "total_codes": total_codes,
        "active_codes": active_codes,
        "success_count": int(success_count),
        "failed_count": int(failed_count),
        "pending_count": int(pending_count),
        "created_at": to_utc_iso(campaign.created_at),
        "updated_at": to_utc_iso(campaign.updated_at),
    }


def _code_version(code: RegistrationCode) -> str:
    # SQLite may reuse an integer ID after deletion. Bind confirmations to this row and usage.
    fields = (code.campaign_id, code.id, code.code, to_utc_iso(code.created_at), code.used_count,
              code.is_revoked, to_utc_iso(code.last_used_at), _compute_code_status(code))
    return hashlib.sha256(json.dumps(fields).encode()).hexdigest()


def _check_code_selection(db, campaign_id, ids, versions):
    db.connection().exec_driver_sql("BEGIN IMMEDIATE")
    if versions is None:  # Compatibility with v2.7 clients.
        return
    rows = db.scalars(select(RegistrationCode).where(
        RegistrationCode.campaign_id == campaign_id, RegistrationCode.id.in_(ids)))
    current = {c.id: _code_version(c) for c in rows}
    if current != versions or set(current) != set(ids):
        raise HTTPException(409, "名单已变化，本次未处理。请刷新后重新选择。")


def serialize_code(code: RegistrationCode, used_upns: Optional[List[str]] = None) -> Dict[str, Any]:
    st = _compute_code_status(code)
    return {
        "id": code.id,
        "version": _code_version(code),
        "campaign_id": code.campaign_id,
        "code": code.code,
        "code_type": code.code_type,
        "code_type_label": "通用口令" if code.code_type == "shared" else "独立邀请码",
        "max_uses": code.max_uses,
        "used_count": code.used_count,
        "is_revoked": code.is_revoked,
        "status": st,
        "status_label": _CODE_STATUS_LABELS.get(st, st),
        "expires_at": to_utc_iso(code.expires_at),
        "batch_note": code.batch_note or "",
        "used_upns": used_upns or [],
        "created_at": to_utc_iso(code.created_at),
        "last_used_at": to_utc_iso(code.last_used_at),
    }


def serialize_record(rec: RegistrationRecord, hold=None) -> Dict[str, Any]:
    return {
        "review_step": hold.step if hold else None,
        "object_id": hold.object_id if hold else None,
        "next_check": to_utc_iso(hold.check_after) if hold else None,
        "id": rec.id,
        "campaign_id": rec.campaign_id,
        "campaign_name": rec.campaign_name_snapshot,
        "code_id": rec.code_id,
        "code": rec.code_snapshot,
        "org_id": rec.org_id,
        "org_name": rec.org_name_snapshot,
        "user_principal_name": rec.user_principal_name,
        "display_name": rec.display_name,
        "assigned_sku_ids": _json_list(rec.assigned_sku_ids_json),
        "status": rec.status,
        "status_label": review.LABELS.get(rec.status, "待核实"),
        "message": rec.message or "",
        "ip_address": rec.ip_address or "",
        "created_at": to_utc_iso(rec.created_at),
    }


# ---------------------------------------------------------------------------
# Admin CRUD: Campaigns, Codes, Records
# ---------------------------------------------------------------------------


def list_campaigns(db: Session) -> List[Dict[str, Any]]:
    rows = db.scalars(select(RegistrationCampaign).order_by(desc(RegistrationCampaign.created_at))).all()
    if not rows:
        return []
    totals = _campaign_totals(db)
    org_ids = set(db.scalars(select(Organization.id)))
    verification = all(get_turnstile_config(db)) if any(r.turnstile_enabled for r in rows) else None
    return [serialize_campaign(db, r, totals, org_ids, verification) for r in rows]


def get_campaign_detail(db: Session, campaign_id: str) -> Dict[str, Any]:
    campaign = db.get(RegistrationCampaign, campaign_id)
    if not campaign:
        raise LookupError("未找到该注册入口")
    return serialize_campaign(db, campaign)


async def validate_publication(db, payload, campaign_id=None):
    """Read just the dependencies of this entry before publishing an enabled configuration."""
    from app.services.overview import config_version

    existing = db.get(RegistrationCampaign, campaign_id) if campaign_id else None
    if campaign_id and not existing:
        raise LookupError("未找到该注册入口")
    if existing and "expected_updated_at" in payload and payload["expected_updated_at"] != to_utc_iso(existing.updated_at):
        raise HTTPException(409, "入口配置已在其他页面更新，请刷新后核对")
    fields = _validate_campaign_payload(db, payload, existing=existing)
    if not fields["enabled"]:
        return
    payload["slug"] = fields["slug"]
    verify = fields["turnstile_enabled"]
    if verify and not all(get_turnstile_config(db)):
        raise ValueError("请先在安全设置补全 Turnstile 配置，或暂存为停用入口")
    org_id = fields["org_id"]
    version = config_version(db.get(Organization, org_id))
    previous = review.campaign_config(existing) if existing else None
    requested = _json_list(fields["sku_ids_json"])
    db.rollback()  # Do not keep a SQLite read transaction open during network I/O.
    try:
        domains = await get_org_domains(org_id, force_refresh=True)
        verified = {d["id"].lower() for d in domains["domains"] if d.get("is_verified")}
        invalid = set(_json_list(fields["allowed_domains_json"])) - verified
        if invalid:
            raise ValueError("域名尚未通过组织验证，请重新选择。 " + "、".join(sorted(invalid)))
        if requested:
            licenses = {s["sku_id"]: s for s in await get_org_skus(org_id, force_refresh=True)}
            for sid in requested:
                item = licenses.get(sid)
                if not item or item["capability_status"] not in ("Enabled", "Warning"):
                    raise ValueError("默认许可不可用，请重新选择")
                if fields["check_license_quota"] and item["available"] <= 0:
                    raise ValueError(f"{item['product_name']} 余量不足，请补充席位或暂存为停用入口")
    except GraphAPIError as exc:
        raise HTTPException(503, "未能核实域名或许可，未开放入口。" + exc.message) from exc

    # Reread configuration and commit the checked version under the same short write lock.
    db.connection().exec_driver_sql("BEGIN IMMEDIATE")
    org = db.get(Organization, org_id)
    current = db.get(RegistrationCampaign, campaign_id) if campaign_id else None
    if (not org or config_version(org) != version
            or (campaign_id and (not current or review.campaign_config(current) != previous))
            or (verify and not all(get_turnstile_config(db)))):
        raise HTTPException(409, "校验时配置发生变化，请刷新后核对")


def create_campaign(db: Session, payload: Dict[str, Any]) -> Dict[str, Any]:
    fields = _validate_campaign_payload(db, payload)
    campaign = RegistrationCampaign(id=str(uuid.uuid4()), **fields)
    db.add(campaign)
    db.commit()
    db.refresh(campaign)
    return serialize_campaign(db, campaign)


def update_campaign(db: Session, campaign_id: str, payload: Dict[str, Any]) -> Dict[str, Any]:
    campaign = db.get(RegistrationCampaign, campaign_id)
    if not campaign:
        raise LookupError("未找到该注册入口")
    if "expected_updated_at" in payload and payload["expected_updated_at"] != to_utc_iso(campaign.updated_at):
        raise HTTPException(409, "入口配置已在其他页面更新，请刷新后核对")
    fields = _validate_campaign_payload(db, payload, existing=campaign)
    for k, v in fields.items():
        setattr(campaign, k, v)
    campaign.updated_at = utcnow()
    db.commit()
    db.refresh(campaign)
    return serialize_campaign(db, campaign)


def clone_campaign(db: Session, campaign_id: str) -> Dict[str, Any]:
    src = db.get(RegistrationCampaign, campaign_id)
    if not src:
        raise LookupError("未找到该注册入口")
    new_slug = generate_slug(8)
    while db.scalar(select(RegistrationCampaign).where(RegistrationCampaign.slug == new_slug)):
        new_slug = generate_slug(8)
    clone = RegistrationCampaign(
        id=str(uuid.uuid4()),
        slug=new_slug,
        name=f"{src.name}（副本）"[:128],
        org_id=src.org_id,
        org_name_snapshot=src.org_name_snapshot,
        enabled=False,
        allowed_domains_json=src.allowed_domains_json,
        default_domain=src.default_domain,
        sku_ids_json=src.sku_ids_json,
        check_license_quota=src.check_license_quota,
        usage_location=src.usage_location,
        password_mode=src.password_mode,
        force_change_password=src.force_change_password,
        display_name_mode=src.display_name_mode,
        prefix_min_len=src.prefix_min_len,
        prefix_max_len=src.prefix_max_len,
        reserved_prefixes_json=src.reserved_prefixes_json,
        max_registrations=src.max_registrations,
        used_count=0,
        starts_at=src.starts_at,
        expires_at=src.expires_at,
        turnstile_enabled=src.turnstile_enabled,
        public_title=src.public_title,
        public_description=src.public_description,
        success_message=src.success_message,
    )
    db.add(clone)
    db.commit()
    db.refresh(clone)
    return serialize_campaign(db, clone)


def delete_campaign(db: Session, campaign_id: str) -> Dict[str, Any]:
    campaign = db.get(RegistrationCampaign, campaign_id)
    if not campaign:
        raise LookupError("未找到该注册入口")
    if db.scalar(select(RegistrationHold.record_id).where(RegistrationHold.campaign_id == campaign_id).limit(1)):
        raise HTTPException(409, "请先核实该入口的注册记录，或暂时停用入口")
    info = {"id": campaign.id, "name": campaign.name, "slug": campaign.slug}
    db.delete(campaign)
    db.commit()
    return info


def _filtered_codes(
    db: Session,
    campaign_id: str,
    status_filter: Optional[str] = None,
    code_type: Optional[str] = None,
    search: Optional[str] = None,
):
    if not db.get(RegistrationCampaign, campaign_id):
        raise LookupError("未找到该注册入口")
    stmt = select(RegistrationCode).where(RegistrationCode.campaign_id == campaign_id)
    if code_type in ("shared", "unique"):
        stmt = stmt.where(RegistrationCode.code_type == code_type)
    if search and search.strip():
        pat = f"%{search.strip()}%"
        stmt = stmt.where(or_(RegistrationCode.code.ilike(pat), RegistrationCode.batch_note.ilike(pat)))
    if status_filter and status_filter.strip():
        stmt = stmt.where(_code_status_sql(utcnow()) == status_filter.strip())
    return stmt.order_by(desc(RegistrationCode.created_at), desc(RegistrationCode.id))


def list_codes(
    db: Session,
    campaign_id: str,
    status_filter: Optional[str] = None,
    code_type: Optional[str] = None,
    search: Optional[str] = None,
    page: int = 1,
    page_size: int = 50,
) -> Dict[str, Any]:
    stmt = _filtered_codes(db, campaign_id, status_filter, code_type, search)
    total = db.scalar(stmt.order_by(None).with_only_columns(func.count(RegistrationCode.id))) or 0
    page = max(1, page)
    page_size = max(1, min(page_size, 200))
    total_pages = max(1, (total + page_size - 1) // page_size)
    offset = (page - 1) * page_size
    page_rows = db.scalars(stmt.limit(page_size).offset(offset)).all()

    upns_by_code: Dict[int, List[str]] = {}
    if page_rows:
        code_ids = [c.id for c in page_rows]
        recs = db.execute(
            select(RegistrationRecord.code_id, RegistrationRecord.user_principal_name).where(
                RegistrationRecord.code_id.in_(code_ids),
                RegistrationRecord.status == "success",
            ).order_by(desc(RegistrationRecord.created_at))
        ).all()
        for cid, upn in recs:
            if cid is not None and upn:
                upns_by_code.setdefault(cid, []).append(upn)

    return {
        "items": [serialize_code(c, upns_by_code.get(c.id)) for c in page_rows],
        "total": total,
        "page": page,
        "page_size": page_size,
        "total_pages": total_pages,
    }


def create_shared_code(
    db: Session,
    campaign_id: str,
    code: str,
    max_uses: Optional[int] = None,
    expires_at: Optional[str] = None,
    batch_note: str = "",
) -> Dict[str, Any]:
    campaign = db.get(RegistrationCampaign, campaign_id)
    if not campaign:
        raise LookupError("未找到该注册入口")
    clean = (code or "").strip()
    if len(clean) < 3 or len(clean) > 128:
        raise ValueError("通用口令长度需在 3-128 位之间")
    if max_uses is not None and max_uses < 1:
        raise ValueError("可用次数上限必须大于 0（留空表示不限）")
    code_norm = clean.lower()
    exists = db.scalar(
        select(RegistrationCode.id).where(
            RegistrationCode.campaign_id == campaign_id,
            RegistrationCode.code_norm == code_norm,
        )
    )
    if exists:
        raise ValueError(f"注册码「{clean}」在该入口下已存在，可直接在列表中点击「新增额度」复用该注册码")
    if campaign.max_registrations is not None:
        campaign_remaining = max(0, campaign.max_registrations - campaign.used_count)
        if max_uses is None:
            raise ValueError(
                f"当前入口总名额上限为 {campaign.max_registrations}（剩余可用 {campaign_remaining}），口令不能设为不限次数"
            )
        if max_uses > campaign_remaining:
            raise ValueError(
                f"超出入口总额度限制：入口总上限 {campaign.max_registrations}，已用 {campaign.used_count}，剩余可分配 {campaign_remaining}"
            )

    row = RegistrationCode(
        campaign_id=campaign_id,
        code=clean,
        code_norm=code_norm,
        code_type="shared",
        max_uses=max_uses,
        used_count=0,
        is_revoked=False,
        expires_at=parse_optional_datetime(expires_at),
        batch_note=(batch_note or "").strip()[:160],
    )
    db.add(row)
    db.commit()
    db.refresh(row)
    return serialize_code(row)


def update_code(
    db: Session,
    campaign_id: str,
    code_id: int,
    *,
    add_uses: Optional[int] = None,
    max_uses: Optional[int] = None,
    clear_max_uses: bool = False,
    expires_at: Optional[str] = None,
    clear_expires_at: bool = False,
    batch_note: Optional[str] = None,
    version: Optional[str] = None,
) -> Dict[str, Any]:
    db.connection().exec_driver_sql("BEGIN IMMEDIATE")
    campaign = db.get(RegistrationCampaign, campaign_id)
    if not campaign:
        raise LookupError("未找到该注册入口")
    row = db.get(RegistrationCode, code_id)
    if not row or row.campaign_id != campaign_id:
        raise LookupError("未找到该注册码")
    if version is not None and _code_version(row) != version:
        raise HTTPException(409, "注册码状态已变化，请刷新后重试")

    if add_uses is not None:
        if add_uses < 1:
            raise ValueError("新增额度必须大于 0")
        if row.max_uses is None:
            raise ValueError("该注册码当前已是不限次数，无需新增额度")
        new_max_uses: Optional[int] = row.max_uses + add_uses
    elif clear_max_uses:
        new_max_uses = None
    elif max_uses is not None:
        new_max_uses = max_uses
    else:
        new_max_uses = row.max_uses

    if new_max_uses is not None:
        if new_max_uses < 1:
            raise ValueError("可用次数上限必须大于 0")
        if new_max_uses < row.used_count:
            raise ValueError(f"可用次数上限不能小于已使用次数（{row.used_count}）")

    if campaign.max_registrations is not None:
        campaign_remaining = max(0, campaign.max_registrations - campaign.used_count)
        max_allowed = row.used_count + campaign_remaining
        if new_max_uses is None:
            raise ValueError(
                f"当前入口总名额上限为 {campaign.max_registrations}（剩余可用 {campaign_remaining}），注册码不能设为不限次数"
            )
        if new_max_uses > max_allowed:
            raise ValueError(
                f"超出入口总额度限制：入口总上限 {campaign.max_registrations}，已用 {campaign.used_count}，"
                f"剩余可分配 {campaign_remaining}（当前码最多可设为 {max_allowed}）"
            )

    old_max_uses = row.max_uses
    row.max_uses = new_max_uses
    if clear_expires_at:
        row.expires_at = None
    elif expires_at is not None:
        row.expires_at = parse_optional_datetime(expires_at)
    if batch_note is not None:
        row.batch_note = str(batch_note).strip()[:160]

    db.commit()
    db.refresh(row)

    upns = [
        upn
        for upn in db.scalars(
            select(RegistrationRecord.user_principal_name)
            .where(RegistrationRecord.code_id == row.id, RegistrationRecord.status == "success")
            .order_by(desc(RegistrationRecord.created_at))
        ).all()
        if upn
    ]
    serialized = serialize_code(row, upns)
    serialized["_old_max_uses"] = old_max_uses
    return serialized


def batch_generate_codes(
    db: Session,
    campaign_id: str,
    count: int,
    prefix: str = "",
    code_length: int = 10,
    max_uses: int = 1,
    expires_at: Optional[str] = None,
    batch_note: str = "",
) -> Dict[str, Any]:
    campaign = db.get(RegistrationCampaign, campaign_id)
    if not campaign:
        raise LookupError("未找到该注册入口")
    if count < 1 or count > 500:
        raise ValueError("单次批量生成数量需在 1-500 之间")
    if max_uses < 1:
        raise ValueError("单码可用次数必须大于 0")
    clean_prefix = (prefix or "").strip()
    if len(clean_prefix) > 32:
        raise ValueError("前缀长度不能超过 32 位")
    if code_length < 6 or code_length > 24:
        raise ValueError("随机码长度需在 6-24 位之间")

    exp_dt = parse_optional_datetime(expires_at)
    note = (batch_note or "").strip()[:160]
    existing_norms = set(
        db.scalars(
            select(RegistrationCode.code_norm).where(RegistrationCode.campaign_id == campaign_id)
        ).all()
    )

    created_rows: List[RegistrationCode] = []
    attempts = 0
    max_attempts = count * 10
    while len(created_rows) < count and attempts < max_attempts:
        attempts += 1
        candidate = generate_invite_code(clean_prefix, code_length)
        norm = candidate.lower()
        if norm in existing_norms:
            continue
        existing_norms.add(norm)
        created_rows.append(
            RegistrationCode(
                campaign_id=campaign_id,
                code=candidate,
                code_norm=norm,
                code_type="unique",
                max_uses=max_uses,
                used_count=0,
                is_revoked=False,
                expires_at=exp_dt,
                batch_note=note,
            )
        )
    if len(created_rows) < count:
        raise ValueError("生成唯一邀请码失败，请增加随机码长度后重试")

    db.add_all(created_rows)
    db.commit()
    return {
        "created": len(created_rows),
        "codes": [r.code for r in created_rows],
    }


def revoke_codes(db: Session, campaign_id: str, code_ids: List[int], revoked: bool = True, versions=None) -> int:
    if not code_ids:
        return 0
    _check_code_selection(db, campaign_id, code_ids, versions)
    if not db.get(RegistrationCampaign, campaign_id):
        raise LookupError("未找到该注册入口")
    res = db.execute(
        update(RegistrationCode)
        .where(
            RegistrationCode.campaign_id == campaign_id,
            RegistrationCode.id.in_(code_ids),
            RegistrationCode.is_revoked.is_(not revoked),
        )
        .values(is_revoked=bool(revoked))
    )
    db.commit()
    return int(res.rowcount or 0)


def delete_codes(db: Session, campaign_id: str, code_ids: List[int], versions=None) -> int:
    if not code_ids:
        return 0
    _check_code_selection(db, campaign_id, code_ids, versions)
    if not db.get(RegistrationCampaign, campaign_id):
        raise LookupError("未找到该注册入口")
    if db.scalar(select(RegistrationHold.record_id).where(
            RegistrationHold.campaign_id == campaign_id, RegistrationHold.code_id.in_(code_ids)).limit(1)):
        raise HTTPException(409, "所选注册码仍有待核实的注册，请先核实或作废")
    rows = db.scalars(
        select(RegistrationCode).where(
            RegistrationCode.campaign_id == campaign_id,
            RegistrationCode.id.in_(code_ids),
        )
    ).all()
    for row in rows:
        db.delete(row)
    db.commit()
    return len(rows)


def export_codes(
    db: Session,
    campaign_id: str,
    fmt: str = "csv",
    status_filter: Optional[str] = None,
    code_type: Optional[str] = None,
    search: Optional[str] = None,
) -> Tuple[str, str, str]:
    campaign = db.get(RegistrationCampaign, campaign_id)
    if not campaign:
        raise LookupError("未找到该注册入口")
    rows = db.scalars(_filtered_codes(db, campaign_id, status_filter, code_type, search).execution_options(yield_per=500))
    safe_slug = re.sub(r"[^a-zA-Z0-9_-]", "_", campaign.slug)

    try:
        if fmt == "txt":
            content = "\n".join(r.code for r in rows)
            return content, "text/plain; charset=utf-8", f"codes-{safe_slug}.txt"

        buf = io.StringIO()
        writer = csv.writer(buf)
        writer.writerow(["注册码", "类型", "状态", "已用次数", "上限", "过期时间", "批次备注", "创建时间", "最近使用时间"])
        for r in rows:
            st = _compute_code_status(r)
            writer.writerow([
                sanitize_spreadsheet_cell(v)
                for v in (
                    r.code,
                    "通用口令" if r.code_type == "shared" else "独立邀请码",
                    _CODE_STATUS_LABELS.get(st, st),
                    r.used_count,
                    "" if r.max_uses is None else r.max_uses,
                    to_utc_iso(r.expires_at) or "",
                    r.batch_note or "",
                    to_utc_iso(r.created_at) or "",
                    to_utc_iso(r.last_used_at) or "",
                )
            ])
        return "\ufeff" + buf.getvalue(), "text/csv; charset=utf-8", f"codes-{safe_slug}.csv"
    finally:
        rows.close()


def _query_records(
    db: Session,
    campaign_id: Optional[str] = None,
    status_filter: Optional[str] = None,
    search: Optional[str] = None,
):
    stmt = select(RegistrationRecord)
    if campaign_id:
        stmt = stmt.where(RegistrationRecord.campaign_id == campaign_id)
    if status_filter == "review":
        stmt = stmt.where(RegistrationRecord.status.in_(["pending", "partial"]))
    elif status_filter in review.LABELS:
        stmt = stmt.where(RegistrationRecord.status == status_filter)
    if search and search.strip():
        pat = f"%{search.strip()}%"
        stmt = stmt.where(
            or_(
                RegistrationRecord.user_principal_name.ilike(pat),
                RegistrationRecord.display_name.ilike(pat),
                RegistrationRecord.code_snapshot.ilike(pat),
                RegistrationRecord.campaign_name_snapshot.ilike(pat),
                RegistrationRecord.org_name_snapshot.ilike(pat),
                RegistrationRecord.ip_address.ilike(pat),
                RegistrationRecord.message.ilike(pat),
            )
        )
    return stmt


def list_records(
    db: Session,
    campaign_id: Optional[str] = None,
    status_filter: Optional[str] = None,
    search: Optional[str] = None,
    page: int = 1,
    page_size: int = 50,
) -> Dict[str, Any]:
    stmt = _query_records(db, campaign_id, status_filter, search)
    count_stmt = select(func.count()).select_from(stmt.subquery())
    total = int(db.scalar(count_stmt) or 0)
    page = max(1, page)
    page_size = max(1, min(page_size, 200))
    total_pages = max(1, (total + page_size - 1) // page_size)
    offset = (page - 1) * page_size
    rows = db.scalars(stmt.order_by(desc(RegistrationRecord.created_at), desc(RegistrationRecord.id)).offset(offset).limit(page_size)).all()
    pending_ids = [r.id for r in rows if r.status in ("pending", "partial")]
    holds = {h.record_id: h for h in db.scalars(select(RegistrationHold).where(
        RegistrationHold.record_id.in_(pending_ids)
    ))} if pending_ids else {}
    return {
        "items": [serialize_record(r, holds.get(r.id)) for r in rows],
        "total": total,
        "page": page,
        "page_size": page_size,
        "total_pages": total_pages,
    }


def export_records_csv(
    db: Session,
    campaign_id: Optional[str] = None,
    status_filter: Optional[str] = None,
    search: Optional[str] = None,
) -> str:
    stmt = _query_records(db, campaign_id, status_filter, search)
    rows = db.scalars(stmt.order_by(desc(RegistrationRecord.created_at), desc(RegistrationRecord.id))).all()
    buf = io.StringIO()
    writer = csv.writer(buf)
    writer.writerow(["时间", "注册入口", "目标组织", "邮箱账号 (UPN)", "显示名", "注册码", "状态", "说明", "来源 IP"])
    for r in rows:
        writer.writerow([
            sanitize_spreadsheet_cell(v)
            for v in (
                to_utc_iso(r.created_at) or "",
                r.campaign_name_snapshot,
                r.org_name_snapshot,
                r.user_principal_name,
                r.display_name,
                r.code_snapshot,
                review.LABELS.get(r.status, "待核实"),
                r.message or "",
                r.ip_address or "",
            )
        ])
    return "\ufeff" + buf.getvalue()


# ---------------------------------------------------------------------------
# Public Registration Helpers
# ---------------------------------------------------------------------------


def _validate_prefix_and_domain(
    campaign: RegistrationCampaign,
    prefix_raw: str,
    domain_raw: str,
) -> Tuple[str, str, Optional[str]]:
    allowed_domains = _json_list(campaign.allowed_domains_json)
    if not allowed_domains:
        return "", "", "该注册入口尚未配置可用域名"
    domain = (domain_raw or campaign.default_domain or allowed_domains[0]).strip().lower()
    if domain not in {d.lower() for d in allowed_domains}:
        return "", "", "所选域名不在允许范围内"

    prefix = (prefix_raw or "").strip()
    if not prefix:
        return "", domain, "请输入邮箱前缀"
    if len(prefix) < campaign.prefix_min_len:
        return prefix, domain, f"邮箱前缀长度至少为 {campaign.prefix_min_len} 位"
    if len(prefix) > campaign.prefix_max_len:
        return prefix, domain, f"邮箱前缀长度不能超过 {campaign.prefix_max_len} 位"
    if not _PREFIX_CHARS_RE.match(prefix):
        return prefix, domain, "邮箱前缀仅支持英文字母、数字、点号(.)、下划线(_)和连字符(-)"
    if prefix.startswith(".") or prefix.endswith(".") or ".." in prefix:
        return prefix, domain, "邮箱前缀不能以点号开头或结尾，也不能包含连续点号"
    if not prefix[0].isalnum() or not prefix[-1].isalnum():
        return prefix, domain, "邮箱前缀需以字母或数字开头和结尾"

    reserved = {r.lower() for r in _json_list(campaign.reserved_prefixes_json)}
    if prefix.lower() in reserved:
        return prefix, domain, "该邮箱前缀为系统保留词，请更换"

    return prefix, domain, None


def _lookup_valid_code(db: Session, campaign_id: str, code_raw: str) -> Optional[RegistrationCode]:
    norm = (code_raw or "").strip().lower()
    if not norm:
        return None
    row = db.scalar(
        select(RegistrationCode).where(
            RegistrationCode.campaign_id == campaign_id,
            RegistrationCode.code_norm == norm,
        )
    )
    if not row:
        return None
    if _compute_code_status(row) in ("revoked", "expired", "exhausted"):
        return None
    return row


async def _get_initial_domain(org_id: str) -> Optional[str]:
    """Return the tenant's initial *.onmicrosoft.com / *.onmschina.cn domain from cached org domains."""
    try:
        dom_info = await get_org_domains(org_id, force_refresh=False)
        domains = dom_info.get("domains") or []
        for d in domains:
            if d.get("is_initial") and d.get("id"):
                return str(d["id"]).strip().lower()
        for d in domains:
            did = str(d.get("id") or "").strip().lower()
            if did.endswith(".onmicrosoft.com") or did.endswith(".partner.onmschina.cn"):
                return did
    except Exception:
        pass
    return None


async def _check_upn_exists_in_graph(
    creds: GraphCredentials,
    org_id: str,
    upn: str,
    prefix: str = "",
) -> Tuple[bool, Optional[str]]:
    """Return (exists, reason) checking users, proxyAddresses, mailNickname, groups, and recycle bin."""
    upn_lower = upn.lower()
    domain_lower = upn_lower.split("@", 1)[1] if "@" in upn_lower else ""
    nick = _safe_mail_nickname(prefix or upn_lower.split("@", 1)[0]).lower()
    safe_upn = upn_lower.replace("'", "''")
    safe_nick = nick.replace("'", "''")

    initial_domain = await _get_initial_domain(org_id)
    initial_upn = (
        f"{nick}@{initial_domain}"
        if initial_domain and initial_domain != domain_lower
        else None
    )
    safe_init_upn = initial_upn.replace("'", "''") if initial_upn else None

    # 1. Active users (UPN, mail, mailNickname, proxyAddresses including initial domain)
    user_clauses = [
        f"userPrincipalName eq '{safe_upn}'",
        f"mail eq '{safe_upn}'",
        f"mailNickname eq '{safe_nick}'",
        f"proxyAddresses/any(c:c eq 'smtp:{safe_upn}')",
    ]
    if safe_init_upn:
        user_clauses.append(f"userPrincipalName eq '{safe_init_upn}'")
        user_clauses.append(f"proxyAddresses/any(c:c eq 'smtp:{safe_init_upn}')")

    try:
        resp = await graph_client.request(
            creds,
            "GET",
            "/users",
            params={"$filter": " or ".join(user_clauses), "$select": "id", "$top": "1"},
        )
        if isinstance(resp, dict) and resp.get("value"):
            return True, "该邮箱前缀已被占用，请更换"
    except GraphAPIError as exc:
        if exc.status_code == 400:
            # Fallback to simpler UPN/mail/proxyAddresses filter if tenant rejects mailNickname clause
            for simple_flt in (
                f"userPrincipalName eq '{safe_upn}' or mail eq '{safe_upn}' or proxyAddresses/any(c:c eq 'smtp:{safe_upn}')",
                f"mailNickname eq '{safe_nick}'",
            ):
                try:
                    sub = await graph_client.request(
                        creds, "GET", "/users", params={"$filter": simple_flt, "$select": "id", "$top": "1"}
                    )
                    if isinstance(sub, dict) and sub.get("value"):
                        return True, "该邮箱前缀已被占用，请更换"
                except GraphAPIError as sub_exc:
                    if sub_exc.status_code != 400:
                        raise
        else:
            raise

    # 2. Mail-enabled groups / M365 groups / shared mailboxes (best-effort)
    group_clauses = [
        f"mail eq '{safe_upn}'",
        f"mailNickname eq '{safe_nick}'",
        f"proxyAddresses/any(c:c eq 'smtp:{safe_upn}')",
    ]
    if safe_init_upn:
        group_clauses.append(f"proxyAddresses/any(c:c eq 'smtp:{safe_init_upn}')")
    try:
        grp_resp = await graph_client.request(
            creds,
            "GET",
            "/groups",
            params={"$filter": " or ".join(group_clauses), "$select": "id", "$top": "1"},
        )
        if isinstance(grp_resp, dict) and grp_resp.get("value"):
            return True, "该邮箱前缀已被租户内的邮件组或共享邮箱占用，请更换"
    except GraphAPIError as exc:
        if exc.status_code not in (400, 403):
            raise

    # 3. 30-day deleted users recycle bin
    try:
        del_flt = f"userPrincipalName eq '{safe_upn}' or mail eq '{safe_upn}' or mailNickname eq '{safe_nick}'"
        del_resp = await graph_client.request(
            creds,
            "GET",
            "/directory/deletedItems/microsoft.graph.user",
            params={"$filter": del_flt, "$select": "id", "$top": "1"},
        )
        if isinstance(del_resp, dict) and del_resp.get("value"):
            return True, "该邮箱前缀处于回收站保留期内，请更换"
    except GraphAPIError as exc:
        if exc.status_code == 400:
            deleted = await list_deleted_users(org_id, force_refresh=False)
            for d in deleted:
                d_upn = re.sub(r"^[0-9a-f]{32}", "", (d.get("user_principal_name") or "").lower())
                d_mail = (d.get("mail") or "").lower()
                d_nick = (d.get("mail_nickname") or "").lower()
                d_local = d_upn.split("@", 1)[0] if "@" in d_upn else d_upn
                if d_upn == upn_lower or d_mail == upn_lower or (nick and (d_local == nick or d_nick == nick)):
                    return True, "该邮箱前缀处于回收站保留期内，请更换"
        else:
            raise

    # 4. Deleted groups recycle bin (best-effort)
    try:
        del_grp_resp = await graph_client.request(
            creds,
            "GET",
            "/directory/deletedItems/microsoft.graph.group",
            params={"$filter": f"mail eq '{safe_upn}' or mailNickname eq '{safe_nick}'", "$select": "id", "$top": "1"},
        )
        if isinstance(del_grp_resp, dict) and del_grp_resp.get("value"):
            return True, "该邮箱前缀与回收站中的邮件组冲突，请更换"
    except GraphAPIError:
        pass

    return False, None


def _write_record_and_audit(
    *,
    campaign_id: Optional[str],
    campaign_name: str,
    code_id: Optional[int],
    code_snapshot: str,
    org_id: Optional[str],
    org_name: str,
    upn: str,
    display_name: str,
    sku_ids: List[str],
    status_val: str,
    message: str,
    ip_address: str,
) -> None:
    with db_session() as db:
        db.add(
            RegistrationRecord(
                campaign_id=campaign_id,
                campaign_name_snapshot=campaign_name,
                code_id=code_id,
                code_snapshot=code_snapshot,
                org_id=org_id,
                org_name_snapshot=org_name,
                user_principal_name=upn,
                display_name=display_name,
                assigned_sku_ids_json=json.dumps(sku_ids, ensure_ascii=False),
                status=status_val,
                message=(message or "")[:2000],
                ip_address=ip_address,
            )
        )
        record_audit(
            "self_register",
            "用户自助注册成功" if status_val == "success" else "用户自助注册失败",
            status="success" if status_val == "success" else "failed",
            actor="public",
            org_id=org_id,
            org_name=org_name,
            target=upn,
            detail=f"入口: {campaign_name} | {message}"[:2000],
            ip_address=ip_address,
            db=db,
        )


# ---------------------------------------------------------------------------
# Public Endpoints Logic
# ---------------------------------------------------------------------------


def get_public_campaign_info(db: Session, slug: str) -> Dict[str, Any]:
    clean_slug = (slug or "").strip().lower()
    campaign = db.scalar(select(RegistrationCampaign).where(RegistrationCampaign.slug == clean_slug))
    if not campaign:
        raise LookupError("注册页面不存在")
    org_exists = bool(campaign.org_id and db.get(Organization, campaign.org_id) is not None)
    available, status_code, status_reason = compute_campaign_availability(campaign, org_exists)
    site_key, secret_plain = get_turnstile_config(db)
    turnstile_active = bool(campaign.turnstile_enabled and site_key and secret_plain)
    if available and campaign.turnstile_enabled and not turnstile_active:
        available, status_code, status_reason = False, "verification_missing", "人机验证服务未配置，请联系管理员"
    return {
        "slug": campaign.slug,
        "available": available,
        "status": status_code,
        "status_message": status_reason,
        "public_title": campaign.public_title or campaign.name,
        "public_description": campaign.public_description or "",
        "allowed_domains": _json_list(campaign.allowed_domains_json),
        "default_domain": campaign.default_domain,
        "password_mode": campaign.password_mode,
        "force_change_password": campaign.force_change_password,
        "display_name_mode": campaign.display_name_mode,
        "prefix_min_len": campaign.prefix_min_len,
        "prefix_max_len": campaign.prefix_max_len,
        "turnstile_enabled": turnstile_active,
        "turnstile_site_key": site_key if turnstile_active else "",
    }


_availability = TTLCache(max_entries=128)


async def check_prefix_availability(
    slug: str,
    code_raw: str,
    prefix_raw: str,
    domain_raw: str,
    client_ip: str,
) -> Dict[str, Any]:
    public_check_rate_limiter.check(client_ip)
    public_invalid_code_rate_limiter.check(client_ip)
    public_check_rate_limiter.record_failure(client_ip)

    clean_slug = (slug or "").strip().lower()
    with db_session() as db:
        campaign = db.scalar(select(RegistrationCampaign).where(RegistrationCampaign.slug == clean_slug))
        if not campaign:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="注册页面不存在")
        org_exists = bool(campaign.org_id and db.get(Organization, campaign.org_id) is not None)
        available, _, reason = compute_campaign_availability(campaign, org_exists)
        if not available:
            raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=reason or "当前入口暂不可用")
        if campaign.turnstile_enabled and not all(get_turnstile_config(db)):
            raise HTTPException(503, "人机验证服务未配置，请联系管理员")
        code_row = _lookup_valid_code(db, campaign.id, code_raw)
        if not code_row:
            public_invalid_code_rate_limiter.record_failure(client_ip)
            raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="注册码无效或已失效")
        org_id = campaign.org_id or ""
        prefix, domain, rule_err = _validate_prefix_and_domain(campaign, prefix_raw, domain_raw)

    upn = f"{prefix}@{domain}" if prefix and domain else ""
    if rule_err:
        return {"available": False, "upn": upn, "reason": rule_err}

    try:
        creds, _ = get_org_credentials(org_id)
        # Share only a simultaneous advisory lookup, never a submission check.
        exists, conflict_reason = await get_or_load_async(
            _availability, f"{org_id}:{creds.config_version}:{upn.lower()}", 0,
            lambda: _check_upn_exists_in_graph(creds, org_id, upn, prefix=prefix),
        )
        if exists:
            return {"available": False, "upn": upn, "reason": conflict_reason}
        return {"available": True, "upn": upn, "reason": None}
    except ValueError as exc:
        raise HTTPException(status_code=status.HTTP_503_SERVICE_UNAVAILABLE, detail="目标组织暂不可用，请联系管理员") from exc
    except GraphAPIError as exc:
        raise HTTPException(status_code=status.HTTP_502_BAD_GATEWAY, detail=f"查重服务暂时不可用: {exc.message}") from exc


async def submit_public_registration(
    slug: str,
    code_raw: str,
    prefix_raw: str,
    domain_raw: str,
    display_name_raw: Optional[str],
    password_raw: Optional[str],
    turnstile_token: Optional[str],
    client_ip: str,
    operation_id: Optional[str] = None,
) -> Dict[str, Any]:
    public_submit_rate_limiter.check(client_ip)
    public_check_rate_limiter.check(client_ip)
    public_invalid_code_rate_limiter.check(client_ip)
    public_check_rate_limiter.record_failure(client_ip)

    clean_slug = (slug or "").strip().lower()
    with db_session() as db:
        campaign = db.scalar(select(RegistrationCampaign).where(RegistrationCampaign.slug == clean_slug))
        if not campaign:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="注册页面不存在")
        org = db.get(Organization, campaign.org_id) if campaign.org_id else None
        available, _, reason = compute_campaign_availability(campaign, org is not None)
        if not available or org is None:
            raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=reason or "当前入口暂不可用")

        site_key, secret_plain = get_turnstile_config(db)
        need_turnstile = bool(campaign.turnstile_enabled)
        if need_turnstile and not (site_key and secret_plain):
            raise HTTPException(503, "人机验证服务未配置，请联系管理员")
        code_row = _lookup_valid_code(db, campaign.id, code_raw)
        if not code_row:
            public_invalid_code_rate_limiter.record_failure(client_ip)
            raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="注册码无效或已失效")

        prefix, domain, rule_err = _validate_prefix_and_domain(campaign, prefix_raw, domain_raw)
        if rule_err:
            raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=rule_err)

        expected_config = review.campaign_config(campaign)
        campaign_id = campaign.id
        campaign_name = campaign.name
        code_id = code_row.id
        code_snapshot = code_row.code
        org_id = org.id
        org_name = org.name
        cloud_env = org.cloud_env
        sku_ids = _json_list(campaign.sku_ids_json)
        check_quota = campaign.check_license_quota
        usage_loc_cfg = (campaign.usage_location or "").strip().upper()
        password_mode = campaign.password_mode
        force_change = bool(campaign.force_change_password)
        display_name_mode = campaign.display_name_mode
        success_message = campaign.success_message or ""

    # Turnstile verification
    if need_turnstile:
        if not (site_key and secret_plain):
            raise HTTPException(status_code=status.HTTP_503_SERVICE_UNAVAILABLE, detail="人机验证服务未配置，请联系管理员")
        if not (turnstile_token or "").strip():
            raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="请先完成人机验证")
        ok = await verify_turnstile_token(turnstile_token.strip(), client_ip, secret_plain)
        if not ok:
            raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="人机验证未通过，请重试")

    # Display name validation
    disp = (display_name_raw or "").strip()
    if display_name_mode == "hidden":
        display_name = prefix
    elif display_name_mode == "required":
        if not disp:
            raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="请填写显示名称")
        display_name = disp[:128]
    else:
        display_name = disp[:128] if disp else prefix

    # Password validation / generation
    if password_mode == "user_defined":
        raw_pw = password_raw or ""
        if raw_pw != raw_pw.strip():
            raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="密码首尾不能包含空格")
        valid_pw, pw_err = check_password_complexity(raw_pw)
        if not valid_pw:
            raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=pw_err or "密码不符合复杂度要求")
        initial_password = raw_pw
    else:
        initial_password = generate_strong_password(14)

    upn = f"{prefix}@{domain}"
    try:
        creds, _ = get_org_credentials(org_id)
    except ValueError as exc:
        raise HTTPException(status_code=status.HTTP_503_SERVICE_UNAVAILABLE, detail="目标组织暂不可用，请联系管理员") from exc

    # Verify license stock before consuming quota or creating user
    if check_quota and sku_ids:
        try:
            skus = await get_org_skus(org_id, force_refresh=False)
            sku_by_id = {s.get("sku_id"): s for s in skus if s.get("sku_id")}
            if any(
                sid not in sku_by_id or int(sku_by_id[sid].get("available") or 0) <= 2
                for sid in sku_ids
            ):
                skus = await get_org_skus(org_id, force_refresh=True)
                sku_by_id = {s.get("sku_id"): s for s in skus if s.get("sku_id")}
            for sid in sku_ids:
                info = sku_by_id.get(sid)
                if not info or info.get("capability_status") not in ("Enabled", "Warning") or int(info.get("available") or 0) <= 0:
                    _write_record_and_audit(
                        campaign_id=campaign_id,
                        campaign_name=campaign_name,
                        code_id=code_id,
                        code_snapshot=code_snapshot,
                        org_id=org_id,
                        org_name=org_name,
                        upn=upn,
                        display_name=display_name,
                        sku_ids=sku_ids,
                        status_val="failed",
                        message="默认许可余量不足，已提前拦截（未消耗注册码）",
                        ip_address=client_ip,
                    )
                    raise HTTPException(
                        status_code=status.HTTP_409_CONFLICT,
                        detail="当前可用许可余量不足，暂无法完成注册，请联系管理员",
                    )
        except HTTPException:
            raise
        except GraphAPIError as exc:
            raise HTTPException(
                status_code=status.HTTP_502_BAD_GATEWAY,
                detail=f"检查许可余量失败，请稍后重试: {exc.message}",
            ) from exc

    # Pre-check UPN uniqueness to avoid burning quota or hitting Graph errors
    try:
        exists, conflict_reason = await _check_upn_exists_in_graph(creds, org_id, upn, prefix=prefix)
        if exists:
            raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail=conflict_reason or "该邮箱前缀已被占用")
    except HTTPException:
        raise
    except GraphAPIError as exc:
        raise HTTPException(
            status_code=status.HTTP_502_BAD_GATEWAY,
            detail=f"校验邮箱可用性失败，请稍后重试: {exc.message}",
        ) from exc

    # Verify domain against tenant verified domains
    try:
        verified = {
            d["id"].lower()
            for d in (await get_org_domains(org_id))["domains"]
            if d.get("is_verified")
        }
        if domain.lower() not in verified:
            raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="所选域名尚未完成组织验证，请联系管理员")
    except HTTPException:
        raise
    except GraphAPIError as exc:
        raise HTTPException(status_code=status.HTTP_502_BAD_GATEWAY, detail=f"读取域名配置失败: {exc.message}") from exc

    try:
        loc = usage_loc_cfg or await get_tenant_country_code(creds)
    except GraphAPIError as exc:
        raise HTTPException(503, "暂时无法确认使用地区，请联系管理员。注册码未消耗。") from exc
    payload = {
        "accountEnabled": True, "userType": "Member", "displayName": display_name,
        "mailNickname": _safe_mail_nickname(prefix), "userPrincipalName": upn,
        "usageLocation": loc,
        "passwordProfile": {"forceChangePasswordNextSignIn": force_change, "password": initial_password},
    }
    record_id = review.reserve(RegistrationRecord(
        campaign_id=campaign_id, campaign_name_snapshot=campaign_name, code_id=code_id,
        code_snapshot=code_snapshot, org_id=org_id, org_name_snapshot=org_name,
        user_principal_name=upn, display_name=display_name, ip_address=client_ip,
        assigned_sku_ids_json=json.dumps(sku_ids), status="pending", message="正在创建账号",
    ), creds, expected_config, operation_id)
    public_submit_rate_limiter.record_failure(client_ip)

    try:
        created = await graph_client.request(creds, "POST", "/users", json_body=payload)
        uid = created.get("id") if isinstance(created, dict) else None
        if not uid:
            raise GraphAPIError("创建结果待核实", error_code="WriteUncertain")
    except BaseException as exc:
        if (isinstance(exc, GraphAPIError) and exc.error_code != "WriteUncertain"
                and 400 <= (exc.status_code or 0) < 500 and exc.status_code != 408):
            review.settle(record_id, "账号未创建，已退回名额。" + exc.message, refund=True)
            if "already exists" in exc.message.lower() or exc.status_code == 409:
                raise HTTPException(409, "该邮箱前缀已被占用，请更换后重试") from exc
            if exc.status_code == 400 and any(x in exc.message.lower() for x in ("password", "complexity")):
                raise HTTPException(400, "密码不符合微软安全策略，请更换更复杂的密码重试") from exc
            raise HTTPException(502, "未能创建账号，注册码未消耗。请稍后再试或联系管理员。") from exc
        review.checkpoint(record_id, "unknown", "账号创建结果待核实，名额已保留。")
        if not isinstance(exc, Exception):
            raise
        raise HTTPException(409, "账号创建结果待核实，已保留注册码。请勿重复提交，请联系管理员。") from exc

    if sku_ids:
        review.checkpoint(record_id, "licensing", "账号已创建，正在分配许可", object_id=uid)
        try:
            await assign_licenses_with_retry(creds, uid, add_sku_ids=sku_ids, newly_created=True)
        except BaseException as exc:
            confirmed = (isinstance(exc, GraphAPIError) and exc.error_code != "WriteUncertain"
                         and 400 <= (exc.status_code or 0) < 500 and exc.status_code != 408)
            msg = "账号已创建，许可分配失败。" + exc.message if confirmed else "账号已创建，许可结果待核实。"
            review.checkpoint(record_id, "missing" if confirmed else "unknown", msg)
            invalidate_org_user_cache(org_id)
            if not isinstance(exc, Exception):
                raise
            raise HTTPException(409, "账号已创建，许可尚未确认。已保留注册码，请勿重复提交，请联系管理员。") from exc

    review.settle(record_id, "注册成功并已分配默认许可" if sku_ids else "注册成功（未配置默认许可）")

    login_url = "https://portal.partner.microsoftonline.cn" if cloud_env == "china" else "https://portal.office.com"
    return {
        "user_principal_name": upn,
        "display_name": display_name,
        "password": initial_password if password_mode == "auto_generate" else None,
        "password_mode": password_mode,
        "force_change_password": force_change,
        "cloud_env": cloud_env,
        "login_url": login_url,
        "success_message": success_message,
    }
