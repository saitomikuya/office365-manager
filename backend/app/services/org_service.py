import asyncio
import base64
import csv
import io
import json
import time
import uuid
from datetime import datetime, timedelta, timezone
from typing import Any, Dict, List, Optional, Tuple

from sqlalchemy import delete, func, select
from sqlalchemy.orm import Session

from app.core.security import cipher, sanitize_spreadsheet_cell
from app.db.database import db_session
from app.db.models import BatchTask, BatchTaskItem, Organization, OrganizationSnapshot, RegistrationCampaign, RegistrationHold, SystemSetting, to_utc_iso, utcnow
from app.services.cache import get_or_load_async, invalidate_org_cache, org_cache
from app.services.graph_client import GraphAPIError, GraphCredentials, graph_client
from app.services.sku_service import get_sku_map
from app.services.overview import config_version, list_overview, mark_unavailable, refresh_counts, save_snapshot
from app.services.fleet import start_scan

CAPABILITY_STATUS_LABELS: Dict[str, str] = {
    "Enabled": "活动",
    "Warning": "警告",
    "Suspended": "已禁用",
    "Deleted": "已删除",
    "LockedOut": "已锁定",
    "Expired": "已过期",
    "Unknown": "未知",
}


def serialize_org(org: Organization) -> Dict[str, Any]:
    """Serialize an organization without ever exposing client_secret."""
    return {
        "id": org.id,
        "name": org.name,
        "cloud_env": org.cloud_env,
        "cloud_env_label": "世纪互联" if org.cloud_env == "china" else "国际版",
        "tenant_id": org.tenant_id,
        "client_id": org.client_id,
        "notes": org.notes or "",
        "api_status": org.api_status,
        "api_last_error": org.api_last_error,
        "api_latency_ms": org.api_latency_ms,
        "api_checked_at": to_utc_iso(org.api_checked_at),
        "permission_status": org.permission_status,
        "permission_checked_at": to_utc_iso(org.permission_checked_at),
        "created_at": to_utc_iso(org.created_at),
        "updated_at": to_utc_iso(org.updated_at),
    }


def get_org_credentials(org_id: str) -> Tuple[GraphCredentials, str]:
    """Load and decrypt organization credentials in a short-lived DB session."""
    with db_session() as db:
        org = db.get(Organization, org_id)
        if not org:
            raise ValueError("未找到指定组织")
        secret = cipher.decrypt(org.client_secret_enc)
        creds = GraphCredentials(
            org_id=org.id,
            cloud_env=org.cloud_env,
            tenant_id=org.tenant_id,
            client_id=org.client_id,
            client_secret=secret,
            config_version=config_version(org),
        )
        return creds, org.name


def get_alert_settings(db: Session) -> Dict[str, int]:
    keys = ["license_low_threshold", "license_low_percent", "license_expiry_warning_days"]
    rows = db.scalars(select(SystemSetting).where(SystemSetting.key.in_(keys))).all()
    values = {r.key: r.value for r in rows}

    def _int(key: str, default: int) -> int:
        try:
            return max(0, int(values.get(key, default)))
        except (ValueError, TypeError):
            return default

    return {
        "low_threshold": _int("license_low_threshold", 5),
        "low_percent": _int("license_low_percent", 10),
        "expiry_days": _int("license_expiry_warning_days", 30),
    }


class DuplicateTenantWarningError(ValueError):
    """Raised when saving another org with the same tenant_id in the same cloud without explicit confirmation."""


def _check_duplicate_org_credentials(
    db: Session,
    cloud_env: str,
    tenant_id: str,
    client_id: str,
    exclude_org_id: Optional[str] = None,
    allow_duplicate_tenant: bool = False,
) -> None:
    stmt = select(Organization).where(
        Organization.cloud_env == cloud_env,
        func.lower(Organization.tenant_id) == tenant_id.strip().lower(),
    )
    if exclude_org_id:
        stmt = stmt.where(Organization.id != exclude_org_id)
    same_tenant_orgs = list(db.scalars(stmt).all())
    if not same_tenant_orgs:
        return

    norm_cid = client_id.strip().lower()
    for other in same_tenant_orgs:
        if other.client_id.strip().lower() == norm_cid:
            raise ValueError(f"相同的 API 配置（Tenant ID + Client ID）已存在于组织「{other.name}」，请勿重复添加")

    if not allow_duplicate_tenant:
        names = "、".join(o.name for o in same_tenant_orgs[:3])
        raise DuplicateTenantWarningError(
            f"相同租户（Tenant ID）已存在于组织「{names}」，如确认需使用不同应用凭证接入请勾选确认后重试"
        )


def create_organization(
    db: Session,
    name: str,
    cloud_env: str,
    tenant_id: str,
    client_id: str,
    client_secret: str,
    notes: str = "",
    allow_duplicate_tenant: bool = False,
) -> Organization:
    name = name.strip()
    tenant_id = tenant_id.strip()
    client_id = client_id.strip()
    cloud_env = (cloud_env or "global").strip().lower()
    if cloud_env not in ("global", "china"):
        raise ValueError("cloud_env 仅支持 global 或 china")
    if not all([name, tenant_id, client_id, client_secret]):
        raise ValueError("组织名称、Tenant ID、Client ID 和 Client Secret 均为必填")
    if tenant_id.lower() == "none":
        raise ValueError("Tenant ID 无效")

    existing = db.scalar(select(Organization).where(Organization.name == name))
    if existing:
        raise ValueError(f"组织名称「{name}」已存在")

    _check_duplicate_org_credentials(
        db,
        cloud_env=cloud_env,
        tenant_id=tenant_id,
        client_id=client_id,
        allow_duplicate_tenant=allow_duplicate_tenant,
    )

    org = Organization(
        id=str(uuid.uuid4()),
        name=name,
        cloud_env=cloud_env,
        tenant_id=tenant_id,
        client_id=client_id,
        client_secret_enc=cipher.encrypt(client_secret),
        notes=notes.strip() if notes else "",
        api_status="untested",
    )
    db.add(org)
    db.commit()
    db.refresh(org)
    return org


def update_organization(
    db: Session,
    org_id: str,
    name: Optional[str] = None,
    cloud_env: Optional[str] = None,
    tenant_id: Optional[str] = None,
    client_id: Optional[str] = None,
    client_secret: Optional[str] = None,
    notes: Optional[str] = None,
    allow_duplicate_tenant: bool = False,
) -> Organization:
    org = db.get(Organization, org_id)
    if not org:
        raise ValueError("未找到指定组织")

    creds_changed = False
    identity_changed = False
    if name is not None:
        clean_name = name.strip()
        if not clean_name:
            raise ValueError("组织名称不能为空")
        if clean_name != org.name:
            dup = db.scalar(select(Organization).where(Organization.name == clean_name))
            if dup:
                raise ValueError(f"组织名称「{clean_name}」已存在")
            org.name = clean_name
    if cloud_env is not None:
        env = cloud_env.strip().lower()
        if env not in ("global", "china"):
            raise ValueError("cloud_env 仅支持 global 或 china")
        if env != org.cloud_env:
            org.cloud_env = env
            creds_changed = True
            identity_changed = True
    if tenant_id is not None:
        clean_tid = tenant_id.strip()
        if not clean_tid or clean_tid.lower() == "none":
            raise ValueError("Tenant ID 无效")
        if clean_tid != org.tenant_id:
            org.tenant_id = clean_tid
            creds_changed = True
            identity_changed = True
    if client_id is not None:
        clean_cid = client_id.strip()
        if not clean_cid:
            raise ValueError("Client ID 不能为空")
        if clean_cid != org.client_id:
            org.client_id = clean_cid
            creds_changed = True
            identity_changed = True
    if client_secret is not None and client_secret.strip():
        org.client_secret_enc = cipher.encrypt(client_secret.strip())
        creds_changed = True
    if notes is not None:
        org.notes = notes.strip()

    if identity_changed:
        if db.scalar(select(RegistrationHold.record_id).where(RegistrationHold.org_id == org_id).limit(1)):
            raise ValueError("请先核实此组织的注册记录，再更换租户或应用")
        _check_duplicate_org_credentials(
            db,
            cloud_env=org.cloud_env,
            tenant_id=org.tenant_id,
            client_id=org.client_id,
            exclude_org_id=org.id,
            allow_duplicate_tenant=allow_duplicate_tenant,
        )

        for campaign in db.scalars(select(RegistrationCampaign).where(RegistrationCampaign.org_id == org_id)):
            campaign.enabled = False
            campaign.updated_at = utcnow()

    if creds_changed:
        check_org_tasks(db, org_id)
        org.api_status = "untested"
        org.api_last_error = None
        org.api_latency_ms = None
        org.api_checked_at = None
        org.permission_status = None
        org.permission_checked_at = None
        db.execute(delete(OrganizationSnapshot).where(OrganizationSnapshot.org_id == org_id))

    org.updated_at = utcnow()
    db.commit()
    if creds_changed:
        graph_client.invalidate_org_token(org.id)
        invalidate_org_cache(org.id)
    else:
        org_cache.delete(f"{org.id}:summary")
    db.refresh(org)
    return org


def unresolved_tasks():
    return select(BatchTaskItem.task_id).where(
        (func.json_extract(BatchTaskItem.extra_json, "$.uncertain") == 1)
        | (func.json_extract(BatchTaskItem.extra_json, "$.in_flight") == 1),
    )


def check_org_tasks(db: Session, org_id: str) -> None:
    unresolved = db.scalar(select(BatchTask.id).where(
        BatchTask.org_id == org_id, BatchTask.id.in_(unresolved_tasks()),
    ).limit(1))
    if unresolved is not None:
        raise ValueError(f"任务 #{unresolved} 有处理中或待核实记录，请先核对再修改组织")
    linked = db.scalar(select(BatchTask.id).where(BatchTask.org_id == org_id,
                       BatchTask.status.in_(["pending", "paused", "running"])).limit(1))
    if linked is not None:
        raise ValueError(f"请先完成或终止关联任务 #{linked}，再更改组织凭证或移除组织")


def delete_organization(db: Session, org_id: str) -> Optional[str]:
    org = db.get(Organization, org_id)
    if not org:
        return None
    name = org.name
    if db.scalar(select(RegistrationHold.record_id).where(RegistrationHold.org_id == org_id).limit(1)):
        raise ValueError("此组织仍有待核实的注册记录，暂时无法移除")
    check_org_tasks(db, org_id)
    db.delete(org)
    db.commit()
    graph_client.invalidate_org_token(org_id)
    invalidate_org_cache(org_id)
    return name


async def test_organization(org_id: str) -> Dict[str, Any]:
    creds, _name = get_org_credentials(org_id)
    with db_session() as db:
        existing = db.get(Organization, org_id)
        prev_status = existing.api_status if existing else "untested"

    start = time.monotonic()
    api_status = "error"
    err_msg: Optional[str] = None
    latency_ms: Optional[int] = None

    try:
        if prev_status != "ok":
            graph_client.invalidate_org_token(org_id)
            invalidate_org_cache(org_id)
        await graph_client.request(creds, "GET", "/subscribedSkus", params={"$select": "skuId"})
        latency_ms = int((time.monotonic() - start) * 1000)
        api_status = "ok"
    except GraphAPIError as exc:
        latency_ms = int((time.monotonic() - start) * 1000)
        err_msg = exc.message
        graph_client.invalidate_org_token(org_id)
        invalidate_org_cache(org_id)
    except Exception as exc:
        latency_ms = int((time.monotonic() - start) * 1000)
        err_msg = str(exc)
        graph_client.invalidate_org_token(org_id)
        invalidate_org_cache(org_id)

    with db_session() as db:
        org = db.get(Organization, org_id)
        if org and config_version(org) == creds.config_version:
            org.api_status = api_status
            org.api_last_error = err_msg
            org.api_latency_ms = latency_ms
            org.api_checked_at = utcnow()
            db.flush()
            return serialize_org(org)
    raise ValueError("未找到指定组织")


async def test_credentials(
    cloud_env: str,
    tenant_id: str,
    client_id: str,
    client_secret: Optional[str] = None,
    org_id: Optional[str] = None,
) -> Dict[str, Any]:
    env = (cloud_env or "global").strip().lower()
    if env not in ("global", "china"):
        raise ValueError("cloud_env 仅支持 global 或 china")
    tid = (tenant_id or "").strip()
    cid = (client_id or "").strip()
    secret = (client_secret or "").strip()
    if not tid or tid.lower() == "none" or not cid:
        raise ValueError("Tenant ID 和 Client ID 为必填")
    if not secret:
        if not org_id:
            raise ValueError("Client Secret 为必填")
        with db_session() as db:
            org = db.get(Organization, org_id)
            if not org:
                raise LookupError("未找到指定组织")
            secret = cipher.decrypt(org.client_secret_enc)

    probe_id = f"probe:{uuid.uuid4()}"
    creds = GraphCredentials(
        org_id=probe_id,
        cloud_env=env,
        tenant_id=tid,
        client_id=cid,
        client_secret=secret,
    )
    start = time.monotonic()
    try:
        await graph_client.request(creds, "GET", "/subscribedSkus", params={"$select": "skuId"})
        return {"ok": True, "latency_ms": int((time.monotonic() - start) * 1000), "error": None}
    except GraphAPIError as exc:
        return {"ok": False, "latency_ms": int((time.monotonic() - start) * 1000), "error": exc.message}
    except Exception as exc:
        return {"ok": False, "latency_ms": int((time.monotonic() - start) * 1000), "error": str(exc)}
    finally:
        graph_client.invalidate_org_token(probe_id)
        for k in [k for k in graph_client._token_locks.keys() if k.startswith(f"{probe_id}:")]:
            graph_client._token_locks.pop(k, None)


async def test_all_organizations() -> Dict[str, Any]:
    return await asyncio.shield(start_scan("connection").task)


REQUIRED_GRAPH_APP_PERMISSIONS: List[Dict[str, Any]] = [
    {"name": "User.ReadWrite.All", "label": "用户读写（增删改/启停/许可）", "required": True},
    {"name": "Directory.ReadWrite.All", "label": "目录与回收站读写", "required": True},
    {"name": "RoleManagement.ReadWrite.Directory", "label": "目录角色读写与管理员保护", "required": True},
    {"name": "Organization.Read.All", "label": "租户信息与国家代码读取", "required": True},
    {"name": "Domain.Read.All", "label": "已验证域名读取", "required": True},
]

REQUIRED_DIRECTORY_ROLES: List[Dict[str, Any]] = [
    {
        "name": "User Administrator",
        "label": "用户管理员（应用级重置密码必填）",
        "required": True,
        "satisfied_by": ("User Administrator", "Global Administrator", "Password Administrator"),
    },
    {
        "name": "Privileged Role Administrator",
        "label": "特权角色管理员（管理角色推荐）",
        "required": False,
        "satisfied_by": ("Privileged Role Administrator", "Global Administrator"),
    },
]


def _decode_jwt_claims(token: str) -> Dict[str, Any]:
    """Safely decode JWT payload claims without signature verification (read-only inspection)."""
    try:
        parts = (token or "").split(".")
        if len(parts) < 2:
            return {}
        payload_b64 = parts[1]
        padding = "=" * (-len(payload_b64) % 4)
        raw = base64.urlsafe_b64decode(payload_b64 + padding)
        data = json.loads(raw.decode("utf-8"))
        return data if isinstance(data, dict) else {}
    except Exception:
        return {}


async def check_organization_permissions(org_id: str, *, reuse_cached: bool = False) -> Dict[str, Any]:
    """Verify Graph connectivity, granted app permissions (JWT roles), and Entra directory roles."""
    creds, org_name = get_org_credentials(org_id)
    with db_session() as db:
        existing = db.get(Organization, org_id)
        prev_status = existing.api_status if existing else "untested"

    start = time.monotonic()
    api_status = "error"
    err_msg: Optional[str] = None
    latency_ms: Optional[int] = None
    granted_app_perms: List[str] = []
    granted_dir_roles: List[str] = []
    dir_roles_unknown = False
    dir_roles_error: Optional[str] = None
    active_core_licenses: List[Dict[str, Any]] = []

    try:
        if not reuse_cached and prev_status != "ok":
            invalidate_org_cache(org_id)
        token = await graph_client.get_access_token(creds, force_refresh=not reuse_cached)
        claims = _decode_jwt_claims(token)
        raw_roles = claims.get("roles")
        if isinstance(raw_roles, list):
            granted_app_perms = sorted({str(r).strip() for r in raw_roles if str(r).strip()})

        skus_raw: Optional[List[Dict[str, Any]]] = None
        if reuse_cached:
            cached_skus = org_cache.get(f"{org_id}:subscribed")
            if isinstance(cached_skus, list):
                skus_raw = cached_skus
        if skus_raw is None:
            skus_resp = await graph_client.request(
                creds,
                "GET",
                "/subscribedSkus",
                params={"$select": "skuId,skuPartNumber,capabilityStatus,prepaidUnits,consumedUnits"},
            )
            skus_raw = (
                skus_resp.get("value")
                if isinstance(skus_resp, dict) and isinstance(skus_resp.get("value"), list)
                else []
            )
            if skus_raw and not reuse_cached:
                org_cache.set(f"{org_id}:subscribed", skus_raw, ttl_seconds=300.0)
        latency_ms = int((time.monotonic() - start) * 1000)
        api_status = "ok"
        if skus_raw:
            with db_session() as db:
                sku_map = get_sku_map(db)
            for sku in skus_raw:
                if not isinstance(sku, dict):
                    continue
                capability = sku.get("capabilityStatus") or "Unknown"
                if capability not in ("Enabled", "Warning"):
                    continue
                sku_id = sku.get("skuId") or ""
                sku_part = sku.get("skuPartNumber") or ""
                prepaid = sku.get("prepaidUnits") or {}
                enabled = int(prepaid.get("enabled") or 0)
                warning = int(prepaid.get("warning") or 0)
                suspended = int(prepaid.get("suspended") or 0)
                total = enabled + warning + suspended
                if total <= 0:
                    continue
                product_name = sku_map.get(sku_part) or sku_part.replace("_", " ").title()
                if is_free_or_viral_sku(sku_part, product_name):
                    continue
                used = int(sku.get("consumedUnits") or 0)
                active_seats = enabled if capability == "Enabled" else enabled + warning
                available = max(active_seats - used, 0)
                active_core_licenses.append(
                    {
                        "sku_id": sku_id,
                        "sku_part_number": sku_part,
                        "product_name": product_name,
                        "capability_status": capability,
                        "status_label": CAPABILITY_STATUS_LABELS.get(capability, capability),
                        "total": total,
                        "used": used,
                        "available": available,
                    }
                )
            active_core_licenses.sort(key=lambda x: (-x["total"], x["product_name"]))

        sp_oid = str(claims.get("oid") or "").strip()
        if not sp_oid:
            try:
                sp_resp = await graph_client.request(
                    creds,
                    "GET",
                    "/servicePrincipals",
                    params={"$filter": f"appId eq '{creds.client_id}'", "$select": "id"},
                )
                vals = sp_resp.get("value") if isinstance(sp_resp, dict) else None
                if isinstance(vals, list) and vals and vals[0].get("id"):
                    sp_oid = str(vals[0]["id"]).strip()
            except GraphAPIError as exc:
                dir_roles_unknown = True
                dir_roles_error = exc.message

        if sp_oid and not dir_roles_unknown:
            try:
                assignments = await graph_client.get_all_pages(
                    creds,
                    "/roleManagement/directory/roleAssignments",
                    params={
                        "$filter": f"principalId eq '{sp_oid}'",
                        "$expand": "roleDefinition($select=id,displayName)",
                    },
                )
                role_names = set()
                for a in assignments:
                    rd = a.get("roleDefinition") or {}
                    name = str(rd.get("displayName") or "").strip()
                    if name:
                        role_names.add(name)
                granted_dir_roles = sorted(role_names)
            except GraphAPIError as exc:
                dir_roles_unknown = True
                dir_roles_error = exc.message
        elif not dir_roles_unknown:
            dir_roles_unknown = True
            dir_roles_error = "未能解析企业应用程序对象 ID (oid)"
    except GraphAPIError as exc:
        latency_ms = int((time.monotonic() - start) * 1000)
        err_msg = exc.message
        invalidate_org_cache(org_id)
    except Exception as exc:
        latency_ms = int((time.monotonic() - start) * 1000)
        err_msg = str(exc)
        invalidate_org_cache(org_id)

    granted_app_set = set(granted_app_perms)
    app_permissions = [
        {
            "name": p["name"],
            "label": p["label"],
            "required": bool(p["required"]),
            "granted": p["name"] in granted_app_set,
        }
        for p in REQUIRED_GRAPH_APP_PERMISSIONS
    ]

    granted_dir_set = set(granted_dir_roles)
    directory_roles = []
    for r in REQUIRED_DIRECTORY_ROLES:
        satisfied_by = tuple(r["satisfied_by"])
        matched = next((n for n in satisfied_by if n in granted_dir_set), None)
        directory_roles.append(
            {
                "name": r["name"],
                "label": r["label"],
                "required": bool(r["required"]),
                "granted": bool(matched) if not dir_roles_unknown else False,
                "matched_role": matched,
                "unknown": dir_roles_unknown,
            }
        )

    missing_required: List[str] = []
    missing_recommended: List[str] = []
    if api_status == "ok":
        for p in app_permissions:
            if not p["granted"]:
                (missing_required if p["required"] else missing_recommended).append(p["name"])
        if not dir_roles_unknown:
            for r in directory_roles:
                if not r["granted"]:
                    (missing_required if r["required"] else missing_recommended).append(r["name"])

    fully_authorized = api_status == "ok" and not missing_required and not dir_roles_unknown
    status_key = "error" if api_status != "ok" else ("full" if fully_authorized else "partial")

    with db_session() as db:
        org = db.get(Organization, org_id)
        if org and config_version(org) == creds.config_version:
            org.api_status = api_status
            org.api_last_error = err_msg
            org.api_latency_ms = latency_ms
            org.api_checked_at = utcnow()
            org.permission_status = status_key
            org.permission_checked_at = org.api_checked_at
            db.flush()
            org_serialized = serialize_org(org)
        else:
            raise ValueError("组织配置已变化，请重新检测权限")

    return {
        "org_id": org_id,
        "org_name": org_name,
        "organization": org_serialized,
        "ok": api_status == "ok",
        "status": status_key,
        "fully_authorized": fully_authorized,
        "latency_ms": latency_ms,
        "error": err_msg,
        "app_permissions": app_permissions,
        "directory_roles": directory_roles,
        "granted_app_permissions": granted_app_perms,
        "granted_directory_roles": granted_dir_roles,
        "directory_roles_unknown": dir_roles_unknown,
        "directory_roles_error": dir_roles_error,
        "missing_required": missing_required,
        "missing_recommended": missing_recommended,
        "has_active_core_licenses": bool(active_core_licenses),
        "active_core_licenses": active_core_licenses,
        "checked_at": to_utc_iso(utcnow()),
    }


async def check_all_organizations_permissions() -> Dict[str, Any]:
    return await asyncio.shield(start_scan("permissions").task)


async def sync_organization(org_id: str) -> Dict[str, Any]:
    """Refresh tenant summary snapshot and verify permissions while reusing token and SKUs."""
    summary = await get_tenant_summary(org_id, force_refresh=True)
    perm = await check_organization_permissions(org_id, reuse_cached=True)
    return {**perm, "overview": summary.get("overview")}


def org_csv_template() -> str:
    return "name,cloud_env,client_id,tenant_id,client_secret,notes\n"


def _insert_org_records(db: Session, records: List[Dict[str, Any]], preview: bool = False) -> Dict[str, Any]:
    added = 0
    names = []
    errors: List[str] = []
    existing_rows = list(db.scalars(select(Organization)).all())
    existing_names = {o.name for o in existing_rows}
    existing_apis = {
        (o.cloud_env, o.tenant_id.strip().lower(), o.client_id.strip().lower()): o.name
        for o in existing_rows
    }
    existing_tenants = {
        (o.cloud_env, o.tenant_id.strip().lower()): o.name
        for o in existing_rows
    }

    for idx, rec in enumerate(records, start=1):
        label = rec.get("_label") or f"第 {idx} 条"
        name = str(rec.get("name") or "").strip()
        cloud_env = str(rec.get("cloud_env") or "global").strip().lower() or "global"
        client_id = str(rec.get("client_id") or "").strip()
        tenant_id = str(rec.get("tenant_id") or "").strip()
        client_secret = str(rec.get("client_secret") or "").strip()
        notes = str(rec.get("notes") or "").strip()

        if not all([name, client_id, tenant_id, client_secret]):
            errors.append(f"{label}缺少必填字段")
            continue
        if cloud_env not in ("global", "china"):
            errors.append(f"{label}云环境无效，请填 global 或 china")
            continue
        if tenant_id.lower() == "none":
            errors.append(f"{label} Tenant ID 无效")
            continue
        if name in existing_names:
            errors.append(f"{label}组织名称「{name}」已存在")
            continue

        api_key = (cloud_env, tenant_id.lower(), client_id.lower())
        tenant_key = (cloud_env, tenant_id.lower())
        if api_key in existing_apis:
            errors.append(f"{label}相同的 API 配置已存在于组织「{existing_apis[api_key]}」，已跳过")
            continue
        if tenant_key in existing_tenants:
            errors.append(f"{label}相同租户（Tenant ID）已存在于组织「{existing_tenants[tenant_key]}」，已跳过以防重复添加")
            continue

        db.add(
            Organization(
                id=str(uuid.uuid4()),
                name=name,
                cloud_env=cloud_env,
                tenant_id=tenant_id,
                client_id=client_id,
                client_secret_enc=cipher.encrypt(client_secret),
                notes=notes,
                api_status="untested",
            )
        )
        names.append(name)
        existing_names.add(name)
        existing_apis[api_key] = name
        existing_tenants[tenant_key] = name
        added += 1

    if preview:
        db.rollback()
        return {"added": added, "errors": errors, "names": names}
    if added > 0:
        db.commit()
    return {"added": added, "errors": errors}


def import_orgs_csv(db: Session, raw_bytes: bytes, preview: bool = False) -> Dict[str, Any]:
    """Import organizations from legacy 4-column CSV or new 6-column CSV."""
    try:
        text = raw_bytes.decode("utf-8-sig")
    except UnicodeDecodeError:
        text = raw_bytes.decode("gb18030", errors="replace")

    reader = csv.DictReader(io.StringIO(text))
    if not reader.fieldnames:
        raise ValueError("CSV 文件缺少表头")

    records: List[Dict[str, Any]] = []
    for idx, row in enumerate(reader, start=2):
        norm = {k.strip().lower(): (v or "").strip() for k, v in row.items() if k}
        norm["_label"] = f"第 {idx} 行"
        records.append(norm)
    return _insert_org_records(db, records, preview)


def import_orgs_json(db: Session, raw_bytes: bytes, preview: bool = False) -> Dict[str, Any]:
    """Import organizations from legacy office365-manager config.json or a JSON array."""
    try:
        text = raw_bytes.decode("utf-8-sig")
    except UnicodeDecodeError:
        text = raw_bytes.decode("gb18030", errors="replace")

    try:
        data = json.loads(text)
    except Exception as exc:
        raise ValueError(f"JSON 解析失败: {exc}") from exc

    raw_list: Any
    if isinstance(data, dict) and isinstance(data.get("organizations"), list):
        raw_list = data["organizations"]
    elif isinstance(data, list):
        raw_list = data
    else:
        raise ValueError("JSON 格式无效：请提供旧版 config.json（含 organizations 数组）或组织对象数组")

    records: List[Dict[str, Any]] = []
    for idx, item in enumerate(raw_list, start=1):
        if not isinstance(item, dict):
            records.append({"_label": f"第 {idx} 项"})
            continue
        norm = {str(k).strip().lower(): v for k, v in item.items()}
        norm["_label"] = f"第 {idx} 项"
        records.append(norm)
    return _insert_org_records(db, records, preview)


def import_orgs_file(db: Session, raw_bytes: bytes, filename: str = "", preview: bool = False) -> Dict[str, Any]:
    """Auto-detect JSON (legacy config.json / array) vs CSV and import organizations."""
    fn = (filename or "").strip().lower()
    head = raw_bytes.lstrip(b"\xef\xbb\xbf").lstrip()[:1]
    if fn.endswith(".json") or head in (b"{", b"["):
        return import_orgs_json(db, raw_bytes, preview)
    return import_orgs_csv(db, raw_bytes, preview)


def export_inventory(db: Session, fmt: str) -> str:
    fields = ["name", "cloud_env", "client_id", "tenant_id", "notes"]
    items = [dict(row) for row in db.execute(select(*(getattr(Organization, col) for col in fields))
                                           .order_by(Organization.name)).mappings()]
    if fmt == "json":
        return json.dumps(items, ensure_ascii=False, indent=2)
    buf = io.StringIO()
    writer = csv.writer(buf)
    writer.writerow(fields)
    for row in items:
        writer.writerow([sanitize_spreadsheet_cell(row[col] or "") for col in fields])
    return "\ufeff" + buf.getvalue()


def export_orgs_csv(db: Session) -> str:
    """Export full organization credentials as CSV compatible with one-click migration import."""
    orgs = db.scalars(select(Organization).order_by(Organization.name.asc())).all()
    buf = io.StringIO()
    writer = csv.writer(buf)
    writer.writerow(["name", "cloud_env", "client_id", "tenant_id", "client_secret", "notes"])
    for o in orgs:
        secret = cipher.decrypt(o.client_secret_enc) if o.client_secret_enc else ""
        writer.writerow([o.name, o.cloud_env, o.client_id, o.tenant_id, secret, o.notes or ""])
    return "\ufeff" + buf.getvalue()


def export_orgs_json(db: Session) -> str:
    """Export full organization credentials as a JSON array compatible with import."""
    orgs = db.scalars(select(Organization).order_by(Organization.name.asc())).all()
    payload = [
        {
            "name": o.name,
            "cloud_env": o.cloud_env,
            "client_id": o.client_id,
            "tenant_id": o.tenant_id,
            "client_secret": cipher.decrypt(o.client_secret_enc) if o.client_secret_enc else "",
            "notes": o.notes or "",
        }
        for o in orgs
    ]
    return json.dumps(payload, ensure_ascii=False, indent=2)


def _parse_iso_dt(val: Optional[str]) -> Optional[datetime]:
    if not val:
        return None
    try:
        dt = datetime.fromisoformat(val.replace("Z", "+00:00"))
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return dt
    except Exception:
        return None


_FREE_OR_VIRAL_EXACT = {
    "FLOW_FREE",
    "POWER_BI_STANDARD",
    "POWER_BI_STANDARD_FACULTY",
    "POWER_BI_STANDARD_STUDENT",
    "WINDOWS_STORE",
    "POWERAPPS_DEV",
    "TEAMS_FREE",
    "TEAMS_EXPLORATORY",
    "SMB_APPS",
    "RMS_S_BASIC",
    "CLIPCHAMP_STANDARD",
    "STREAM",
    "MICROSOFT_BUSINESS_CENTER",
}

_CORE_SKU_PREFIXES = (
    "DEVELOPERPACK",
    "ENTERPRISEPACK",
    "ENTERPRISEPREMIUM",
    "SPE_E",
    "SPE_F",
    "SPB",
    "O365_BUSINESS",
    "STANDARDPACK",
    "STANDARDWOFFPACK",
    "EXCHANGESTANDARD",
    "EXCHANGEENTERPRISE",
    "M365_",
    "OFFICE365_",
)


def is_free_or_viral_sku(sku_part: str, product_name: str = "") -> bool:
    """Classify low-noise free / viral / self-service trial SKUs separately from core subscriptions."""
    part = (sku_part or "").strip().upper()
    name = (product_name or "").strip()
    if any(part.startswith(p) for p in _CORE_SKU_PREFIXES):
        return False
    if part in _FREE_OR_VIRAL_EXACT:
        return True
    if any(tok in part for tok in ("_FREE", "_VIRAL", "_TRIAL", "_DEV", "_IW")):
        return True
    if any(tok in name for tok in ("免费", "试用版", "病毒试用", "自助试用", "开发人员版")):
        return True
    return False


def enrich_skus_with_alerts(
    raw_skus: List[Dict[str, Any]],
    subscriptions: List[Dict[str, Any]],
    sku_map: Dict[str, str],
    alert_cfg: Dict[str, int],
) -> List[Dict[str, Any]]:
    renewal_info: Dict[str, Dict[str, Any]] = {}
    for sub in subscriptions:
        sid = sub.get("skuId")
        if not sid:
            continue
        sub_status = str(sub.get("status") or "")
        sub_active = sub_status in ("Enabled", "Warning")
        sub_date = sub.get("nextLifecycleDateTime")
        sub_dt = _parse_iso_dt(sub_date)
        existing = renewal_info.get(sid)
        if existing is None:
            renewal_info[sid] = {"status": sub_status, "renewal_date": sub_date, "_active": sub_active, "_dt": sub_dt}
        else:
            replace = False
            if sub_active and not existing["_active"]:
                replace = True
            elif sub_active == existing["_active"]:
                if sub_dt is not None and (existing["_dt"] is None or sub_dt < existing["_dt"]):
                    replace = True
            if replace:
                renewal_info[sid] = {"status": sub_status, "renewal_date": sub_date, "_active": sub_active, "_dt": sub_dt}

    now = datetime.now(timezone.utc)
    result: List[Dict[str, Any]] = []
    for sku in raw_skus:
        sku_id = sku.get("skuId")
        sku_part = sku.get("skuPartNumber") or ""
        prepaid = sku.get("prepaidUnits") or {}
        enabled = int(prepaid.get("enabled") or 0)
        warning = int(prepaid.get("warning") or 0)
        suspended = int(prepaid.get("suspended") or 0)
        total = enabled + warning + suspended
        used = int(sku.get("consumedUnits") or 0)
        capability = sku.get("capabilityStatus") or "Unknown"
        if capability == "Enabled":
            available = max(enabled - used, 0)
        elif capability == "Warning":
            available = max(enabled + warning - used, 0)
        else:
            available = 0
        status_label = CAPABILITY_STATUS_LABELS.get(capability, capability)
        sub_meta = renewal_info.get(sku_id or "", {})
        renewal_raw = sub_meta.get("renewal_date")
        renewal_dt = _parse_iso_dt(renewal_raw)

        days_until_renewal: Optional[int] = None
        if renewal_dt is not None:
            days_until_renewal = (renewal_dt - now).days

        alerts: List[str] = []
        is_low_stock = False
        is_expiring_soon = False

        if capability == "Enabled" and total > 0:
            pct_avail = (available / total) * 100.0
            if available <= alert_cfg["low_threshold"] or pct_avail <= alert_cfg["low_percent"]:
                is_low_stock = True
                alerts.append(f"余量不足（剩余 {available}）")
        elif capability in ("Warning", "Suspended", "LockedOut", "Expired"):
            alerts.append(f"订阅状态异常（{status_label}）")

        if days_until_renewal is not None and 0 <= days_until_renewal <= alert_cfg["expiry_days"]:
            is_expiring_soon = True
            alerts.append(f"将在 {days_until_renewal} 天后到期/续订")
        elif days_until_renewal is not None and days_until_renewal < 0:
            is_expiring_soon = True
            alerts.append("已过续订/到期日期")

        product_name = sku_map.get(sku_part) or sku_part.replace("_", " ").title()
        result.append(
            {
                "sku_id": sku_id,
                "sku_part_number": sku_part,
                "product_name": product_name,
                "is_free_or_viral": is_free_or_viral_sku(sku_part, product_name),
                "total": total,
                "suspended": suspended, "warning": warning, "enabled": enabled,
                "used": used,
                "available": available,
                "usage_percent": round((used / total) * 100, 1) if total > 0 else 0,
                "capability_status": capability,
                "status_label": status_label,
                "renewal_date": renewal_raw,
                "days_until_renewal": days_until_renewal,
                "is_low_stock": is_low_stock,
                "is_expiring_soon": is_expiring_soon,
                "alerts": alerts,
            }
        )

    result.sort(key=lambda x: (not bool(x["alerts"]), -x["total"], x["product_name"]))
    return result


async def get_org_domains(org_id: str, force_refresh: bool = False) -> Dict[str, Any]:
    cache_key = f"{org_id}:domains"

    async def _load() -> Dict[str, Any]:
        creds, _ = get_org_credentials(org_id)
        domains_raw = await graph_client.get_all_pages(creds, "/domains")
        domains = []
        default_domain = None
        for d in domains_raw:
            domain_id = d.get("id")
            if not domain_id:
                continue
            is_verified = bool(d.get("isVerified", False))
            is_default = bool(d.get("isDefault", False))
            domains.append(
                {
                    "id": domain_id,
                    "is_verified": is_verified,
                    "is_default": is_default,
                    "is_initial": bool(d.get("isInitial", False)),
                }
            )
            if is_verified and is_default:
                default_domain = domain_id

        if not default_domain:
            for d in domains:
                if d["is_verified"] and not d["id"].endswith(".onmicrosoft.com"):
                    default_domain = d["id"]
                    break
        if not default_domain:
            for d in domains:
                if d["is_verified"]:
                    default_domain = d["id"]
                    break
        return {"domains": domains, "default_domain": default_domain}

    return await get_or_load_async(org_cache, cache_key, 600.0, _load, force_refresh=force_refresh)


async def get_subscribed(creds, force_refresh=False):
    return await get_or_load_async(
        org_cache, f"{creds.org_id}:subscribed", 300,
        lambda: graph_client.get_all_pages(creds, "/subscribedSkus"), force_refresh=force_refresh,
    )


async def get_org_skus(org_id: str, force_refresh: bool = False) -> List[Dict[str, Any]]:
    cache_key = f"{org_id}:skus"

    async def _load() -> List[Dict[str, Any]]:
        creds, _ = get_org_credentials(org_id)
        skus_task = get_subscribed(creds, force_refresh)
        subs_task = get_or_load_async(
            org_cache, f"{org_id}:subscriptions", 600,
            lambda: graph_client.get_all_pages(creds, "/directory/subscriptions"), force_refresh=force_refresh,
        )
        skus_raw, subs_raw = await asyncio.gather(skus_task, subs_task, return_exceptions=True)

        if isinstance(skus_raw, Exception):
            raise skus_raw
        subs_list = subs_raw if isinstance(subs_raw, list) else []

        with db_session() as db:
            sku_map = get_sku_map(db)
            alert_cfg = get_alert_settings(db)
        enriched = enrich_skus_with_alerts(skus_raw, subs_list, sku_map, alert_cfg)
        if not isinstance(subs_raw, list):
            for item in enriched:
                item["renewal_unknown"] = True
        return enriched

    return await get_or_load_async(org_cache, cache_key, 300.0, _load, force_refresh=force_refresh)


_SUMMARY_COUNTED_ROLES = {"Global Administrator", "Privileged Role Administrator"}


async def get_card_summary(org_id: str) -> Dict[str, Any]:
    """The visible card requires the user count and active seats, not a role scan."""
    with db_session() as db:
        items = list_overview(db, [org_id])
    if not items:
        raise ValueError("未找到指定组织")
    current = items[0]
    if not current["stale"]:
        return {"overview": current}
    creds, _ = get_org_credentials(org_id)
    retry_at = _parse_iso_dt(current.get("retry_at"))
    if retry_at and retry_at > utcnow():
        if current.get("throttled"):
            raise graph_client._rate_error((retry_at - utcnow()).total_seconds())
        raise GraphAPIError("上次更新未成功，请稍后刷新概况")
    if not current.get("checked_at"):
        return await get_tenant_summary(org_id, background=True)
    previous = current["checked_at"]
    pending = {}

    async def load():
        raw, count = await asyncio.gather(
            get_subscribed(creds),
            graph_client.request(creds, "GET", "/users/$count", extra_headers={"ConsistencyLevel": "eventual"}),
            return_exceptions=True,
        )
        if isinstance(raw, BaseException):
            raise raw
        if isinstance(count, GraphAPIError) and count.status_code == 429:
            raise count
        if isinstance(count, BaseException) and not isinstance(count, GraphAPIError):
            raise count
        parsed_count: Optional[int] = None
        if not isinstance(count, GraphAPIError) and count is not None:
            cleaned = str(count).lstrip("\ufeff").strip()
            if cleaned.isdigit():
                parsed_count = int(cleaned)
        elif isinstance(count, GraphAPIError) and count.status_code in (400, 404, 406, 501):
            try:
                fallback = await graph_client.request(
                    creds,
                    "GET",
                    "/users",
                    params={"$top": "1", "$count": "true", "$select": "id"},
                    extra_headers={"ConsistencyLevel": "eventual"},
                )
                if isinstance(fallback, dict) and "@odata.count" in fallback:
                    parsed_count = int(fallback["@odata.count"])
            except GraphAPIError as fb_exc:
                if fb_exc.status_code == 429:
                    raise fb_exc
            except (ValueError, TypeError):
                parsed_count = None
        pending.update(skus=raw, count=parsed_count, result={})
        return pending["result"]

    def publish():
        with db_session() as db:
            org = db.get(Organization, org_id)
            if not org or config_version(org) != creds.config_version:
                raise ValueError("组织配置已变化，请刷新")
            cfg = get_alert_settings(db)
            sku_map = get_sku_map(db)
            licenses = enrich_skus_with_alerts(pending["skus"], [], sku_map, cfg)
            pending["result"]["overview"] = refresh_counts(db, org, pending["count"], licenses,
                                                             previous, cfg, sku_map)

    def failed(exc):
        if isinstance(exc, GraphAPIError):
            delay = max(1, exc.retry_after, graph_client.cooldown(creds)) if exc.status_code == 429 else 60
            with db_session() as db:
                org = db.get(Organization, org_id)
                row = db.get(OrganizationSnapshot, org_id)
                if org and row and config_version(org) == creds.config_version and to_utc_iso(row.checked_at) == previous:
                    mark_unavailable(db, org, utcnow() + timedelta(seconds=min(delay, 86400)), exc.status_code == 429)

    response = await get_or_load_async(org_cache, f"{org_id}:card:{creds.config_version}", 0, load,
                                       on_store=publish, on_failure=failed)
    if not response.get("overview"):
        raise ValueError("组织数据已变化，请刷新")
    return response


async def get_tenant_summary(org_id: str, force_refresh: bool = False, *, background=False) -> Dict[str, Any]:
    cache_key = f"{org_id}:summary"
    retry_key = f"{org_id}:inventory_backoff"
    if background and not force_refresh and org_cache.get(retry_key):
        raise GraphAPIError("上次更新未成功，请稍后刷新概况")
    pending = {}

    def failed(exc):
        creds = pending.get("creds")
        if not creds or not isinstance(exc, GraphAPIError):
            return
        # Back off repeated automatic reads, but let a manual check recover immediately
        # when credentials or permissions have been corrected. Graph keeps its own gate.
        delay = max(60, exc.retry_after, graph_client.cooldown(creds))
        with db_session() as db:
            org = db.get(Organization, org_id)
            if not org or config_version(org) != creds.config_version:
                return
            mark_unavailable(db, org, utcnow() + timedelta(seconds=min(delay, 86400)), exc.status_code == 429)
        org_cache.delete(cache_key)
        org_cache.set(retry_key, True, ttl_seconds=delay)

    def publish():
        result = pending["result"]
        with db_session() as db:
            org = db.get(Organization, org_id)
            if not org or config_version(org) != pending["version"]:
                raise ValueError("组织配置已变化，请刷新")
            org.api_status = "ok"
            org.api_last_error = None
            org.api_latency_ms = pending["latency"]
            org.api_checked_at = utcnow()
            result["organization"] = serialize_org(org)
            result["overview"] = save_snapshot(db, org, result)
        org_cache.delete(retry_key)
        if "activated" in pending:
            org_cache.set(f"{org_id}:activated_roles", pending["activated"], ttl_seconds=300.0)
        if result["country_code"]:
            org_cache.set(f"{org_id}:country_code:{pending['version']}", result["country_code"], ttl_seconds=3600.0)

    async def _load() -> Dict[str, Any]:
        creds, org_name = get_org_credentials(org_id)
        pending["creds"] = creds
        start = time.monotonic()

        async def _safe(coro, default):
            try:
                return await coro
            except GraphAPIError as exc:
                if exc.status_code == 429:
                    raise
                return default
            except Exception:
                return default

        licenses, domains_payload, org_info, total_users_raw, roles_raw = await asyncio.gather(
            get_org_skus(org_id, force_refresh=force_refresh),
            _safe(get_org_domains(org_id, force_refresh=force_refresh), {"domains": [], "default_domain": None}),
            _safe(graph_client.request(creds, "GET", "/organization", params={"$select": "displayName,countryLetterCode,verifiedDomains"}), {}),
            _safe(graph_client.request(creds, "GET", "/users/$count", extra_headers={"ConsistencyLevel": "eventual"}), None),
            _safe(graph_client.get_all_pages(creds, "/directoryRoles"), None),
            return_exceptions=True,
        )
        for response in (licenses, domains_payload, org_info, total_users_raw, roles_raw):
            if isinstance(response, BaseException):
                raise response

        # Warm activated_roles cache so switching to /users?meta skips extra Graph call
        if isinstance(roles_raw, list):
            activated_cached = [
                {
                    "id": r.get("roleTemplateId") or r.get("id"),
                    "role_template_id": r.get("roleTemplateId"),
                    "display_name": r.get("displayName") or "",
                    "description": r.get("description") or "",
                }
                for r in roles_raw
                if r.get("id")
            ]
            activated_cached.sort(key=lambda r: (
                0 if r["display_name"] == "Global Administrator" else (1 if r["display_name"] == "Privileged Role Administrator" else 2),
                r["display_name"],
            ))
            pending["activated"] = activated_cached

        # Fetch member counts only for key admin roles to avoid N+1 Graph calls on large tenants
        role_summary: List[Dict[str, Any]] = []
        global_admin_count: Optional[int] = 0
        privileged_admin_count: Optional[int] = 0
        sem = asyncio.Semaphore(4)

        async def _count_role(role: Dict[str, Any]) -> Dict[str, Any]:
            rid = role.get("id")
            rname = role.get("displayName") or ""
            if rname not in _SUMMARY_COUNTED_ROLES:
                return {
                    "id": rid,
                    "display_name": rname,
                    "role_template_id": role.get("roleTemplateId"),
                    "member_count": None,
                }
            async with sem:
                members = await _safe(
                    graph_client.get_all_pages(creds, f"/directoryRoles/{rid}/members", params={"$select": "id"}),
                    None,
                )
            return {
                "id": rid,
                "display_name": rname,
                "role_template_id": role.get("roleTemplateId"),
                "member_count": len(members) if members is not None else None,
            }

        if roles_raw:
            role_summary = await asyncio.gather(*[_count_role(r) for r in roles_raw])
            role_summary.sort(key=lambda r: (-(r["member_count"] or 0), r["display_name"]))
            for r in role_summary:
                if r["display_name"] == "Global Administrator":
                    global_admin_count = r["member_count"]
                elif r["display_name"] == "Privileged Role Administrator":
                    privileged_admin_count = r["member_count"]

        roles_unknown = roles_raw is None or any(
            r["display_name"] in _SUMMARY_COUNTED_ROLES and r["member_count"] is None
            for r in role_summary
        )
        if roles_raw is None:
            global_admin_count = privileged_admin_count = None

        total_users: Optional[int] = None
        if total_users_raw is not None:
            try:
                total_users = int(str(total_users_raw).lstrip("\ufeff").strip())
            except ValueError:
                total_users = None
        if total_users is None:
            fallback = await _safe(
                graph_client.request(
                    creds,
                    "GET",
                    "/users",
                    params={"$top": "1", "$count": "true", "$select": "id"},
                    extra_headers={"ConsistencyLevel": "eventual"},
                ),
                None,
            )
            if isinstance(fallback, dict) and "@odata.count" in fallback:
                try:
                    total_users = int(fallback["@odata.count"])
                except (ValueError, TypeError):
                    total_users = None

        country_code = ""
        tenant_display_name = org_name
        if isinstance(org_info, dict) and org_info.get("value"):
            org_rec = org_info["value"][0]
            raw_cc = org_rec.get("countryLetterCode")
            if raw_cc and isinstance(raw_cc, str) and len(raw_cc.strip()) == 2:
                country_code = raw_cc.strip().upper()
            tenant_display_name = org_rec.get("displayName") or org_name

        verified_domains = [
            {"id": d.get("id"), "is_default": bool(d.get("is_default")), "is_initial": bool(d.get("is_initial"))}
            for d in (domains_payload or {}).get("domains", [])
            if d.get("is_verified") and d.get("id")
        ]

        with db_session() as db:
            alert_cfg = get_alert_settings(db)
        incomplete = []
        if roles_unknown:
            incomplete.append("角色")
        if total_users is None:
            incomplete.append("用户数")
        if not verified_domains:
            incomplete.append("域名")
        if not country_code:
            incomplete.append("地区")
        if any(s.get("renewal_unknown") for s in licenses):
            incomplete.append("续期")
        alerts_count = sum(len(l["alerts"]) for l in licenses)

        result = {
            "incomplete": incomplete,
            "tenant_display_name": tenant_display_name,
            "country_code": country_code,
            "total_users": total_users,
            "global_admin_count": global_admin_count,
            "privileged_admin_count": privileged_admin_count,
            "active_roles_count": None if roles_raw is None else len(role_summary),
            "roles_unknown": roles_unknown,
            "roles": role_summary,
            "verified_domains": verified_domains,
            "licenses": licenses,
            "alerts_count": alerts_count,
            "alert_settings": alert_cfg,
        }
        pending.update(result=result, version=creds.config_version, latency=int((time.monotonic() - start) * 1000))
        return result

    response = await get_or_load_async(org_cache, cache_key, 300.0, _load,
                                       force_refresh=force_refresh, on_store=publish, on_failure=failed)
    if "organization" not in response:
        raise ValueError("组织数据已变化，请刷新查看最新概况")
    return response
