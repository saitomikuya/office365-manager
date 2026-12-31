"""Small local projections for list views. Never issue a Graph request here."""
import hashlib
import json
from datetime import datetime, timezone

from sqlalchemy import func, select

from app.db.models import Organization, OrganizationSnapshot, RegistrationHold, to_utc_iso, utcnow

FRESH_SECONDS = 600


def config_version(org):
    # The encrypted column is replaced on credential rotation. Its value is not copied.
    token = json.dumps([org.cloud_env, org.tenant_id, org.client_id, org.client_secret_enc])
    return hashlib.sha256(token.encode()).hexdigest()


def _compute(totals, cfg, now, sku_map=None):
    issues = []
    renewals = []
    count = 0
    seats_used = 0
    seats_total = 0
    seats_available = 0
    licenses = []
    sku_map = sku_map or {}
    for lic in totals["inventory"]:
        part = lic["sku_part_number"]
        name = lic.get("product_name") or sku_map.get(part) or part
        status = lic["capability_status"]
        available, total = int(lic.get("available") or 0), int(lic.get("total") or 0)
        raw_used = lic.get("used")
        used = int(raw_used) if isinstance(raw_used, (int, float)) else max(total - available, 0)
        if status in ("Warning", "Suspended", "LockedOut", "Expired"):
            issues.append(f"{name} 订阅异常")
        elif status == "Enabled" and total > 0:
            if available <= cfg["low_threshold"] or available * 100 <= cfg["low_percent"] * total:
                issues.append(f"{name} 剩 {available} 席")
        if status in ("Enabled", "Warning"):
            count += 1
            if total > 0:
                seats_used += used
                seats_total += total
                seats_available += available
                licenses.append({
                    "sku_part_number": part,
                    "product_name": name,
                    "used": used,
                    "total": total,
                    "available": available,
                    "capability_status": status,
                })
        if lic["renewal_date"]:
            try:
                dt = datetime.fromisoformat(lic["renewal_date"].replace("Z", "+00:00"))
                days = (dt.replace(tzinfo=dt.tzinfo or timezone.utc) - now).days
                if days < 0:
                    issues.append(f"{name} 续订日期已过")
                elif days <= cfg["expiry_days"]:
                    renewals.append(days)
            except (TypeError, ValueError, AttributeError):
                pass
    licenses.sort(key=lambda x: (-x["total"], x["product_name"]))
    return {
        "alerts": len(issues),
        "first_alert": issues[0] if issues else None,
        "renewal_days": min(renewals) if renewals else None,
        "products": count,
        "seats_used": seats_used,
        "seats_total": seats_total,
        "seats_available": seats_available,
        "licenses": licenses[:4],
    }


def _load_row(db, org):
    row = db.get(OrganizationSnapshot, org.id)
    version = config_version(org)
    previous = {}
    if not row:
        row = OrganizationSnapshot(org_id=org.id, config_version=version)
        db.add(row)
    elif row.config_version == version:
        try:
            previous = json.loads(row.totals_json)
            if not isinstance(previous, dict):
                previous = {}
        except (ValueError, TypeError):
            pass
    else:
        row.default_domain = None
        row.config_version = version
    return row, previous


def mark_unavailable(db, org, retry_at):
    """Retain the previous observation, never attribute its time to a failed read."""
    row, totals = _load_row(db, org)
    row.stale = True
    totals["retry_at"] = to_utc_iso(retry_at)
    row.totals_json = json.dumps(totals, ensure_ascii=False, separators=(",", ":"))


def save_snapshot(db, org, summary):
    row, previous = _load_row(db, org)
    old_time = to_utc_iso(row.checked_at) if row.checked_at else None
    domains = summary["verified_domains"]
    old_domain = row.default_domain if previous else None
    row.default_domain = (next((d["id"] for d in domains if d["is_default"]), None)
                          or (domains[0]["id"] if domains else old_domain))
    row.checked_at = utcnow()
    row.stale = False
    totals = {k: summary[k] for k in ("total_users", "global_admin_count", "roles_unknown", "incomplete")}
    totals["country_code"] = summary.get("country_code")
    # Never let the last good value count towards a current total when a field is missing.
    last_known = {}
    for field in ("total_users", "global_admin_count"):
        if totals[field] is None:
            if previous.get(field) is not None:
                last_known[field] = {"value": previous[field], "at": old_time}
            elif field in (previous.get("last_known") or {}):
                last_known[field] = previous["last_known"][field]
    if not domains and old_domain:
        last_known["domain_at"] = previous.get("last_known", {}).get("domain_at") or old_time
    totals["last_known"] = last_known
    totals["inventory"] = [
        {k: item.get(k) for k in ("sku_part_number", "product_name", "capability_status", "total", "used", "available", "renewal_date")}
        for item in summary["licenses"] if not item.get("is_free_or_viral")
    ]
    row.totals_json = json.dumps(totals, ensure_ascii=False, separators=(",", ":"))
    from app.services.sku_service import get_sku_map
    return _project(org.id, row, totals, summary["alert_settings"], utcnow(), sku_map=get_sku_map(db))


def _project(org_id, row, totals, cfg, now, sku_map=None):
    retry_at = totals.get("retry_at")
    if retry_at and "inventory" not in totals:
        return {"id": org_id, "checked_at": None, "stale": True, "incomplete": [], "retry_at": retry_at}
    stale = row.stale or (now - row.checked_at.replace(tzinfo=timezone.utc)).total_seconds() >= FRESH_SECONDS
    return {
        "retry_at": retry_at,
        "id": org_id, "checked_at": to_utc_iso(row.checked_at), "stale": stale,
        "default_domain": row.default_domain, "country_code": totals.get("country_code"),
        "total_users": totals["total_users"],
        "global_admin_count": totals["global_admin_count"], "roles_unknown": totals["roles_unknown"],
        "last_known": totals.get("last_known", {}), "incomplete": totals["incomplete"],
        **_compute(totals, cfg, now, sku_map=sku_map),
    }


def list_overview(db, ids=None):
    from app.services.org_service import get_alert_settings
    from app.services.sku_service import get_sku_map

    stmt = select(Organization.id, OrganizationSnapshot).outerjoin(OrganizationSnapshot)
    pending = select(RegistrationHold.org_id, func.count()).group_by(RegistrationHold.org_id)
    if ids is not None:
        stmt = stmt.where(Organization.id.in_(ids))
        pending = pending.where(RegistrationHold.org_id.in_(ids))
    holds = dict(db.execute(pending).all())
    cfg = get_alert_settings(db)
    sku_map = get_sku_map(db)
    now = utcnow()
    result = []
    for org_id, row in db.execute(stmt):
        item = {"id": org_id, "checked_at": None, "stale": True, "incomplete": []}
        if row:
            try:
                totals = json.loads(row.totals_json)
                item = _project(org_id, row, totals, cfg, now, sku_map=sku_map)
            except (ValueError, KeyError, AttributeError, TypeError):
                pass  # A discarded cache entry must not make the organization unreachable.
        item["pending"] = holds.get(org_id, 0)
        result.append(item)
    return result
