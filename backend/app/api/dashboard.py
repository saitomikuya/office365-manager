from datetime import datetime

from fastapi import APIRouter, Depends
from fastapi.responses import JSONResponse
from sqlalchemy import desc, func, select
from sqlalchemy.orm import Session, defer

from app.core.security import get_current_admin
from app.db.database import get_db
from app.db.models import AdminUser, AuditLog, BatchTask, BatchTaskItem, Organization, to_utc_iso
from app.services.audit_service import masked_target
from app.services.cache import org_cache, user_cache
from app.services.graph_client import graph_client
from app.services.overview import list_overview
from app.services.fleet import running_scans
from app.services.org_service import serialize_org
from app.services.task_engine import serialize_tasks, uncertain_item

router = APIRouter(prefix="/api/dashboard", tags=["仪表盘"])


def _activity(db):
    recent_tasks = list(db.scalars(select(BatchTask).order_by(desc(BatchTask.created_at)).limit(6)).all())
    running_tasks_count = db.scalar(select(func.count(BatchTask.id)).where(BatchTask.status == "running")) or 0
    paused_tasks_count = db.scalar(select(func.count(BatchTask.id)).where(BatchTask.status == "paused")) or 0
    review_count = db.scalar(select(func.count()).select_from(BatchTaskItem).where(
        BatchTaskItem.status == "failed", uncertain_item())) or 0
    total_tasks_count = db.scalar(select(func.count(BatchTask.id))) or 0

    return {
        "task_stats": {
            "total": total_tasks_count,
            "running": running_tasks_count,
            "paused": paused_tasks_count,
            "pending_review": review_count,
        },
        "recent_tasks": serialize_tasks(db, recent_tasks),
    }


@router.get("/activity")
def activity(admin: str = Depends(get_current_admin), db: Session = Depends(get_db)):
    return _activity(db)


@router.get("")
def get_dashboard(compact: bool = False, admin: str = Depends(get_current_admin), db: Session = Depends(get_db)):
    if compact:
        orgs = db.execute(select(Organization.id, Organization.api_status, Organization.cloud_env)
                          .order_by(Organization.name)).all()
    else:
        orgs = db.scalars(select(Organization).options(defer(Organization.client_secret_enc))
                          .order_by(Organization.name)).all()
    org_stats = {
        "total": len(orgs),
        "ok": sum(1 for o in orgs if o.api_status == "ok"),
        "error": sum(1 for o in orgs if o.api_status == "error"),
        "untested": sum(1 for o in orgs if o.api_status == "untested"),
        "china": sum(1 for o in orgs if o.cloud_env == "china"),
        "global": sum(1 for o in orgs if o.cloud_env == "global"),
    }

    recent_logs = list(db.scalars(select(AuditLog).order_by(desc(AuditLog.timestamp)).limit(8)).all())
    admin_user = db.scalar(select(AdminUser).where(AdminUser.username == admin))

    overviews = list_overview(db)
    index = []
    if compact:
        first_page = {org.id for org in orgs[:9]}
        for row in overviews:
            if row["id"] in first_page:
                continue
            at = row.get("checked_at")
            index.append([
                row["id"], int(datetime.fromisoformat(at.replace("Z", "+00:00")).timestamp()) if at else None,
                int(row["stale"]), row.get("total_users"), row.get("alerts"), row.get("renewal_days"),
                row.get("pending", 0), row["incomplete"], row.get("retry_at"),
            ])
        overviews = [row for row in overviews if row["id"] in first_page]
    result = {
        "is_default_password": bool(admin_user.is_default_password) if admin_user else False,
        "org_stats": org_stats,
        "overview": overviews,
        "scans": running_scans(),
        "metrics": {**graph_client.gate.metrics(), "cache_hits": org_cache.hits + user_cache.hits,
                    "cache_misses": org_cache.misses + user_cache.misses},
        "error_orgs": [] if compact else [serialize_org(o) for o in orgs if o.api_status == "error"][:5],
        **_activity(db),
        "recent_logs": [
            {
                "id": log.id,
                "timestamp": to_utc_iso(log.timestamp),
                "actor": log.actor,
                "category": log.category,
                "action": log.action,
                "org_name": log.org_name,
                "target": masked_target(log),
                "detail": None,
                "status": log.status,
            }
            for log in recent_logs
        ],
    }

    if compact:
        result["overview_index"] = index
        return JSONResponse(result)
    return result
