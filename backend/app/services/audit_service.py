from typing import Iterable, Optional, Tuple

from sqlalchemy import and_, desc, func, or_, select
from sqlalchemy.orm import Session

from app.db.database import db_session
from app.db.models import AuditLog, utcnow


def record_audit(
    category: str,
    action: str,
    status: str = "success",
    actor: str = "admin",
    org_id: Optional[str] = None,
    org_name: Optional[str] = None,
    target: Optional[str] = None,
    detail: Optional[str] = None,
    ip_address: Optional[str] = None,
    db: Optional[Session] = None,
) -> None:
    """Persist an audit log record using either an existing session or a short-lived one."""
    entry = AuditLog(
        timestamp=utcnow(),
        actor=actor,
        category=category,
        action=action,
        org_id=org_id,
        org_name=org_name,
        target=target,
        detail=(detail[:2000] if detail else None),
        status=status,
        ip_address=ip_address,
    )
    if db is not None:
        db.add(entry)
        db.commit()
    else:
        with db_session() as s:
            s.add(entry)


def masked_target(entry: AuditLog):
    if entry.category == "self_register" and entry.action == "创建通用注册口令":
        return "口令已隐藏"
    return entry.target


def masked_detail(entry: AuditLog):
    if entry.category == "self_register" and entry.actor == "public":
        return "历史记录已脱敏" if "注册码:" in (entry.detail or "") or "注册码：" in (entry.detail or "") else entry.detail
    return entry.detail


def list_audit_logs(
    db: Session,
    category: Optional[str] = None,
    org_id: Optional[str] = None,
    status: Optional[str] = None,
    search: Optional[str] = None,
    page: int = 1,
    page_size: Optional[int] = 50,
    expected_count: Optional[int] = None,
) -> Tuple[Iterable[AuditLog], int]:
    stmt = select(AuditLog)
    count_stmt = select(func.count(AuditLog.id))

    if category:
        stmt = stmt.where(AuditLog.category == category)
        count_stmt = count_stmt.where(AuditLog.category == category)
    if org_id:
        stmt = stmt.where(AuditLog.org_id == org_id)
        count_stmt = count_stmt.where(AuditLog.org_id == org_id)
    if status:
        stmt = stmt.where(AuditLog.status == status)
        count_stmt = count_stmt.where(AuditLog.status == status)
    if search:
        pattern = f"%{search.strip()}%"
        cond = (
            AuditLog.action.ilike(pattern)
            | and_(or_(AuditLog.category != "self_register", AuditLog.action != "创建通用注册口令"),
                   AuditLog.target.ilike(pattern))
            | and_(or_(AuditLog.category != "self_register", AuditLog.actor != "public",
                       and_(~AuditLog.detail.contains("注册码:"), ~AuditLog.detail.contains("注册码："))),
                   AuditLog.detail.ilike(pattern))
            | AuditLog.org_name.ilike(pattern)
        )
        stmt = stmt.where(cond)
        count_stmt = count_stmt.where(cond)

    total = db.scalar(count_stmt) or 0
    stmt = stmt.order_by(desc(AuditLog.timestamp), desc(AuditLog.id))
    if page_size is None:
        if expected_count is not None and expected_count != total:
            return [], total
        return db.scalars(stmt.execution_options(yield_per=500)), total
    offset = max(page - 1, 0) * page_size
    items = list(db.scalars(stmt.offset(offset).limit(page_size)).all())
    return items, total
