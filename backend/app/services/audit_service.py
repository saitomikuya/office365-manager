from typing import List, Optional, Tuple

from sqlalchemy import desc, func, select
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


def list_audit_logs(
    db: Session,
    category: Optional[str] = None,
    org_id: Optional[str] = None,
    status: Optional[str] = None,
    search: Optional[str] = None,
    page: int = 1,
    page_size: int = 50,
) -> Tuple[List[AuditLog], int]:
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
            | AuditLog.target.ilike(pattern)
            | AuditLog.detail.ilike(pattern)
            | AuditLog.org_name.ilike(pattern)
        )
        stmt = stmt.where(cond)
        count_stmt = count_stmt.where(cond)

    total = db.scalar(count_stmt) or 0
    offset = max(page - 1, 0) * page_size
    items = list(db.scalars(stmt.order_by(desc(AuditLog.timestamp)).offset(offset).limit(page_size)).all())
    return items, total
