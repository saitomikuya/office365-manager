from datetime import datetime, timezone
from typing import Optional

from sqlalchemy import (
    Boolean,
    DateTime,
    ForeignKey,
    Index,
    Integer,
    String,
    Text,
)
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.db.database import Base


def utcnow() -> datetime:
    return datetime.now(timezone.utc)


def to_utc_iso(dt: Optional[datetime]) -> Optional[str]:
    """Serialize a datetime (including naive SQLite timestamps) as a UTC ISO-8601 string ending in Z."""
    if dt is None:
        return None
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc).isoformat().replace("+00:00", "Z")


class AdminUser(Base):
    __tablename__ = "admin_users"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    username: Mapped[str] = mapped_column(String(64), unique=True, nullable=False, index=True)
    password_hash: Mapped[str] = mapped_column(String(256), nullable=False)
    is_default_password: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, onupdate=utcnow)


class AdminSession(Base):
    __tablename__ = "admin_sessions"
    digest: Mapped[str] = mapped_column(String(64), primary_key=True)
    username: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    expires: Mapped[int] = mapped_column(Integer, nullable=False, index=True)


class Organization(Base):
    __tablename__ = "organizations"

    id: Mapped[str] = mapped_column(String(64), primary_key=True)
    name: Mapped[str] = mapped_column(String(128), unique=True, nullable=False, index=True)
    cloud_env: Mapped[str] = mapped_column(String(16), default="global", nullable=False)  # 'global' | 'china'
    tenant_id: Mapped[str] = mapped_column(String(128), nullable=False)
    client_id: Mapped[str] = mapped_column(String(128), nullable=False)
    client_secret_enc: Mapped[str] = mapped_column(Text, nullable=False)
    notes: Mapped[Optional[str]] = mapped_column(Text, nullable=True, default="")

    api_status: Mapped[str] = mapped_column(String(16), default="untested", nullable=False)  # untested | ok | error
    api_last_error: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    api_latency_ms: Mapped[Optional[int]] = mapped_column(Integer, nullable=True)
    api_checked_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True)
    permission_status: Mapped[Optional[str]] = mapped_column(String(16))
    permission_checked_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True))

    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, onupdate=utcnow)


class SkuMapping(Base):
    __tablename__ = "sku_mappings"

    sku_part_number: Mapped[str] = mapped_column(String(160), primary_key=True)
    product_name: Mapped[str] = mapped_column(String(256), nullable=False)
    is_custom: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, onupdate=utcnow)


class SystemSetting(Base):
    __tablename__ = "system_settings"

    key: Mapped[str] = mapped_column(String(128), primary_key=True)
    value: Mapped[str] = mapped_column(Text, nullable=False, default="")
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, onupdate=utcnow)


class GraphCooldown(Base):
    """Only active per-tenant backoff deadlines survive a process restart."""
    __tablename__ = "graph_cooldowns"

    tenant_key: Mapped[str] = mapped_column(String(512), primary_key=True)
    until: Mapped[int] = mapped_column(Integer, nullable=False)


class BatchTask(Base):
    __tablename__ = "batch_tasks"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    name: Mapped[str] = mapped_column(String(200), nullable=False)
    org_id: Mapped[Optional[str]] = mapped_column(
        String(64), ForeignKey("organizations.id", ondelete="SET NULL"), nullable=True, index=True
    )
    org_name_snapshot: Mapped[str] = mapped_column(String(128), nullable=False, default="")
    task_type: Mapped[str] = mapped_column(String(48), nullable=False, index=True)
    status: Mapped[str] = mapped_column(String(24), nullable=False, default="pending", index=True)

    config_json: Mapped[str] = mapped_column(Text, nullable=False, default="{}")
    total_count: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    processed_count: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    success_count: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    fail_count: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    concurrency: Mapped[int] = mapped_column(Integer, default=8, nullable=False)

    task_dir: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    last_error: Mapped[Optional[str]] = mapped_column(Text, nullable=True)

    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, index=True)
    started_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True)
    completed_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True)
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, onupdate=utcnow)

    items = relationship("BatchTaskItem", back_populates="task", cascade="all, delete-orphan")


class BatchTaskItem(Base):
    __tablename__ = "batch_task_items"
    __table_args__ = (
        Index("ix_task_items_task_status_seq", "task_id", "status", "seq"),
        Index("ix_task_items_task_status_processed", "task_id", "status", "processed_at"),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    task_id: Mapped[int] = mapped_column(
        Integer, ForeignKey("batch_tasks.id", ondelete="CASCADE"), nullable=False, index=True
    )
    seq: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    target_upn: Mapped[str] = mapped_column(String(256), nullable=False, index=True)
    display_name: Mapped[Optional[str]] = mapped_column(String(256), nullable=True)
    given_name: Mapped[Optional[str]] = mapped_column(String(128), nullable=True)
    surname: Mapped[Optional[str]] = mapped_column(String(128), nullable=True)
    password_enc: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    extra_json: Mapped[str] = mapped_column(Text, nullable=False, default="{}")

    status: Mapped[str] = mapped_column(String(24), nullable=False, default="pending", index=True)
    message: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    normalized_error: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    processed_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True)

    task = relationship("BatchTask", back_populates="items")


class AuditLog(Base):
    __tablename__ = "audit_logs"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    timestamp: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, index=True)
    actor: Mapped[str] = mapped_column(String(64), nullable=False, default="admin")
    category: Mapped[str] = mapped_column(String(48), nullable=False, index=True)
    action: Mapped[str] = mapped_column(String(128), nullable=False)
    org_id: Mapped[Optional[str]] = mapped_column(String(64), nullable=True, index=True)
    org_name: Mapped[Optional[str]] = mapped_column(String(128), nullable=True)
    target: Mapped[Optional[str]] = mapped_column(String(256), nullable=True)
    detail: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    status: Mapped[str] = mapped_column(String(24), nullable=False, default="success")
    ip_address: Mapped[Optional[str]] = mapped_column(String(64), nullable=True)


class RegistrationCampaign(Base):
    __tablename__ = "registration_campaigns"

    id: Mapped[str] = mapped_column(String(64), primary_key=True)
    slug: Mapped[str] = mapped_column(String(64), unique=True, nullable=False, index=True)
    name: Mapped[str] = mapped_column(String(128), nullable=False)
    org_id: Mapped[Optional[str]] = mapped_column(
        String(64), ForeignKey("organizations.id", ondelete="SET NULL"), nullable=True, index=True
    )
    org_name_snapshot: Mapped[str] = mapped_column(String(128), nullable=False, default="")
    enabled: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)

    allowed_domains_json: Mapped[str] = mapped_column(Text, nullable=False, default="[]")
    default_domain: Mapped[str] = mapped_column(String(255), nullable=False, default="")
    sku_ids_json: Mapped[str] = mapped_column(Text, nullable=False, default="[]")
    check_license_quota: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    usage_location: Mapped[str] = mapped_column(String(8), nullable=False, default="")

    password_mode: Mapped[str] = mapped_column(String(24), nullable=False, default="auto_generate")
    force_change_password: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    display_name_mode: Mapped[str] = mapped_column(String(24), nullable=False, default="optional")

    prefix_min_len: Mapped[int] = mapped_column(Integer, default=3, nullable=False)
    prefix_max_len: Mapped[int] = mapped_column(Integer, default=32, nullable=False)
    reserved_prefixes_json: Mapped[str] = mapped_column(Text, nullable=False, default="[]")

    max_registrations: Mapped[Optional[int]] = mapped_column(Integer, nullable=True)
    used_count: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    starts_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True)
    expires_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True)

    turnstile_enabled: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    public_title: Mapped[str] = mapped_column(String(160), nullable=False, default="")
    public_description: Mapped[str] = mapped_column(Text, nullable=False, default="")
    success_message: Mapped[str] = mapped_column(Text, nullable=False, default="")

    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, onupdate=utcnow)

    codes = relationship("RegistrationCode", back_populates="campaign", cascade="all, delete-orphan")


class RegistrationCode(Base):
    __tablename__ = "registration_codes"
    __table_args__ = (
        Index("ix_reg_codes_campaign_code_norm", "campaign_id", "code_norm", unique=True),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    campaign_id: Mapped[str] = mapped_column(
        String(64), ForeignKey("registration_campaigns.id", ondelete="CASCADE"), nullable=False, index=True
    )
    code: Mapped[str] = mapped_column(String(128), nullable=False)
    code_norm: Mapped[str] = mapped_column(String(128), nullable=False)
    code_type: Mapped[str] = mapped_column(String(16), nullable=False, default="unique")  # shared | unique
    max_uses: Mapped[Optional[int]] = mapped_column(Integer, nullable=True)
    used_count: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    is_revoked: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    expires_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True)
    batch_note: Mapped[str] = mapped_column(String(160), nullable=False, default="")
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, index=True)
    last_used_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True)

    campaign = relationship("RegistrationCampaign", back_populates="codes")


class RegistrationRecord(Base):
    __tablename__ = "registration_records"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    campaign_id: Mapped[Optional[str]] = mapped_column(
        String(64), ForeignKey("registration_campaigns.id", ondelete="SET NULL"), nullable=True, index=True
    )
    campaign_name_snapshot: Mapped[str] = mapped_column(String(128), nullable=False, default="")
    code_id: Mapped[Optional[int]] = mapped_column(
        Integer, ForeignKey("registration_codes.id", ondelete="SET NULL"), nullable=True, index=True
    )
    code_snapshot: Mapped[str] = mapped_column(String(128), nullable=False, default="")
    org_id: Mapped[Optional[str]] = mapped_column(
        String(64), ForeignKey("organizations.id", ondelete="SET NULL"), nullable=True, index=True
    )
    org_name_snapshot: Mapped[str] = mapped_column(String(128), nullable=False, default="")
    user_principal_name: Mapped[str] = mapped_column(String(256), nullable=False, index=True)
    display_name: Mapped[str] = mapped_column(String(256), nullable=False, default="")
    assigned_sku_ids_json: Mapped[str] = mapped_column(Text, nullable=False, default="[]")
    status: Mapped[str] = mapped_column(String(24), nullable=False, default="success", index=True)  # success | failed
    message: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    ip_address: Mapped[Optional[str]] = mapped_column(String(64), nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, index=True)


class RegistrationHold(Base):
    """A quota reservation. Survives process death, never contains passwords."""

    __tablename__ = "registration_holds"
    record_id: Mapped[int] = mapped_column(ForeignKey("registration_records.id"), primary_key=True)
    org_id: Mapped[str] = mapped_column(ForeignKey("organizations.id"), index=True)
    campaign_id: Mapped[str] = mapped_column(ForeignKey("registration_campaigns.id"), index=True)
    code_id: Mapped[int] = mapped_column(ForeignKey("registration_codes.id"), index=True)
    tenant_key: Mapped[str] = mapped_column(String(256))
    target: Mapped[str] = mapped_column(String(512), unique=True)
    object_id: Mapped[Optional[str]] = mapped_column(String(128))
    step: Mapped[str] = mapped_column(String(32), default="creating")
    attempts: Mapped[int] = mapped_column(Integer, default=0)
    check_after: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), index=True)


class SubmittedOperation(Base):
    __tablename__ = "submitted_operations"
    key: Mapped[str] = mapped_column(String(160), primary_key=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow, index=True)


class OrganizationSnapshot(Base):
    """Last confirmed inventory totals only. Never used to authorize a mutation."""
    __tablename__ = "organization_snapshots"
    org_id: Mapped[str] = mapped_column(ForeignKey("organizations.id", ondelete="CASCADE"), primary_key=True)
    config_version: Mapped[str] = mapped_column(String(64))
    default_domain: Mapped[Optional[str]] = mapped_column(String(255))
    checked_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    stale: Mapped[bool] = mapped_column(Boolean, default=False)
    totals_json: Mapped[str] = mapped_column(Text)
