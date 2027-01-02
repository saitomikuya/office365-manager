import json
from typing import Dict

from sqlalchemy import func, select, text

from app.config import settings
from app.core.security import hash_password
from app.db import database
from app.services.task_recovery import settle_cancelled_steps
from app.db.models import AdminUser, BatchTask, BatchTaskItem, SkuMapping, SystemSetting, utcnow

DEFAULT_SETTINGS: Dict[str, str] = {
    "license_low_threshold": "5",
    "license_low_percent": "10",
    "license_expiry_warning_days": "30",
    "default_concurrency": "8",
    "password_change_policy": "preserve",
    "timezone": settings.timezone,
}


def init_db() -> None:
    """Initialize SQLite schema, seed defaults, and recover interrupted tasks."""
    database.configure_database()
    database.Base.metadata.create_all(bind=database.engine)

    # Ensure composite indexes exist on pre-existing databases
    with database.engine.begin() as conn:
        # Nullable and additive so a v2.7 container can still read the same database.
        columns = {row[1] for row in conn.execute(text("PRAGMA table_info(organizations)"))}
        if "permission_status" not in columns:
            conn.execute(text("ALTER TABLE organizations ADD COLUMN permission_status VARCHAR(16)"))
        if "permission_checked_at" not in columns:
            conn.execute(text("ALTER TABLE organizations ADD COLUMN permission_checked_at DATETIME"))
        conn.execute(text("CREATE INDEX IF NOT EXISTS ix_codes_campaign_created "
                          "ON registration_codes (campaign_id, created_at DESC, id DESC)"))
        conn.execute(text("CREATE INDEX IF NOT EXISTS ix_records_campaign_status "
                          "ON registration_records (campaign_id, status)"))
        conn.execute(
            text(
                "CREATE INDEX IF NOT EXISTS ix_task_items_task_status_seq "
                "ON batch_task_items (task_id, status, seq)"
            )
        )
        conn.execute(
            text(
                "CREATE INDEX IF NOT EXISTS ix_task_items_task_status_processed "
                "ON batch_task_items (task_id, status, processed_at)"
            )
        )
        conn.execute(
            text(
                "CREATE UNIQUE INDEX IF NOT EXISTS ix_reg_codes_campaign_code_norm "
                "ON registration_codes (campaign_id, code_norm)"
            )
        )

    with database.db_session() as db:
        # Ensure master key is initialized
        settings.get_encryption_key()

        # 1. Seed default admin user if table is empty
        admin_count = db.scalar(select(func.count(AdminUser.id))) or 0
        if admin_count == 0:
            is_default = settings.admin_password == "admin"
            db.add(
                AdminUser(
                    username=settings.admin_username,
                    password_hash=hash_password(settings.admin_password),
                    is_default_password=is_default,
                    updated_at=utcnow(),
                )
            )

        # 2. Seed or refresh built-in SKU product mappings from JSON (preserve custom overrides)
        sku_count = db.scalar(select(func.count(SkuMapping.sku_part_number))) or 0
        if settings.seed_sku_path.exists():
            try:
                raw_data = json.loads(settings.seed_sku_path.read_text(encoding="utf-8"))
                if isinstance(raw_data, dict):
                    now = utcnow()
                    if sku_count == 0:
                        objects = [
                            SkuMapping(
                                sku_part_number=str(k).strip(),
                                product_name=str(v).strip(),
                                is_custom=False,
                                updated_at=now,
                            )
                            for k, v in raw_data.items()
                            if isinstance(k, str) and isinstance(v, str) and k.strip() and v.strip()
                        ]
                        db.bulk_save_objects(objects)
                    else:
                        existing_builtins = db.scalars(
                            select(SkuMapping).where(SkuMapping.is_custom.is_(False))
                        ).all()
                        for row in existing_builtins:
                            seed_val = raw_data.get(row.sku_part_number)
                            if isinstance(seed_val, str) and seed_val.strip() and row.product_name != seed_val.strip():
                                row.product_name = seed_val.strip()
                                row.updated_at = now
            except Exception as exc:
                print(f"[init_db] Failed to seed SKU mappings: {exc}")

        # 3. Seed default system settings keys if missing
        existing_keys = set(db.scalars(select(SystemSetting.key)).all())
        now = utcnow()
        for key, value in DEFAULT_SETTINGS.items():
            if key not in existing_keys:
                db.add(SystemSetting(key=key, value=value, updated_at=now))

        # 4. Restart recovery: mark any previously running tasks as paused so they can resume
        running_tasks = db.scalars(select(BatchTask).where(BatchTask.status == "running")).all()
        for task in running_tasks:
            task.status = "paused"
            task.last_error = "服务重启中断，可点击继续从断点恢复"
            task.updated_at = now

        # Only writes which crossed the transport boundary have a checkpoint.
        # Older versions also marked queued items, so conservatively hold those.
        interrupted = db.scalars(select(BatchTaskItem).where(
            BatchTaskItem.status == "pending",
            func.json_extract(BatchTaskItem.extra_json, "$.in_flight") == 1,
        )).all()
        for item in interrupted:
            extra = json.loads(item.extra_json)
            extra.pop("in_flight", None)
            extra["uncertain"] = True
            item.extra_json = json.dumps(extra, ensure_ascii=False)
            item.message = item.normalized_error = "中断前的写入结果待核实，请核对目录"
            item.status = "failed"
            item.processed_at = now
            task = item.task
            task.processed_count += 1
            task.fail_count += 1
            task.updated_at = now

        db.flush()
        # A crash may fall between acknowledging a substep and draining a stop.
        cancelled = db.scalars(select(BatchTask).where(
            BatchTask.status == "cancelled", BatchTask.completed_at.is_(None)
        )).all()
        for task in cancelled:
            settle_cancelled_steps(db, task)
            task.completed_at = now
        for task in db.scalars(select(BatchTask).where(
            BatchTask.status == "paused", BatchTask.processed_count >= BatchTask.total_count
        )):
            task.status = "completed"
            task.completed_at = now
            task.last_error = None
            task.updated_at = now
