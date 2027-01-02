"""Settle acknowledged substeps even when no worker survives to do it."""
import json

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.db.models import BatchTask, BatchTaskItem, utcnow


def settle_cancelled_steps(db: Session, task: BatchTask) -> None:
    """Only partial operations are failures. Unsent work stays unprocessed."""
    partial = db.scalars(select(BatchTaskItem).where(
        BatchTaskItem.task_id == task.id, BatchTaskItem.status == "pending",
        func.coalesce(func.json_extract(BatchTaskItem.extra_json, "$.in_flight"), 0) == 0,
        func.coalesce(func.json_extract(BatchTaskItem.extra_json, "$.uncertain"), 0) == 0,
        (func.json_extract(BatchTaskItem.extra_json, "$.created_id").is_not(None)
         | (func.json_extract(BatchTaskItem.extra_json, "$.status_updated") == 1)
         | (func.json_extract(BatchTaskItem.extra_json, "$.location_updated") == 1)),
    )).all()
    now = utcnow()
    for item in partial:
        extra = json.loads(item.extra_json)
        if extra.get("created_id"):
            message = "账号已创建，许可未分配"
            complete = not (extra.get("sku_ids") or json.loads(task.config_json).get("sku_ids"))
        elif extra.get("status_updated"):
            message = "状态已更新，会话未撤销"
            complete = not json.loads(task.config_json).get("revoke_sessions")
        else:
            message, complete = "地区已更新，许可未变更", False
        item.status = "success" if complete else "failed"
        item.message = message.split("，")[0] if complete else message
        item.normalized_error = None if complete else message
        item.processed_at = now
        task.processed_count += 1
        if complete:
            task.success_count += 1
        else:
            task.fail_count += 1
        task.updated_at = now
