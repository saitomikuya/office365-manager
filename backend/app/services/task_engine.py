import asyncio
import time
import math
import csv
import io
import json
import random
import re
import shutil
import string
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Set, Tuple
from urllib.parse import quote

from openpyxl import Workbook
from sqlalchemy import desc, func, select
from sqlalchemy.orm import Session

from app.config import settings
from app.core.security import check_password_complexity, cipher, generate_strong_password, sanitize_spreadsheet_cell
from app.db.database import db_session
from app.db.models import BatchTask, BatchTaskItem, Organization, to_utc_iso, utcnow
from app.services.cache import invalidate_org_user_cache
from app.services.graph_gate import background_reads
from app.services.graph_client import (
    GraphAPIError,
    GraphCredentials,
    graph_client,
    normalize_error_message,
    task_dispatch,
)
from app.services.org_service import get_org_credentials
from app.services.overview import config_version
from app.services.task_recovery import settle_cancelled_steps
from app.services.user_service import (
    _safe_mail_nickname,
    _read_by_id,
    assign_licenses_with_retry,
    get_tenant_country_code,
    list_normal_users_for_delete,
    validate_removal,
)

TASK_TYPE_LABELS: Dict[str, str] = {
    "batch_create_rule": "规则批量创建",
    "batch_create_csv": "CSV 导入创建",
    "batch_delete": "批量删除用户",
    "batch_reset_password": "批量重置密码",
    "batch_license": "批量分配/回收许可",
    "batch_status": "批量启用/禁用",
}

TASK_STATUS_LABELS: Dict[str, str] = {
    "pending": "未启动",
    "running": "运行中",
    "paused": "已暂停",
    "pausing": "正在暂停",
    "stopping": "正在停止",
    "completed": "已完成",
    "cancelled": "已终止",
    "failed": "失败",
}

FIRST_NAMES = [
    "James", "Mary", "Robert", "Patricia", "John", "Jennifer",
    "Michael", "Linda", "William", "Elizabeth", "David", "Barbara",
    "Richard", "Susan", "Joseph", "Jessica", "Thomas", "Sarah",
    "Charles", "Karen", "Christopher", "Nancy", "Daniel", "Lisa",
    "Matthew", "Betty", "Anthony", "Margaret", "Mark", "Sandra",
    "Donald", "Ashley", "Steven", "Kimberly", "Paul", "Donna",
    "Andrew", "Emily", "Joshua", "Michelle", "Kenneth", "Carol",
    "Kevin", "Amanda", "Brian", "Melissa", "Edward", "Rebecca",
]

LAST_NAMES = [
    "Smith", "Johnson", "Williams", "Jones", "Brown", "Davis",
    "Miller", "Wilson", "Moore", "Taylor", "Anderson", "Thomas",
    "Jackson", "White", "Harris", "Martin", "Thompson", "Garcia",
    "Martinez", "Robinson", "Clark", "Rodriguez", "Lewis", "Lee",
    "Walker", "Hall", "Allen", "Young", "King", "Wright",
    "Scott", "Torres", "Nguyen", "Hill", "Flores", "Green",
    "Adams", "Nelson", "Baker", "Hall", "Rivera", "Campbell",
]


def valid_upn(value: str) -> bool:
    if not isinstance(value, str) or len(value) > 254:
        return False
    return bool(re.fullmatch(r"[a-zA-Z0-9_!#^~.'-]+@[a-zA-Z0-9-]+(?:\.[a-zA-Z0-9-]+)+", value))


def parse_upn_list(raw_text: str) -> List[str]:
    """Parse pasted or uploaded account lines (supports 'user@domain ---- password' or plain 'user@domain')."""
    seen: Set[str] = set()
    result: List[str] = []
    for idx, line in enumerate((raw_text or "").splitlines(), 1):
        s = line.strip()
        if not s or s.startswith("#"):
            continue
        if "----" in s:
            upn = s.split("----", 1)[0].strip()
        elif "," in s:
            upn = s.split(",", 1)[0].strip()
        elif "\t" in s:
            upn = s.split("\t", 1)[0].strip()
        else:
            upn = s.split()[0].strip()
        if not valid_upn(upn):
            raise ValueError(f"第 {idx} 行登录名格式无效")
        if upn.lower() not in seen:
            seen.add(upn.lower())
            result.append(upn)
    return result


def _sanitize_filename(name: str) -> str:
    cleaned = re.sub(r"[^A-Za-z0-9\u4e00-\u9fff_-]+", "_", name.strip())
    return cleaned[:48] or "task"


def _suffix_length(total_count: int) -> int:
    n = 3
    while 36 ** n < max(total_count, 1):
        n += 1
    return n


def _generate_username_local(
    prefix_type: str,
    prefix_value: str,
    suffix_type: str,
    seq: int,
    total_count: int,
    first_name: str,
    last_name: str,
) -> str:
    slen = _suffix_length(total_count)
    if prefix_type == "custom":
        base = re.sub(r"[^a-zA-Z0-9._-]", "", (prefix_value or "user").strip()) or "user"
    elif prefix_type == "random":
        base = "".join(random.choices(string.ascii_lowercase + string.digits, k=max(6, slen)))
    else:
        base = f"{first_name.lower()}.{last_name.lower()}"

    if suffix_type == "random_digits":
        suffix = "".join(random.choices(string.digits, k=max(4, slen)))
    elif suffix_type == "sequential":
        width = max(3, len(str(total_count)))
        suffix = str(seq).zfill(width)
    else:
        suffix = ""

    return f"{base}{suffix}"


def preview_create_csv(raw_bytes: bytes, default_domain: str = "", default_sku_ids: Optional[List[str]] = None) -> Dict[str, Any]:
    """Parse and validate a CSV file for batch_create_csv before creating a task."""
    try:
        text = raw_bytes.decode("utf-8-sig")
    except UnicodeDecodeError:
        text = raw_bytes.decode("gb18030", errors="replace")

    reader = csv.DictReader(io.StringIO(text))
    if not reader.fieldnames:
        raise ValueError("CSV 文件缺少表头")

    rows: List[Dict[str, Any]] = []
    valid_count = 0
    error_count = 0
    seen_upns: Set[str] = set()

    for idx, raw_row in enumerate(reader, start=2):
        if idx > 5001:
            raise ValueError("单次最多导入 5000 行")
        norm = {k.strip().lower(): (v or "").strip() for k, v in raw_row.items() if k}
        username = norm.get("username") or norm.get("local_part") or norm.get("upn") or norm.get("user_principal_name") or ""
        domain = norm.get("domain") or default_domain.strip()
        display_name = norm.get("display_name") or norm.get("name") or ""
        given_name = norm.get("given_name") or norm.get("first_name") or ""
        surname = norm.get("surname") or norm.get("last_name") or ""
        password = norm.get("password") or ""
        usage_location = (norm.get("usage_location") or "").upper()
        sku_field = norm.get("sku_ids") or norm.get("licenses") or ""
        row_skus = [s.strip() for s in re.split(r"[;|,]", sku_field) if s.strip()] if sku_field else list(default_sku_ids or [])

        errors: List[str] = []
        if None in raw_row:
            errors.append("列数超出表头，请检查逗号和引号")
        if "@" in username:
            local_part, extracted_domain = username.split("@", 1)
            upn = f"{local_part.strip()}@{extracted_domain.strip()}"
            domain = extracted_domain.strip()
        else:
            local_part = username.strip()
            if not local_part:
                errors.append("缺少 username/upn")
            if not domain:
                errors.append("缺少 domain")
            upn = f"{local_part}@{domain}" if local_part and domain else local_part

        if not display_name:
            if given_name or surname:
                display_name = f"{given_name} {surname}".strip()
            elif local_part:
                display_name = local_part
            else:
                errors.append("缺少 display_name")

        if not valid_upn(upn):
            errors.append("请填写完整、有效的登录名和域名")
        if upn and "@" in upn:
            if upn.lower() in seen_upns:
                errors.append("文件中 UPN 重复")
            else:
                seen_upns.add(upn.lower())

        if password:
            ok, msg = check_password_complexity(password)
            if not ok:
                errors.append(msg or "密码不符合复杂度")

        if usage_location and not re.fullmatch("[A-Z]{2}", usage_location):
            errors.append("usage_location 应为 2 位国家代码（如 US/CN）")

        is_valid = len(errors) == 0
        if is_valid:
            valid_count += 1
        else:
            error_count += 1

        rows.append(
            {
                "row_num": idx,
                "display_name": display_name,
                "given_name": given_name,
                "surname": surname,
                "username": local_part,
                "domain": domain,
                "upn": upn,
                "password": password,
                "auto_password": not bool(password),
                "sku_ids": row_skus,
                "usage_location": usage_location,
                "valid": is_valid,
                "errors": errors,
            }
        )

    return {
        "total": len(rows),
        "valid_count": valid_count,
        "error_count": error_count,
        "rows": rows,
    }


def csv_create_template() -> str:
    return "display_name,given_name,surname,username,domain,password,sku_ids,usage_location\n张三,三,张,zhang.san,example.com,,\"\",US\n"


def uncertain_item():
    return func.coalesce(func.json_extract(BatchTaskItem.extra_json, "$.uncertain"), 0) == 1


def serialize_tasks(db: Session, tasks) -> List[Dict[str, Any]]:
    ids = [t.id for t in tasks if t.fail_count or t.processed_count > t.success_count]
    counts = {tid: (held, closed) for tid, held, closed in db.execute(select(
        BatchTaskItem.task_id, func.count().filter(uncertain_item()),
        func.count().filter(BatchTaskItem.status == "closed"),
    ).where(BatchTaskItem.task_id.in_(ids), BatchTaskItem.status.in_(["failed", "closed"]))
        .group_by(BatchTaskItem.task_id))} if ids else {}
    return [serialize_task(task, *counts.get(task.id, (0, 0))) for task in tasks]


def serialize_task(task: BatchTask, pending_review=0, closed=0) -> Dict[str, Any]:
    eta_seconds: Optional[int] = None
    rate_per_min: Optional[float] = None
    if task.status == "running":
        has_live_run = "task_engine" in globals() and task_engine.is_running(task.id)
        if has_live_run:
            live_rate = task_engine.get_live_rate(task.id)
            if live_rate is not None and live_rate > 0:
                rate_per_min = round(live_rate * 60, 1)
                remaining = max(task.total_count - task.processed_count, 0)
                if remaining > 0:
                    eta_seconds = int(remaining / live_rate)
        elif task.started_at and task.processed_count > 0:
            started = task.started_at
            if started.tzinfo is None:
                started = started.replace(tzinfo=timezone.utc)
            elapsed = max((datetime.now(timezone.utc) - started).total_seconds(), 0.5)
            rate_per_sec = task.processed_count / elapsed
            rate_per_min = round(rate_per_sec * 60, 1)
            remaining = max(task.total_count - task.processed_count, 0)
            if rate_per_sec > 0 and remaining > 0:
                eta_seconds = int(remaining / rate_per_sec)

    try:
        cfg = json.loads(task.config_json or "{}")
    except Exception:
        cfg = {}
    # Never leak custom_password plaintext outside detail/export carelessly; mask flag provided
    safe_cfg = {k:v for k,v in cfg.items() if "password" not in k and not k.startswith("_")}
    safe_cfg["has_custom_password"] = bool(cfg.get("custom_password_enc"))
    for key in ("password_rule","force_change_password"):
        if key in cfg:
            safe_cfg[key] = cfg[key]
    if safe_cfg.get("custom_password"):
        safe_cfg["has_custom_password"] = True
        safe_cfg.pop("custom_password", None)

    state = task_engine._runs.get(task.id)
    status = task.status
    if state and state.cancel_event.is_set() and status in ("paused", "cancelled"):
        status = "stopping" if status == "cancelled" else "pausing"
    in_flight = len(state.sending) if state else 0
    unprocessed = max(0, task.total_count - task.processed_count - in_flight)
    skipped = unprocessed if status in ("completed", "cancelled") else 0
    label = TASK_STATUS_LABELS.get(status, status)
    retry_after = max(0, math.ceil(cfg.get("_retry_at", 0) - time.time())) if status in ("paused", "pending", "failed") else 0
    if retry_after:
        label = "限流等待"
    if status == "completed":
        if pending_review:
            label = "待核实"
        elif task.fail_count:
            label = "部分完成" if task.success_count else "全部失败"
        elif closed:
            label = "已人工处理"
        elif skipped:
            label = "部分未执行"
    progress_percent = round((task.processed_count / task.total_count) * 100, 1) if task.total_count > 0 else 0
    return {
        "id": task.id,
        "name": task.name,
        "org_id": task.org_id,
        "org_name": task.org_name_snapshot,
        "task_type": task.task_type,
        "task_type_label": TASK_TYPE_LABELS.get(task.task_type, task.task_type),
        "status": status,
        "in_flight": in_flight,
        "unprocessed_count": unprocessed,
        "confirmed_fail_count": max(0, task.fail_count - pending_review),
        "closed_count": closed,
        "retry_after": retry_after,
        "requires_new_task": not cfg.get("_scope") and task.task_type in ("batch_create_rule", "batch_create_csv"),
        "needs_recheck": (
            (not cfg.get("_scope") and task.task_type in ("batch_status", "batch_reset_password", "batch_license", "batch_delete"))
            or (task.task_type == "batch_delete" and (task.status == "pending" or cfg.get("_recheck_required"))
                and time.time() - cfg.get("_reviewed_at", 0) > 600)
        ),
        "status_label": label,
        "pending_review": pending_review,
        "skipped_count": skipped,
        "config": safe_cfg,
        "total_count": task.total_count,
        "processed_count": task.processed_count,
        "success_count": task.success_count,
        "fail_count": task.fail_count,
        "progress_percent": progress_percent,
        "concurrency": task.concurrency,
        "eta_seconds": eta_seconds,
        "rate_per_min": rate_per_min,
        "last_error": task.last_error,
        "created_at": to_utc_iso(task.created_at),
        "started_at": to_utc_iso(task.started_at),
        "completed_at": to_utc_iso(task.completed_at),
    }


def get_task_failure_summary(db: Session, task_id: int) -> List[Dict[str, Any]]:
    reason = func.coalesce(func.nullif(BatchTaskItem.normalized_error, ""), BatchTaskItem.message)
    rows = db.execute(
        select(reason, func.count(BatchTaskItem.id))
        .where(BatchTaskItem.task_id == task_id, BatchTaskItem.status == "failed", ~uncertain_item())
        .group_by(reason)
        .order_by(desc(func.count(BatchTaskItem.id)))
    ).all()
    return [{"reason": normalize_error_message(r[0]) if r[0] else "未记录原因，请查看任务日志", "count": int(r[1])} for r in rows]


def _encode_user_ref(ref: str) -> str:
    """URL-encode user IDs or UPNs (preserving @, ., -, _) so guest #EXT# UPNs work safely."""
    return quote(ref, safe="@.-_")


def read_task_log_tail(task_dir: Optional[str], limit: int = 120, max_bytes: int = 131072) -> Tuple[List[str], bool]:
    if not task_dir:
        return [], False
    log_path = Path(task_dir) / "task.log"
    if not log_path.exists():
        return [], False
    try:
        size = log_path.stat().st_size
        truncated_by_bytes = False
        with open(log_path, "rb") as fh:
            if size > max_bytes:
                fh.seek(size - max_bytes)
                truncated_by_bytes = True
            chunk = fh.read()
        text = chunk.decode("utf-8", errors="replace")
        lines = text.splitlines()
        if truncated_by_bytes and lines:
            lines = lines[1:]
        if len(lines) > limit:
            return lines[-limit:], True
        return lines, truncated_by_bytes
    except Exception:
        return [], False


def create_batch_task(
    db: Session,
    org_id: str,
    name: str,
    task_type: str,
    config: Dict[str, Any],
    concurrency: int = 8,
    prebuilt_items: Optional[List[Dict[str, Any]]] = None,
) -> BatchTask:
    if task_type not in TASK_TYPE_LABELS:
        raise ValueError(f"不支持的任务类型: {task_type}")
    org = db.get(Organization, org_id)
    if not org:
        raise ValueError("未找到指定组织")
    clean_name = name.strip()
    if not clean_name:
        raise ValueError("任务名称不能为空")
    concurrency = max(1, min(int(concurrency or 8), 20))

    stored_config = dict(config or {})
    if stored_config.get("_scope", config_version(org)) != config_version(org):
        raise ValueError("组织凭据已变化，请重新核对范围")
    stored_config["_scope"] = config_version(org)
    if prebuilt_items and len(prebuilt_items) > 5000:
        raise ValueError("单次最多处理 5000 人，请分批提交")
    if stored_config.get("prefix_type") == "custom" and stored_config.get("suffix_type") == "none" and int(stored_config.get("total_count") or 0) > 1:
        raise ValueError("多个账号使用相同前缀时，请添加后缀")
    # Validate per task type
    if task_type == "batch_create_rule":
        total = int(stored_config.get("total_count") or 0)
        if total > 5000:
            raise ValueError("单次最多创建 5000 人，请分批处理")
        if total <= 0:
            raise ValueError("创建数量必须大于 0")
        if not stored_config.get("domain"):
            raise ValueError("请选择域名")
        pw_rule = stored_config.get("password_rule", "random")
        if pw_rule == "same":
            pw = str(stored_config.get("custom_password") or "").strip()
            ok, msg = check_password_complexity(pw)
            if not ok:
                raise ValueError(msg or "统一密码不符合复杂度要求")
            stored_config["custom_password_enc"] = cipher.encrypt(pw)
            stored_config.pop("custom_password", None)
        total_count = total

    elif task_type == "batch_create_csv":
        if not prebuilt_items:
            raise ValueError("CSV 导入任务至少需要 1 条有效账号记录")
        total_count = len(prebuilt_items)

    elif task_type == "batch_delete":
        delete_all = bool(stored_config.get("delete_all_normal"))
        if delete_all:
            total_count = len(prebuilt_items or [])
            if not total_count:
                raise ValueError("请重新核对待删除名单")
        else:
            if not prebuilt_items:
                raise ValueError("请提供要删除的账号列表")
            total_count = len(prebuilt_items)

    elif task_type == "batch_reset_password":
        if not prebuilt_items:
            raise ValueError("请提供要重置密码的账号列表")
        pw_rule = stored_config.get("password_rule", "random")
        if pw_rule == "same":
            pw = str(stored_config.get("custom_password") or "").strip()
            ok, msg = check_password_complexity(pw)
            if not ok:
                raise ValueError(msg or "统一密码不符合复杂度要求")
            stored_config["custom_password_enc"] = cipher.encrypt(pw)
            stored_config.pop("custom_password", None)
        total_count = len(prebuilt_items)

    elif task_type == "batch_license":
        if not prebuilt_items:
            raise ValueError("请提供要操作的账号列表")
        add_skus = [s for s in stored_config.get("add_sku_ids", []) if s]
        rem_skus = [s for s in stored_config.get("remove_sku_ids", []) if s]
        if set(add_skus) & set(rem_skus):
            raise ValueError("同一许可不能同时添加和移除")
        if not add_skus and not rem_skus:
            raise ValueError("请至少选择一个要添加或移除的许可证")
        total_count = len(prebuilt_items)

    elif task_type == "batch_status":
        if not prebuilt_items:
            raise ValueError("请提供要操作的账号列表")
        if not isinstance(stored_config.get("account_enabled"), bool):
            raise ValueError("请指定目标启用状态")
        total_count = len(prebuilt_items)
    else:
        total_count = len(prebuilt_items or [])

    # Ensure we never persist raw custom_password plaintext in config_json
    stored_config.pop("custom_password", None)

    task = BatchTask(
        name=clean_name,
        org_id=org.id,
        org_name_snapshot=org.name,
        task_type=task_type,
        status="pending",
        config_json=json.dumps(stored_config, ensure_ascii=False),
        total_count=total_count,
        processed_count=0,
        success_count=0,
        fail_count=0,
        concurrency=concurrency,
    )
    db.add(task)
    db.flush()

    settings.ensure_dirs()
    task_dir = settings.tasks_dir / f"task_{task.id}_{_sanitize_filename(clean_name)}"
    task_dir.mkdir(parents=True, exist_ok=True)
    task.task_dir = str(task_dir)

    if prebuilt_items:
        item_objs: List[BatchTaskItem] = []
        for idx, item in enumerate(prebuilt_items, start=1):
            pw_plain = item.get("password") or ""
            pw_enc = cipher.encrypt(pw_plain) if pw_plain else None
            extra = item.get("extra") or {}
            item_objs.append(
                BatchTaskItem(
                    task_id=task.id,
                    seq=idx,
                    target_upn=item["target_upn"],
                    display_name=item.get("display_name"),
                    given_name=item.get("given_name"),
                    surname=item.get("surname"),
                    password_enc=pw_enc,
                    extra_json=json.dumps(extra, ensure_ascii=False),
                    status="pending",
                )
            )
        db.bulk_save_objects(item_objs)

    db.commit()
    db.refresh(task)
    return task


def export_task_results(db: Session, task_id: int, fmt: str = "txt", separator: str = " ---- ", sensitive: bool = False) -> Tuple[bytes, str, str]:
    task = db.get(BatchTask, task_id)
    if not task:
        raise ValueError("任务不存在")
    items = list(
        db.scalars(
            select(BatchTaskItem)
            .where(BatchTaskItem.task_id == task_id)
            .order_by(BatchTaskItem.seq.asc(), BatchTaskItem.id.asc())
        ).all()
    )
    fmt = fmt.lower().strip()
    base_name = f"{_sanitize_filename(task.name)}_task{task.id}"

    def _dec_pw(item: BatchTaskItem) -> str:
        if not sensitive or not item.password_enc:
            return ""
        try:
            return cipher.decrypt(item.password_enc)
        except Exception:
            return ""

    def _should_export_pw(item: BatchTaskItem) -> bool:
        if item.status == "success":
            return True
        extra = json.loads(item.extra_json or "{}")
        if extra.get("created_id"):
            return True
        if extra.get("uncertain") and item.password_enc and task.task_type in (
            "batch_create_rule",
            "batch_create_csv",
            "batch_reset_password",
        ):
            return True
        return False

    def outcome(item):
        extra = json.loads(item.extra_json or "{}")
        if extra.get("uncertain"):
            return "review"
        if extra.get("in_flight"):
            return "processing"
        if item.status == "pending" and task.status == "cancelled":
            return "skipped"
        return item.status

    if fmt == "txt":
        lines: List[str] = []
        for item in items:
            if sensitive and task.task_type in ("batch_create_rule", "batch_create_csv", "batch_reset_password"):
                if not _should_export_pw(item):
                    continue
                pw = _dec_pw(item)
                lines.append(f"{item.target_upn}{separator}{pw}")
            else:
                lines.append(f"{item.target_upn}{separator}{outcome(item)}{separator}{item.message or ''}")
        content = ("\n".join(lines) + ("\n" if lines else "")).encode("utf-8")
        return content, "text/plain; charset=utf-8", f"{base_name}.txt"

    if fmt == "csv":
        buf = io.StringIO()
        writer = csv.writer(buf)
        writer.writerow(["序号", "账号 (UPN)", "显示名称", "姓", "名", "密码", "状态", "详情", "处理时间"])
        for item in items:
            writer.writerow([
                item.seq,
                sanitize_spreadsheet_cell(item.target_upn),
                sanitize_spreadsheet_cell(item.display_name or ""),
                sanitize_spreadsheet_cell(item.surname or ""),
                sanitize_spreadsheet_cell(item.given_name or ""),
                _dec_pw(item) if _should_export_pw(item) else "",
                sanitize_spreadsheet_cell(outcome(item)),
                sanitize_spreadsheet_cell(item.message or ""),
                to_utc_iso(item.processed_at) or "",
            ])
        return ("\ufeff" + buf.getvalue()).encode("utf-8"), "text/csv; charset=utf-8", f"{base_name}.csv"

    if fmt == "xlsx":
        wb = Workbook()
        ws = wb.active
        ws.title = "任务结果"
        ws.append(["序号", "账号 (UPN)", "显示名称", "姓", "名", "密码", "状态", "详情", "处理时间"])
        for item in items:
            ws.append([
                item.seq,
                sanitize_spreadsheet_cell(item.target_upn),
                sanitize_spreadsheet_cell(item.display_name or ""),
                sanitize_spreadsheet_cell(item.surname or ""),
                sanitize_spreadsheet_cell(item.given_name or ""),
                _dec_pw(item) if _should_export_pw(item) else "",
                sanitize_spreadsheet_cell(outcome(item)),
                sanitize_spreadsheet_cell(item.message or ""),
                to_utc_iso(item.processed_at) or "",
            ])
        out = io.BytesIO()
        wb.save(out)
        return (
            out.getvalue(),
            "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
            f"{base_name}.xlsx",
        )

    raise ValueError("导出格式仅支持 txt、csv、xlsx")


@dataclass
class TaskRunState:
    task_id: int
    cancel_event: asyncio.Event = field(default_factory=asyncio.Event)
    async_task: Optional[asyncio.Task] = None
    run_started_monotonic: float = field(default_factory=time.monotonic)
    run_processed: int = 0
    sending: Set[int] = field(default_factory=set)
    throttled_until: float = 0
    wrote: bool = False


class TaskEngine:
    """In-process async batch task orchestrator backed by SQLite WAL for durability."""

    def __init__(self) -> None:
        self._runs: Dict[int, TaskRunState] = {}
        self._lock = asyncio.Lock()

    def is_running(self, task_id: int) -> bool:
        state = self._runs.get(task_id)
        return bool(state and state.async_task and not state.async_task.done())

    def get_live_rate(self, task_id: int) -> Optional[float]:
        state = self._runs.get(task_id)
        if not state or not state.async_task or state.async_task.done() or state.run_processed <= 0:
            return None
        elapsed = max(time.monotonic() - state.run_started_monotonic, 0.5)
        return state.run_processed / elapsed

    async def _validate_delete(self, task_id: int, failed_only: bool = False) -> None:
        with db_session() as db:
            task = db.get(BatchTask, task_id)
            if not task or task.task_type != "batch_delete":
                return
            org_id = task.org_id
            cfg = json.loads(task.config_json)
            initial = not task.started_at
            if (initial or cfg.get("_recheck_required")) and time.time() - cfg.get("_reviewed_at", 0) > 600:
                raise ValueError("删除预览已过期，请重新核对名单")
            rows = db.scalars(select(BatchTaskItem).where(
                BatchTaskItem.task_id == task_id,
                BatchTaskItem.status == ("failed" if failed_only else "pending"),
                ~uncertain_item() if failed_only else True,
            )).all()
            snapshot = {r.target_upn.lower(): json.loads(r.extra_json).get("user_id") for r in rows}
        if not snapshot or not all(snapshot.values()):
            raise ValueError("没有已核实的账号，请重新预览并创建任务")
        try:
            wanted = None if initial and cfg.get("delete_all_normal") else list(snapshot)
            live = await list_normal_users_for_delete(org_id, cfg.get("exclude_upns") or [], wanted)
        except GraphAPIError as exc:
            if exc.status_code == 429:
                raise
            raise ValueError("角色核验未完成，已停止删除。" + exc.message) from exc
        current = {r["user_principal_name"].lower():r["id"] for r in live}
        if ((initial and cfg.get("delete_all_normal") and snapshot != current)
                or any(current.get(upn) != uid for upn,uid in snapshot.items())):
            raise ValueError("名单或角色已变化，未执行删除。请重新预览")

    def _check_scope(self, db, task, failed_only=False):
        if not task.org_id:
            raise ValueError("任务关联的组织已被删除，无法执行")
        cfg = json.loads(task.config_json)
        org = db.get(Organization, task.org_id)
        if not org or not cfg.get("_scope") or cfg["_scope"] != config_version(org):
            raise ValueError("任务与当前组织的关联未核实，请先重新核对名单或新建任务")
        if task.task_type in ("batch_reset_password", "batch_license", "batch_status", "batch_delete"):
            missing = db.scalar(select(BatchTaskItem.id).where(
                BatchTaskItem.task_id == task.id,
                BatchTaskItem.status == ("failed" if failed_only else "pending"),
                ~uncertain_item(),
                func.coalesce(func.json_extract(BatchTaskItem.extra_json, "$.user_id"), "") == "",
            ).limit(1))
            if missing:
                raise ValueError("旧任务没有已核实的账号标识，请先重新核对名单")
        if cfg.get("_retry_at", 0) > time.time():
            raise ValueError(f"此组织暂缓，请在 {math.ceil(cfg['_retry_at'] - time.time())} 秒后继续")
        return cfg

    async def start_or_resume(self, task_id: int, *, _skip_delete_validation: bool = False) -> None:
        with db_session() as db:
            task = db.get(BatchTask, task_id)
            if not task:
                raise ValueError("任务不存在")
            if self.is_running(task_id):
                raise ValueError("任务正在执行或收尾，请稍后再试")
            if task.status not in ("pending", "paused", "failed"):
                raise ValueError(f"当前状态（{TASK_STATUS_LABELS.get(task.status, task.status)}）无法启动")
            self._check_scope(db, task)
            stamp = task.updated_at
        if not _skip_delete_validation:
            await self._validate_delete(task_id)
        async with self._lock:
            with db_session() as db:
                task = db.get(BatchTask, task_id)
                if not task or self.is_running(task_id) or task.updated_at != stamp or task.status not in ("pending", "paused", "failed"):
                    raise ValueError("任务已变化，请刷新后再试")
                cfg = self._check_scope(db, task)
                cfg.pop("_retry_at", None)
                cfg.pop("_recheck_required", None)
                task.config_json = json.dumps(cfg, ensure_ascii=False)
                task.status = "running"
                task.last_error = None
                if task.started_at is None:
                    task.started_at = utcnow()
                task.updated_at = utcnow()

            state = TaskRunState(task_id=task_id)
            with background_reads():
                state.async_task = asyncio.create_task(self._run_task(state), name=f"batch-task-{task_id}")
            self._runs[task_id] = state

    async def _stop(self, task_id: int, cancel: bool) -> None:
        async with self._lock:
            with db_session() as db:
                task = db.get(BatchTask, task_id)
                if not task:
                    raise ValueError("任务不存在")
                target = "cancelled" if cancel else "paused"
                if task.status == target:
                    return
                if task.status not in (("pending", "running", "paused", "failed") if cancel else ("running",)):
                    raise ValueError("当前状态无法终止" if cancel else "仅运行中的任务可以暂停")
                state = self._runs.get(task_id)
                if state:
                    state.cancel_event.set()
                task.status = target
                if cancel and not state:
                    settle_cancelled_steps(db, task)
                    task.completed_at = utcnow()
                task.updated_at = utcnow()

    async def pause(self, task_id: int) -> None:
        await self._stop(task_id, False)

    async def cancel(self, task_id: int) -> None:
        await self._stop(task_id, True)

    async def retry_failed_items(self, task_id: int) -> int:
        with db_session() as db:
            task = db.get(BatchTask, task_id)
            if not task or self.is_running(task_id):
                raise ValueError("任务已移除或仍在运行，请刷新")
            self._check_scope(db, task, failed_only=True)
            before = task.updated_at
        await self._validate_delete(task_id, failed_only=True)
        async with self._lock:
            existing = self._runs.get(task_id)
            if existing and existing.async_task and not existing.async_task.done():
                raise ValueError("任务正在运行中，请先暂停或等待完成后再重试失败项")

            with db_session() as db:
                task = db.get(BatchTask, task_id)
                if not task:
                    raise ValueError("任务不存在")
                if task.status == "running" or task.updated_at != before:
                    raise ValueError("任务状态已变化，请刷新后重试")
                if not task.org_id:
                    raise ValueError("任务关联的组织已被删除，无法重试")

                self._check_scope(db, task, failed_only=True)
                failed_items = list(
                    db.scalars(
                        select(BatchTaskItem).where(
                            BatchTaskItem.task_id == task_id,
                            BatchTaskItem.status == "failed",
                        )
                    ).all()
                )
                if not failed_items:
                    raise ValueError("没有可重试的失败记录")

                safe = [row for row in failed_items if not json.loads(row.extra_json or "{}").get("uncertain")]
                held_count = len(failed_items) - len(safe)
                if not safe:
                    raise ValueError("含结果待核实的操作，请先核对目录，避免重复执行")
                failed_items = safe
                # Freeze never-attempted rows after termination. They cannot be picked up by a retry.
                if task.status == "cancelled":
                    db.query(BatchTaskItem).filter_by(task_id=task_id, status="pending").update(
                        {"status":"skipped","message":"已终止，未执行"})
                elif db.scalar(select(BatchTaskItem.id).filter_by(task_id=task_id, status="pending").limit(1)):
                    raise ValueError("仍有未处理项目，请先继续或终止原任务")
                for item in failed_items:
                    item.status = "pending"
                    item.message = None
                    item.normalized_error = None
                    item.processed_at = None

                success_count = db.scalar(
                    select(func.count(BatchTaskItem.id)).where(
                        BatchTaskItem.task_id == task_id,
                        BatchTaskItem.status == "success",
                    )
                ) or 0
                task.success_count = int(success_count)
                closed = db.scalar(select(func.count()).select_from(BatchTaskItem).filter_by(task_id=task_id, status="closed"))
                task.processed_count = int(success_count) + held_count + (closed or 0)
                task.fail_count = held_count
                task.status = "paused"
                task.completed_at = None
                task.last_error = None
                task.updated_at = utcnow()
                reset_count = len(failed_items)

        await self.start_or_resume(task_id, _skip_delete_validation=True)
        return reset_count

    async def delete_task_artifacts(self, task_id: int) -> None:
        async with self._lock:
            with db_session() as db:
                task = db.get(BatchTask, task_id)
                if not task:
                    raise ValueError("任务不存在")
                if self.is_running(task_id) or task.status == "running":
                    raise ValueError("任务尚未停止，请先终止并等待处理中的请求返回")
                held = db.scalar(select(func.count()).select_from(BatchTaskItem).where(
                    BatchTaskItem.task_id == task_id,
                    uncertain_item() | (func.json_extract(BatchTaskItem.extra_json, "$.in_flight") == 1),
                ))
                if held:
                    raise ValueError(f"还有 {held} 条结果待核实，请先查看记录")
                task_dir = task.task_dir
                db.delete(task)
            if task_dir:
                shutil.rmtree(task_dir, ignore_errors=True)

    async def shutdown(self) -> None:
        """Gracefully mark running tasks as paused on shutdown so they can resume after restart."""
        active = [s for s in self._runs.values() if s.async_task and not s.async_task.done()]
        active_ids = [s.task_id for s in active]
        for s in active:
            s.cancel_event.set()
        if active:
            await asyncio.gather(*[s.async_task for s in active if s.async_task], return_exceptions=True)
        if active_ids:
            now = utcnow()
            with db_session() as db:
                tasks = db.scalars(
                    select(BatchTask).where(BatchTask.id.in_(active_ids), BatchTask.status == "running")
                ).all()
                for task in tasks:
                    task.status = "paused"
                    task.last_error = "服务重启中断，可点击继续从断点恢复"
                    task.updated_at = now

    def _append_log(self, log_path: Optional[Path], upn: str, status: str, message: str) -> None:
        if not log_path:
            return
        try:
            log_path.parent.mkdir(parents=True, exist_ok=True)
            ts = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
            with open(log_path, "a", encoding="utf-8") as fh:
                fh.write(f"[{ts}]\t{status.upper()}\t{upn}\t{message}\n")
        except Exception:
            pass

    def _prepare_pending_items(
        self, task_id: int, org_id: str, task_type: str, cfg: Dict[str, Any], creds: GraphCredentials
    ) -> None:
        """Generate BatchTaskItem rows lazily for rule-create or delete-all tasks if not yet created."""
        with db_session() as db:
            existing_count = db.scalar(
                select(func.count(BatchTaskItem.id)).where(BatchTaskItem.task_id == task_id)
            ) or 0
            if existing_count > 0:
                return

        if task_type == "batch_create_rule":
            total = int(cfg.get("total_count") or 0)
            domain = cfg.get("domain", "")
            prefix_type = cfg.get("prefix_type", "name")
            prefix_value = cfg.get("prefix_value", "")
            suffix_type = cfg.get("suffix_type", "random_digits")
            pw_rule = cfg.get("password_rule", "random")
            same_pw = ""
            if pw_rule == "same" and cfg.get("custom_password_enc"):
                same_pw = cipher.decrypt(cfg["custom_password_enc"])

            used_locals: Set[str] = set()
            items_to_add: List[BatchTaskItem] = []
            for seq in range(1, total + 1):
                first = random.choice(FIRST_NAMES)
                last = random.choice(LAST_NAMES)
                # Ensure unique local part within task
                for _ in range(50):
                    local = _generate_username_local(prefix_type, prefix_value, suffix_type, seq, total, first, last)
                    if local.lower() not in used_locals:
                        used_locals.add(local.lower())
                        break
                    first = random.choice(FIRST_NAMES)
                    last = random.choice(LAST_NAMES)
                else:
                    local = f"{local}{seq}"
                    used_locals.add(local.lower())

                pw = same_pw if (pw_rule == "same" and same_pw) else generate_strong_password()
                items_to_add.append(
                    BatchTaskItem(
                        task_id=task_id,
                        seq=seq,
                        target_upn=f"{local}@{domain}",
                        display_name=f"{first} {last}",
                        given_name=first,
                        surname=last,
                        password_enc=cipher.encrypt(pw),
                        extra_json=json.dumps({"sku_ids": cfg.get("sku_ids") or []}, ensure_ascii=False),
                        status="pending",
                    )
                )
            with db_session() as db:
                db.bulk_save_objects(items_to_add)
                task = db.get(BatchTask, task_id)
                if task:
                    task.total_count = len(items_to_add)

        elif task_type == "batch_delete":
            raise ValueError("缺少已复核的删除名单，已停止执行")

    def _throttle(self, state, exc, creds):
        delay = max(1, exc.retry_after, math.ceil(graph_client.cooldown(creds)))
        state.throttled_until = max(state.throttled_until, time.time() + delay)
        state.cancel_event.set()
        with db_session() as db:
            task = db.get(BatchTask, state.task_id)
            if task and task.status in ("running", "paused"):
                cfg = json.loads(task.config_json)
                cfg["_retry_at"] = state.throttled_until
                if task.task_type == "batch_delete":
                    cfg["_recheck_required"] = True
                task.config_json = json.dumps(cfg, ensure_ascii=False)
                task.last_error = "微软暂时限制此组织的请求。未发送的操作已保留，等待结束后可继续。"
                task.status = "paused"
                task.updated_at = utcnow()

    async def _run_task(self, state: TaskRunState) -> None:
        task_id = state.task_id
        log_path: Optional[Path] = None
        try:
            with db_session() as db:
                task = db.get(BatchTask, task_id)
                if not task:
                    return
                org_id = task.org_id
                task_type = task.task_type
                concurrency = max(1, min(task.concurrency, 20))
                cfg = json.loads(task.config_json or "{}")
                if task.task_dir:
                    log_path = Path(task.task_dir) / "task.log"

            if not org_id:
                raise RuntimeError("任务关联组织不存在")

            creds, _ = get_org_credentials(org_id)
            if creds.config_version != cfg.get("_scope"):
                raise ValueError("组织配置已变化，已停止任务")
            default_loc = (cfg.get("usage_location") or cfg.get("ensure_usage_location") or "").strip().upper()
            if not default_loc and task_type in ("batch_create_rule", "batch_create_csv"):
                try:
                    default_loc = await get_tenant_country_code(creds)
                except GraphAPIError as exc:
                    if exc.status_code == 429 or task_type != "batch_create_csv":
                        raise

            # Lazily populate items for rule create / delete all
            await asyncio.to_thread(self._prepare_pending_items, task_id, org_id, task_type, cfg, creds)

            with db_session() as db:
                pending_ids = list(
                    db.scalars(
                        select(BatchTaskItem.id)
                        .where(BatchTaskItem.task_id == task_id, BatchTaskItem.status == "pending")
                        .order_by(BatchTaskItem.seq.asc(), BatchTaskItem.id.asc())
                    ).all()
                )

            if not pending_ids:
                with db_session() as db:
                    task = db.get(BatchTask, task_id)
                    if task and task.status == "running":
                        task.status = "completed"
                        task.completed_at = utcnow()
                return

            # Precompute shared password for batch_reset_password if rule == 'same'
            shared_reset_pw: Optional[str] = None
            if task_type == "batch_reset_password" and cfg.get("password_rule") == "same" and cfg.get("custom_password_enc"):
                shared_reset_pw = cipher.decrypt(cfg["custom_password_enc"])

            sem = asyncio.Semaphore(concurrency)
            live_users = {}
            verify_existing = task_type in ("batch_license", "batch_status", "batch_reset_password")
            fields = "id,userPrincipalName"
            if task_type == "batch_license":
                fields += ",usageLocation,assignedLicenses,licenseAssignmentStates"

            async def _worker(item_id: int) -> None:
                if state.cancel_event.is_set():
                    return

                async with sem:
                    if state.cancel_event.is_set():
                        return

                    with db_session() as db:
                        item = db.get(BatchTaskItem, item_id)
                        if not item or item.status != "pending":
                            return
                        upn = item.target_upn
                        display_name = item.display_name or upn.split("@")[0]
                        given_name = item.given_name
                        surname = item.surname
                        pw_enc = item.password_enc
                        extra = json.loads(item.extra_json or "{}")
                        prior_in_flight = bool(extra.get("in_flight"))

                    def checkpoint(sending=False) -> None:
                        if sending:
                            extra["in_flight"] = True
                        else:
                            extra.pop("in_flight", None)
                        with db_session() as db:
                            row = db.get(BatchTaskItem, item_id)
                            if row:
                                row.extra_json = json.dumps(extra, ensure_ascii=False)
                                row.password_enc = new_pw_enc

                    def before_send(kind):
                        if state.cancel_event.is_set():
                            raise GraphAPIError("已停止派发", error_code="TaskCancelled")
                        if kind == "write":
                            checkpoint(sending=True)
                            state.sending.add(item_id)
                            state.wrote = True

                    def after_send(rejected):
                        state.sending.discard(item_id)
                        if rejected:
                            checkpoint()

                    success = False
                    message = ""
                    new_pw_enc: Optional[str] = pw_enc

                    try:
                        with task_dispatch(before_send, after_send):
                            uid = extra.get("user_id") if verify_existing else extra.get("created_id")
                            if verify_existing or uid:
                                info = live_users.get(uid)
                                if not info or (info.get("userPrincipalName") or "").lower() != upn.lower():
                                    raise GraphAPIError("账号已移除、改名或更换对象，未执行。请重新核对名单。")
                            if prior_in_flight:
                                raise GraphAPIError("中断前的写入结果待核实，请核对外部状态", error_code="WriteUncertain")
                            if task_type in ("batch_create_rule", "batch_create_csv"):
                                pw_plain = cipher.decrypt(pw_enc) if pw_enc else generate_strong_password()
                                new_pw_enc = cipher.encrypt(pw_plain)
                                loc = (extra.get("usage_location") or default_loc).upper()
                                if not loc:
                                    raise GraphAPIError("使用地区未核实，请先指定地区")
                                local_part = upn.split("@", 1)[0]
                                payload: Dict[str, Any] = {
                                    "accountEnabled": True,
                                    "userType": "Member",
                                    "displayName": display_name,
                                    "mailNickname": _safe_mail_nickname(local_part, fallback=f"user{item_id}"),
                                    "userPrincipalName": upn,
                                    "usageLocation": loc,
                                    "passwordProfile": {
                                        "password": pw_plain,
                                        "forceChangePasswordNextSignIn": bool(cfg.get("force_change_password", False)),
                                    },
                                }
                                if given_name:
                                    payload["givenName"] = given_name
                                if surname:
                                    payload["surname"] = surname
                                uid = extra.get("created_id")
                                just_created = False
                                if not uid:
                                    if not pw_enc:
                                        checkpoint()
                                    created = await graph_client.request(creds, "POST", "/users", json_body=payload)
                                    uid = created.get("id")
                                    if not uid:
                                        raise GraphAPIError("未收到新账号标识，请核对目录", error_code="WriteUncertain")
                                    extra["created_id"] = uid
                                    checkpoint()
                                    just_created = True
                                sku_ids = [s for s in (extra.get("sku_ids") or cfg.get("sku_ids") or []) if s]
                                if uid and sku_ids:
                                    await assign_licenses_with_retry(
                                        creds,
                                        uid,
                                        add_sku_ids=sku_ids,
                                        newly_created=True,
                                        stagger_newly_created=just_created,
                                        cancel_event=state.cancel_event,
                                    )
                                    message = f"创建成功并分配 {len(sku_ids)} 个许可"
                                else:
                                    message = "创建成功"
                                success = True

                            elif task_type == "batch_delete":
                                target = _encode_user_ref(extra["user_id"])
                                await graph_client.request(creds, "DELETE", f"/users/{target}")
                                message = "删除成功"
                                success = True

                            elif task_type == "batch_reset_password":
                                new_pw = shared_reset_pw or generate_strong_password()
                                new_pw_enc = cipher.encrypt(new_pw)
                                checkpoint()
                                encoded_id = _encode_user_ref(uid)
                                await graph_client.request(
                                    creds,
                                    "PATCH",
                                    f"/users/{encoded_id}",
                                    json_body={
                                        "passwordProfile": {
                                            "password": new_pw,
                                            "forceChangePasswordNextSignIn": bool(cfg.get("force_change_password", False)),
                                        }
                                    },
                                )
                                message = "密码重置成功"
                                success = True

                            elif task_type == "batch_license":
                                add_skus = [s for s in (cfg.get("add_sku_ids") or []) if s]
                                rem_skus = [s for s in (cfg.get("remove_sku_ids") or []) if s]
                                encoded_id = _encode_user_ref(uid)
                                loc_patched = False
                                if add_skus or rem_skus:
                                    u_info = live_users[uid]
                                    validate_removal(u_info, rem_skus)
                                    loc_patched = bool(extra.get("location_updated"))
                                    if add_skus and not u_info.get("usageLocation") and not loc_patched:
                                        await graph_client.request(
                                            creds, "PATCH", f"/users/{encoded_id}", json_body={"usageLocation": default_loc or await get_tenant_country_code(creds)}
                                        )
                                        extra["location_updated"] = True
                                        checkpoint()
                                        loc_patched = True
                                await assign_licenses_with_retry(
                                    creds,
                                    uid,
                                    add_sku_ids=add_skus,
                                    remove_sku_ids=rem_skus,
                                    usage_location_just_set=loc_patched,
                                    cancel_event=state.cancel_event,
                                )
                                message = f"已更新许可（+{len(add_skus)} / -{len(rem_skus)}）"
                                success = True

                            elif task_type == "batch_status":
                                if not isinstance(cfg.get("account_enabled"), bool):
                                    raise GraphAPIError("目标状态未核实，请重新创建任务")
                                target_enabled = cfg["account_enabled"]
                                encoded_id = _encode_user_ref(uid)
                                if not extra.get("status_updated"):
                                    await graph_client.request(
                                        creds, "PATCH", f"/users/{encoded_id}", json_body={"accountEnabled": target_enabled}
                                    )
                                    extra["status_updated"] = True
                                    checkpoint()
                                msg_parts = ["已启用" if target_enabled else "已禁用"]
                                if not target_enabled and cfg.get("revoke_sessions"):
                                    await graph_client.request(creds, "POST", f"/users/{encoded_id}/revokeSignInSessions")
                                    msg_parts.append("已撤销会话")
                                message = "，".join(msg_parts)
                                success = True

                    except GraphAPIError as exc:
                        if exc.status_code == 429 or exc.error_code == "TaskCancelled":
                            if exc.status_code == 429 and not state.throttled_until:
                                self._throttle(state, exc, creds)
                            # No write was sent, or Graph explicitly refused the step.
                            checkpoint()
                            with db_session() as db:
                                row = db.get(BatchTaskItem, item_id)
                                if extra.get("created_id"):
                                    row.message = "账号已创建，许可未分配"
                                elif extra.get("status_updated"):
                                    row.message = "状态已更新，会话未撤销"
                                elif extra.get("location_updated"):
                                    row.message = "地区已更新，许可未变更"
                            return
                        success = False
                        message = exc.message
                        if exc.error_code == "WriteUncertain":
                            extra["uncertain"] = True
                            message = "结果待核实，请勿重复提交。"
                        if extra.get("created_id"):
                            message = ("账号已创建，许可待核实。" if extra.get("uncertain") else "账号已创建，许可未分配。") + message
                        if extra.get("location_updated"):
                            message = ("地区已更新，许可待核实。" if extra.get("uncertain") else "地区已更新，许可未变更。") + message
                        if extra.get("status_updated"):
                            message = ("状态已更新，撤销会话待核实。" if extra.get("uncertain") else "状态已更新，会话未撤销。") + message
                    except Exception as exc:
                        success = False
                        if extra.get("in_flight"):
                            extra["uncertain"] = True
                            message = "操作中断，结果待核实"
                        else:
                            message = f"执行前核对中断（{type(exc).__name__}），未发送操作"

                    extra.pop("in_flight", None)
                    norm_err = None if success else normalize_error_message(message)
                    with db_session() as db:
                        item = db.get(BatchTaskItem, item_id)
                        task = db.get(BatchTask, task_id)
                        if item and task:
                            item.status = "success" if success else "failed"
                            item.message = message[:1000]
                            item.normalized_error = norm_err
                            item.password_enc = new_pw_enc
                            item.extra_json = json.dumps(extra, ensure_ascii=False)
                            item.processed_at = utcnow()
                            task.processed_count += 1
                            if success:
                                task.success_count += 1
                            else:
                                task.fail_count += 1
                            task.updated_at = utcnow()
                            state.run_processed += 1

                    self._append_log(log_path, upn, "success" if success else "failed", message)

            # Revalidate bounded groups just before dispatch. A login reused by
            # another employee can never redirect a write to their object.
            for start in range(0, len(pending_ids), 15 if verify_existing else 64):
                if state.cancel_event.is_set():
                    break
                chunk = pending_ids[start:start + (15 if verify_existing else 64)]
                if verify_existing or task_type in ("batch_create_rule", "batch_create_csv"):
                    key = "user_id" if verify_existing else "created_id"
                    with db_session() as db:
                        ids = [uid for uid in db.scalars(
                            select(func.json_extract(BatchTaskItem.extra_json, f"$.{key}"))
                            .where(BatchTaskItem.id.in_(chunk))
                        ) if uid]
                    live_users = await _read_by_id(creds, ids, fields) if ids else {}
                results = await asyncio.gather(*(_worker(iid) for iid in chunk), return_exceptions=True)
                for result in results:
                    if isinstance(result, BaseException):
                        raise result

        except Exception as exc:
            if isinstance(exc, GraphAPIError) and exc.status_code == 429:
                self._throttle(state, exc, creds)
            elif not state.cancel_event.is_set():
                with db_session() as db:
                    task = db.get(BatchTask, task_id)
                    if task:
                        task.status = "failed"
                        task.last_error = str(exc)[:1000]
                        task.updated_at = utcnow()
                self._append_log(log_path, "SYSTEM", "failed", str(exc))
        finally:
            try:
                with db_session() as db:
                    task = db.get(BatchTask, task_id)
                    if task:
                        if task.status == "cancelled":
                            settle_cancelled_steps(db, task)
                            task.completed_at = utcnow()
                        elif task.processed_count >= task.total_count or (
                            task.status == "running" and not state.cancel_event.is_set()
                        ):
                            task.status = "completed"
                            task.completed_at = utcnow()
                        task.updated_at = utcnow()
                        if task.status in ("completed", "cancelled", "failed", "paused"):
                            from app.services.audit_service import record_audit
                            db.flush()
                            values = serialize_tasks(db, [task])[0]
                            detail = "，".join([
                                f"成功 {task.success_count}", f"明确失败 {values['confirmed_fail_count']}",
                                f"待核实 {values['pending_review']}", f"另行处理 {values['closed_count']}",
                                f"未执行 {values['unprocessed_count']}", f"处理中 {values['in_flight']}",
                            ])
                            record_audit("task", "任务结算", actor="system", org_id=task.org_id,
                                         org_name=task.org_name_snapshot, target=f"#{task.id} {task.name}",
                                         detail=detail, status="failed" if task.fail_count or task.status == "failed" else "success", db=db)
                if "org_id" in locals() and org_id and (state.wrote or state.run_processed):
                    invalidate_org_user_cache(org_id)
            finally:
                self._runs.pop(task_id, None)


task_engine = TaskEngine()
