"""Durable registration checkpoints. Only an explicit administrator action can repair a license."""
import asyncio
import json
import logging
from datetime import timedelta

from fastapi import HTTPException
from sqlalchemy import delete, or_, select, update

from app.core.security import claim_operation, encode_graph_ref
from app.db.database import db_session
from app.db.models import (
    Organization, RegistrationCampaign, RegistrationCode, RegistrationHold, RegistrationRecord, utcnow,
)
from app.services.audit_service import record_audit
from app.services.cache import invalidate_org_user_cache
from app.services.graph_client import GraphAPIError, graph_client
from app.services.graph_gate import background_reads
from app.services.org_service import get_org_credentials
from app.services.user_service import assign_licenses_with_retry

logger = logging.getLogger(__name__)
_CHECK_DELAYS = (45, 180, 900)
_busy = set()
LABELS = {"success": "成功", "failed": "失败", "pending": "待核实", "partial": "许可待补配"}


def reserve(record, creds, expected_config, operation_id=None):
    """Create the audit trail and both counters atomically, before the first write to Graph."""
    now = utcnow()
    target = f"{creds.tenant_key}:{record.user_principal_name.lower()}"
    with db_session() as db:
        claim_operation(db, "public", operation_id)
        code = db.execute(
            update(RegistrationCode)
            .where(
                RegistrationCode.id == record.code_id,
                RegistrationCode.campaign_id == record.campaign_id,
                RegistrationCode.code == record.code_snapshot,
                RegistrationCode.is_revoked.is_(False),
                or_(RegistrationCode.expires_at.is_(None), RegistrationCode.expires_at > now),
                or_(RegistrationCode.max_uses.is_(None), RegistrationCode.used_count < RegistrationCode.max_uses),
            )
            .values(used_count=RegistrationCode.used_count + 1, last_used_at=now)
        )
        if code.rowcount != 1:
            raise HTTPException(409, "注册码已失效或用完，请联系管理员")
        if db.scalar(select(RegistrationHold.record_id).where(RegistrationHold.target == target)):
            raise HTTPException(409, "账号正在核实，请勿重复提交")
        org = db.get(Organization, record.org_id)
        campaign = db.get(RegistrationCampaign, record.campaign_id)
        if (not org or not campaign or campaign.org_id != org.id
                or org.tenant_id != creds.tenant_id or org.cloud_env != creds.cloud_env
                or org.client_id != creds.client_id or campaign_config(campaign) != expected_config):
            raise HTTPException(409, "注册配置已更新，请刷新页面重新核对")
        if (not campaign.enabled or
                (campaign.starts_at and campaign.starts_at.replace(tzinfo=now.tzinfo) > now) or
                (campaign.expires_at and campaign.expires_at.replace(tzinfo=now.tzinfo) <= now) or
                (campaign.max_registrations is not None and campaign.used_count >= campaign.max_registrations)):
            raise HTTPException(409, "注册入口已关闭或名额已满")
        campaign.used_count += 1
        db.add(record)
        db.flush()
        db.add(RegistrationHold(
            record_id=record.id, org_id=record.org_id, campaign_id=record.campaign_id,
            code_id=record.code_id, tenant_key=creds.tenant_key, target=target, step="creating",
        ))
        return record.id


def campaign_config(campaign):
    return tuple(getattr(campaign, c.name) for c in RegistrationCampaign.__table__.columns
                 if c.name not in ("used_count", "updated_at"))


def checkpoint(record_id, step, message, *, object_id=None, actor="public"):
    with db_session() as db:
        hold = db.get(RegistrationHold, record_id)
        if not hold:
            raise HTTPException(409, "记录已处理，请刷新")
        record = db.get(RegistrationRecord, record_id)
        if object_id:
            hold.object_id = object_id
        hold.step = step
        record.message = message[:1000]
        record.status = "partial" if step == "missing" else "pending"
        if step in ("creating", "licensing"):
            hold.check_after = None
            return
        if step in ("unknown", "missing"):
            hold.attempts = 0
            hold.check_after = utcnow() + timedelta(seconds=_CHECK_DELAYS[0])
        record_audit("self_register", "注册需核实", status="warning", actor=actor,
                     org_id=record.org_id, org_name=record.org_name_snapshot, target=record.user_principal_name,
                     detail=record.message, db=db)


def settle(record_id, message, *, refund=False, actor="public"):
    """Deleting the hold is the compare-and-swap. A second settlement can never release another seat."""
    with db_session() as db:
        removed = db.execute(delete(RegistrationHold).where(RegistrationHold.record_id == record_id))
        if removed.rowcount != 1:
            raise HTTPException(409, "注册记录已处理，请勿重复操作")
        record = db.get(RegistrationRecord, record_id)
        if refund:
            for model, key in ((RegistrationCode, record.code_id), (RegistrationCampaign, record.campaign_id)):
                changed = db.execute(update(model).where(model.id == key, model.used_count > 0)
                                     .values(used_count=model.used_count - 1))
                if changed.rowcount != 1:
                    raise HTTPException(409, "名额记录不一致，请人工核实")
        record.status = "failed" if refund else "success"
        record.message = message[:1000]
        record_audit(
            "self_register", "用户自助注册失败" if refund else "用户自助注册成功",
            status=record.status, actor=actor, org_id=record.org_id, org_name=record.org_name_snapshot,
            target=record.user_principal_name, detail=record.message,
            ip_address=record.ip_address if actor == "public" else None, db=db,
        )
        invalidate_org_user_cache(record.org_id)
        return {"status": record.status, "message": record.message}


def _pending(message):
    return {"status": "pending", "message": message}


async def review(record_id, action="check", confirmation="", actor="system", object_id=""):
    """Read back using the immutable object ID. A UPN alone is not proof of ownership."""
    if action not in ("check", "repair", "release", "confirm"):
        raise HTTPException(400, "请选择核实方式")
    if record_id in _busy:
        raise HTTPException(409, "正在核实，请稍后再试")
    with db_session() as db:
        hold = db.get(RegistrationHold, record_id)
        if not hold:
            raise HTTPException(409, "该记录已处理，请刷新")
        if hold.step in ("creating", "licensing"):
            raise HTTPException(409, "注册正在进行，请稍后核实")
        row = db.get(RegistrationRecord, record_id)
        upn = row.user_principal_name
        if action != "check" and (actor == "system" or confirmation.strip().lower() != upn.lower()):
            raise HTTPException(400, "请核对并输入完整账号")
        if action == "repair" and (hold.step != "missing" or not hold.object_id):
            raise HTTPException(409, "请先核实账号和许可状态")
        if action == "confirm" and (hold.object_id or not object_id.strip()):
            raise HTTPException(400, "请核对并输入原始目录对象 ID")
        if action == "release" and not hold.object_id:
            minimum = utcnow() - timedelta(minutes=15)
            if row.created_at.replace(tzinfo=minimum.tzinfo) > minimum or hold.attempts < 2:
                raise HTTPException(409, "创建结果尚未确认，请等待至少 15 分钟及两轮核实")
        uid = hold.object_id or (object_id.strip() if action == "confirm" else "")
        requested = set(json.loads(row.assigned_sku_ids_json))
    _busy.add(record_id)
    try:
        creds, _ = get_org_credentials(hold.org_id)
        if creds.tenant_key != hold.tenant_key:
            raise HTTPException(409, "原租户已变更，无法核实")
        user = await graph_client.request(
            creds, "GET", f"/users/{encode_graph_ref(uid or upn)}",
            params={"$select": "id,userPrincipalName,assignedLicenses,licenseAssignmentStates"}, allow_404=True,
        )
        if action == "release":
            if user is not None:
                raise HTTPException(409, "目录中仍有该账号，未退回名额")
            if uid:
                deleted = await graph_client.request(
                    creds, "GET", f"/directory/deletedItems/{encode_graph_ref(uid)}", allow_404=True,
                )
                if not isinstance(deleted, dict) or deleted.get("id") != uid:
                    raise HTTPException(409, "无法确认原账号已移入回收站，名额继续保留")
            return settle(record_id, "管理员已核实账号未创建或已撤销，名额已退回", refund=True, actor=actor)
        if not user:
            return _pending("尚未查到账号。名额继续保留，请稍后复核。")
        if not uid:
            return _pending("目录存在同名账号。请对照微软审计记录，确认原始对象 ID。")
        if user.get("id") != uid or (user.get("userPrincipalName") or "").lower() != upn.lower():
            raise HTTPException(409, "账号标识或登录名已变化，请人工核实")
        if requested and not isinstance(user.get("assignedLicenses"), list):
            return _pending("许可信息不完整，名额继续保留")
        current = {x.get("skuId") for x in user.get("assignedLicenses") or []}
        missing = sorted(requested - current)
        if any(s.get("skuId") in requested and s.get("state") in ("Error", "ActiveWithError", "Disabled")
               for s in user.get("licenseAssignmentStates") or []):
            return _pending("微软报告许可异常，请在用户详情中检查分配状态")
        if missing:
            if action == "repair":
                checkpoint(record_id, "licensing", "正在补配缺少的许可")
                try:
                    await assign_licenses_with_retry(creds, uid, missing, retry_delays=())
                except BaseException as exc:
                    known = isinstance(exc, GraphAPIError) and exc.error_code != "WriteUncertain" and 400 <= (exc.status_code or 0) < 500
                    checkpoint(record_id, "missing" if known else "unknown",
                               "补配失败，请核对余量和使用地区" if known else "补配结果待核实，请勿重复提交", actor=actor)
                    raise
                invalidate_org_user_cache(hold.org_id)
            else:
                # A second independent read is required after an uncertain call.
                if hold.step == "unknown" and hold.attempts < 1 and action != "confirm":
                    return _pending("许可尚未同步，请稍后核实。请勿重复写入。")
                msg = f"账号已创建，尚缺 {len(missing)} 项许可。可单独补配。"
                if hold.step != "missing":
                    checkpoint(record_id, "missing", msg, object_id=uid, actor=actor)
                return {"status": "partial", "message": msg}
        return settle(record_id, "账号与许可已确认。如用户未收到初始密码，请核实身份后重置。", actor=actor)
    finally:
        _busy.discard(record_id)


def recover_holds():
    """On startup a write may have reached Graph before this process was interrupted."""
    with db_session() as db:
        for hold in db.scalars(select(RegistrationHold).where(RegistrationHold.step.in_(("creating", "licensing")))):
            hold.step = "unknown"
            hold.check_after = utcnow() + timedelta(seconds=_CHECK_DELAYS[0])
            rec = db.get(RegistrationRecord, hold.record_id)
            rec.status = "pending"
            rec.message = "服务中断，结果待核实。名额已保留，请勿重复开通。"


async def check_due():
    now = utcnow()
    with db_session() as db:
        ids = list(db.scalars(select(RegistrationHold.record_id).where(
            RegistrationHold.check_after <= now
        ).order_by(RegistrationHold.check_after).limit(5)))
    for record_id in ids:
        if record_id in _busy:
            continue
        try:
            with background_reads():
                await review(record_id)
        except (GraphAPIError, HTTPException, ValueError):
            pass  # Bounded retries only. A missed read never releases quota.
        with db_session() as db:
            hold = db.get(RegistrationHold, record_id)
            if not hold or not hold.check_after or hold.check_after.replace(tzinfo=now.tzinfo) > now:
                continue
            hold.attempts += 1
            hold.check_after = (utcnow() + timedelta(seconds=_CHECK_DELAYS[hold.attempts])
                                if hold.attempts < len(_CHECK_DELAYS) else None)


async def monitor_holds():
    while True:
        await asyncio.sleep(30)
        try:
            await check_due()
        except Exception:
            logger.exception("Registration review cycle failed")
