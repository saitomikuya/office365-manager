"""Bounded, shared fleet checks for a single application process."""
import asyncio
import time
import uuid
from contextlib import asynccontextmanager

from sqlalchemy import select

from app.db.database import db_session
from app.db.models import Organization, to_utc_iso, utcnow
from app.services.audit_service import record_audit
from app.services.graph_gate import background_reads

KINDS = {"connection": "连接", "permissions": "权限", "summary": "概况", "sync": "概况与权限"}
_jobs = {}
_slots = None


@asynccontextmanager
async def background_org():
    global _slots
    if _slots is None:
        _slots = asyncio.Semaphore(2)
    async with _slots:
        with background_reads():
            yield


def _failed(kind, oid, name, error):
    if kind == "connection":
        return {"id": oid, "name": name, "api_status": "error",
                "api_last_error": str(error), "api_latency_ms": None}
    return {
        "org_id": oid, "org_name": name, "organization": None,
        "ok": False, "status": "error", "fully_authorized": False,
        "latency_ms": None, "error": str(error), "app_permissions": [], "directory_roles": [],
        "granted_app_permissions": [], "granted_directory_roles": [], "directory_roles_unknown": True,
        "directory_roles_error": str(error), "missing_required": [], "missing_recommended": [],
        "has_active_core_licenses": False, "active_core_licenses": [], "checked_at": to_utc_iso(utcnow()),
    }


class Scan:
    def __init__(self, kind, actor):
        self.id = uuid.uuid4().hex
        self.kind = kind
        self.actor = actor
        self.cancelled = False
        self.ended = None
        with db_session() as db:
            self.targets = list(db.execute(select(Organization.id, Organization.name).order_by(Organization.name)))
        self.results = {}
        self.task = asyncio.create_task(self.run(), name=f"fleet-{kind}")

    def progress(self):
        return {
            "id": self.id, "kind": self.kind, "total": len(self.targets), "done": len(self.results),
            "cancelled": self.cancelled, "running": not self.task.done(),
            "result": self.task.result() if self.task.done() and not self.task.cancelled() else None,
        }

    async def run(self):
        from app.services.org_service import (
            check_organization_permissions,
            get_tenant_summary,
            sync_organization,
            test_organization,
        )
        queue = iter(self.targets)

        async def worker():
            for oid, name in queue:
                if self.cancelled:
                    break
                async with background_org():
                    if self.cancelled:
                        break
                    try:
                        if self.kind == "connection":
                            row = await test_organization(oid)
                        elif self.kind == "permissions":
                            row = await check_organization_permissions(oid)
                        elif self.kind == "sync":
                            row = await sync_organization(oid)
                        else:
                            overview = (await get_tenant_summary(oid, force_refresh=True))["overview"]
                            row = {"org_id": oid, "ok": True, "status": "partial" if overview["incomplete"] else "full"}
                    except Exception as exc:
                        row = _failed(self.kind, oid, name, exc)
                    self.results[oid] = row

        await asyncio.gather(worker(), worker())
        rows = [self.results[oid] for oid, _ in self.targets if oid in self.results]
        result = {"total": len(rows), "results": rows, "cancelled": self.cancelled}
        if self.kind == "connection":
            result["ok"] = sum(r["api_status"] == "ok" for r in rows)
            result["error"] = len(rows) - result["ok"]
        else:
            result["ok"] = sum(r["ok"] for r in rows)
            for label in ("full", "partial", "error"):
                result[label] = sum(r["status"] == label for r in rows)
            result["with_active_licenses"] = sum(bool(r.get("has_active_core_licenses")) for r in rows)
        self.ended = time.monotonic()
        if self.actor:
            record_audit("organization", f"批量检测组织{KINDS[self.kind]}", actor=self.actor,
                         status="warning" if self.cancelled or result["error"] or result.get("partial") else "success",
                         detail=f"已检查 {len(rows)} / {len(self.targets)}，异常 {result['error']}")
        return result


def start_scan(kind, actor=None):
    if kind not in KINDS:
        raise ValueError("不支持的检测类型")
    job = _jobs.get(kind)
    if not job or job.task.done():
        job = _jobs[kind] = Scan(kind, actor)
    return job


def get_scan(kind):
    job = _jobs.get(kind)
    if job and job.ended and time.monotonic() - job.ended >= 600:
        _jobs.pop(kind, None)
        return None
    return job


def running_scans():
    return [job.progress() for job in _jobs.values() if not job.task.done()]


async def stop_scans():
    global _slots
    tasks = [job.task for job in _jobs.values()]
    for task in tasks:
        if not task.done():
            task.cancel()
    await asyncio.gather(*tasks, return_exceptions=True)
    _jobs.clear()
    _slots = None
