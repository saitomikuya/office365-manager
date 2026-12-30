import asyncio
import json
import time
from collections import Counter

from app.db.database import db_session
from app.db.models import OrganizationSnapshot
from app.services.cache import invalidate_org_user_cache, org_cache
from app.services.graph_client import GraphAPIError, graph_client


def test_snapshot_overview_is_local_and_respects_dirty_and_credential_changes(
    auth_client, create_sample_org, monkeypatch
):
    org = create_sample_org()
    oid = org["id"]
    calls = Counter()

    async def read(creds, method, path, **kwargs):
        calls[path] += 1
        if path == "/users/$count":
            return "22"
        return {"value": [{"countryLetterCode": "HK"}]}

    async def pages(creds, path, **kwargs):
        calls[path] += 1
        if path == "/domains":
            return [{"id": "sample.example", "isVerified": True, "isDefault": True}]
        if path == "/directoryRoles":
            raise GraphAPIError("no roles", 403)
        if path == "/subscribedSkus":
            return [{"skuId": "id", "skuPartNumber": "SPE_E3", "capabilityStatus": "Enabled",
                     "consumedUnits": 2, "prepaidUnits": {"enabled": 10}}]
        return []

    monkeypatch.setattr(graph_client, "request", read)
    monkeypatch.setattr(graph_client, "get_all_pages", pages)
    url = "/api/orgs/overview?ids=" + oid
    assert auth_client.get(url).json()["items"][0]["checked_at"] is None
    assert not calls
    res = auth_client.get(f"/api/orgs/{oid}/summary?background=true").json()
    assert res["roles_unknown"] is True and res["global_admin_count"] is None
    assert res["organization"]["api_status"] == "ok"
    assert res["overview"]["alerts"] == 0
    assert res["overview"]["incomplete"] == ["角色"]
    before = calls.copy()
    auth_client.put("/api/settings", json={"settings": {"timezone": "UTC"}})
    assert org_cache.get(f"{oid}:summary")
    auth_client.put("/api/settings", json={"settings": {"license_low_threshold": "9"}})
    assert org_cache.get(f"{oid}:subscribed") is not None
    org_cache.clear()
    item = auth_client.get(url).json()["items"][0]
    assert item["total_users"] == 22 and item["alerts"] == 1 and item["stale"] is False
    assert auth_client.get("/api/orgs").json()[0]["default_domain"] == "sample.example"
    assert auth_client.get("/api/dashboard").json()["overview"] == [item]
    assert calls == before
    with db_session() as db:
        payload = db.get(OrganizationSnapshot, oid).totals_json
        assert "secret" not in payload and "client_id" not in payload and "token" not in payload
        assert len(json.loads(payload)["inventory"]) == 1
    async def unreadable(*args, **kwargs):
        raise GraphAPIError("权限不足", 403)

    async def partial(creds, path, **kwargs):
        if path == "/domains":
            raise GraphAPIError("权限不足", 403)
        return await pages(creds, path, **kwargs)

    monkeypatch.setattr(graph_client, "request", unreadable)
    monkeypatch.setattr(graph_client, "get_all_pages", partial)
    for _ in range(2):
        latest = auth_client.get(f"/api/orgs/{oid}/summary?refresh=true").json()["overview"]
        assert latest["total_users"] is None and "用户数" in latest["incomplete"]
        assert latest["last_known"]["total_users"] == {"value": 22, "at": item["checked_at"]}
        assert latest["default_domain"] == "sample.example"
        assert latest["last_known"]["domain_at"] == item["checked_at"]
    invalidate_org_user_cache(oid)
    assert auth_client.get(url).json()["items"][0]["stale"]
    auth_client.put(f"/api/orgs/{oid}", json={"client_secret": "rotated"})
    assert auth_client.get(url).json()["items"][0]["checked_at"] is None


def test_scans_are_shared_cancellable_and_bounded(auth_client, create_sample_org, monkeypatch):
    for i in range(12):
        create_sample_org(name=f"example {i}")
    calls = []

    async def probe(oid):
        calls.append(oid)
        await asyncio.sleep(.15)
        return {"id": oid, "api_status": "ok"}

    monkeypatch.setattr("app.services.org_service.test_organization", probe)
    url = "/api/orgs/scans/connection"
    first = auth_client.post(url).json()
    second = auth_client.post(url).json()
    assert first["id"] == second["id"]
    assert first["total"] == 12
    assert len(auth_client.get("/api/dashboard").json()["overview"]) == 12
    assert auth_client.delete(url + "?run_id=old").status_code == 409
    assert auth_client.delete(url + "?run_id=" + first["id"]).json()["cancelled"]
    for _ in range(50):
        progress = auth_client.get(url).json()
        if not progress["running"]:
            break
        time.sleep(.015)
    assert len(calls) <= 2
    assert progress["result"]["total"] == len(calls)
    assert progress["result"]["cancelled"] is True
