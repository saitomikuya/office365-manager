"""Regression coverage for the read budget, label changes and snapshot timestamps."""

from collections import Counter

import pytest

from app.db.database import db_session
from app.db.models import Organization
from app.services import overview
from app.services.cache import invalidate_org_user_cache, org_cache
from app.services.graph_client import GraphAPIError, graph_client
from app.services.org_service import get_alert_settings


@pytest.fixture()
def directory(monkeypatch):
    calls = Counter()
    data = {"users": 37, "seats": 26, "missing": set()}

    async def read(creds, method, path, **kwargs):
        calls[path] += 1
        if path in data["missing"]:
            raise GraphAPIError("no read access", 403)
        if path == "/users/$count":
            return str(data["users"])
        if path == "/users":
            return {"@odata.count": 1, "value": [{
                "id": "u", "displayName": "T", "userPrincipalName": "t@team.example",
                "accountEnabled": True, "assignedLicenses": [{"skuId": "e3"}],
            }]}
        return {"value": [{"countryLetterCode": "HK"}]}

    async def pages(creds, path, **kwargs):
        calls[path] += 1
        if path in data["missing"]:
            raise GraphAPIError("no read access", 403)
        if path == "/domains":
            return [{"id": "team.example", "isVerified": True, "isDefault": True}]
        if path == "/subscribedSkus":
            return [{"skuId": "e3", "skuPartNumber": "SPE_E3", "capabilityStatus": "Enabled",
                     "consumedUnits": data["seats"], "prepaidUnits": {"enabled": 40}}]
        if path.endswith("roleAssignments"):
            return [{"principalId": "u", "roleDefinition": {"id": "r", "displayName": "Reader"}}]
        return []

    monkeypatch.setattr(graph_client, "request", read)
    monkeypatch.setattr(graph_client, "get_all_pages", pages)
    return data, calls


def test_compact_admin_indexes_are_local_and_complete(auth_client, create_sample_org, directory):
    ids = [create_sample_org(name=f"Team {i:02d}")["id"] for i in range(12)]
    a = auth_client.get("/api/orgs/index")
    assert a.status_code == 200 and "secret" not in a.text.lower()
    response = a.json()
    rows = [dict(zip(response["columns"], row)) for row in response["rows"]]
    assert [r["id"] for r in rows] == ids
    assert rows[0]["notes"] == "integration test" and rows[0]["client_id"]
    d = auth_client.get("/api/dashboard?compact=true").json()
    assert {x["id"] for x in d["overview"]} == set(ids[:9])
    assert {x[0] for x in d["overview_index"]} == set(ids[9:])
    assert d["org_stats"]["total"] == 12
    activity = auth_client.get("/api/dashboard/activity").json()
    assert activity == {k: d[k] for k in ("task_stats", "recent_tasks")}
    assert not directory[1]


def test_new_card_then_two_reads_keep_original_detail_times(auth_client, create_sample_org, directory):
    org_id = create_sample_org()["id"]
    state, calls = directory
    url = f"/api/orgs/{org_id}/summary"
    quick = url + "?background=true&compact=true"
    first = auth_client.get(quick).json()["overview"]
    assert first["total_users"] == 37 and first["country_code"] == "HK"
    assert first["checked_at"] == first["detail_checked_at"]
    calls.clear()
    assert auth_client.get(quick).json()["overview"]["checked_at"] == first["checked_at"]
    assert not calls
    state.update(users=38, seats=30)
    invalidate_org_user_cache(org_id)
    newer = auth_client.get(quick).json()["overview"]
    assert calls == {"/users/$count": 1, "/subscribedSkus": 1}
    assert newer["total_users"] == 38 and newer["seats_used"] == 30
    assert newer["country_code"] == "HK" and not newer["stale"]
    assert newer["detail_checked_at"] == first["checked_at"] != newer["checked_at"]
    assert newer["field_times"]["default_domain"] == first["checked_at"]
    assert newer["field_times"]["total_users"] == newer["checked_at"]
    state["missing"].update(["/domains", "/users/$count", "/users"])
    lost = auth_client.get(url + "?refresh=true").json()["overview"]
    assert lost["last_known"]["domain_at"] == first["checked_at"]
    assert lost["last_known"]["total_users"] == {"value": 38, "at": newer["checked_at"]}
    assert lost["total_users"] is None and "用户数" in lost["incomplete"]


def test_late_card_read_cannot_rewrite_full_check(auth_client, create_sample_org, directory):
    oid = create_sample_org()["id"]
    url = f"/api/orgs/{oid}/summary"
    old = auth_client.get(url).json()["overview"]
    directory[0]["users"] = 90
    latest = auth_client.get(url + "?refresh=true").json()["overview"]
    with db_session() as db:
        result = overview.refresh_counts(db, db.get(Organization, oid), 2, [], old["checked_at"],
                                         get_alert_settings(db), {})
    assert result["total_users"] == 90 and result["checked_at"] == latest["checked_at"]
    assert result["seats_used"] == 26


def test_card_429_does_not_replace_data_or_retry_after_restart(auth_client, create_sample_org, directory, monkeypatch):
    oid = create_sample_org()["id"]
    url = f"/api/orgs/{oid}/summary?background=true&compact=true"
    first = auth_client.get(url).json()["overview"]
    invalidate_org_user_cache(oid)

    async def limited(*args, **kwargs):
        raise GraphAPIError("later", 429, retry_after=90)

    monkeypatch.setattr(graph_client, "request", limited)
    for _ in range(2):
        r = auth_client.get(url)
        assert r.status_code == 429
        assert 89 <= int(r.headers["Retry-After"]) <= 90
        org_cache.clear()
    assert directory[1]["/subscribedSkus"] == 2  # Full, then one quick attempt.
    row = auth_client.get("/api/dashboard").json()["overview"][0]
    assert row["throttled"] and row["stale"] and row["checked_at"] == first["checked_at"]
    assert row["total_users"] == 37


def test_user_rows_precede_badges_and_sku_rename_is_local(auth_client, create_sample_org, directory):
    oid = create_sample_org()["id"]
    users = f"/api/orgs/{oid}/users"
    _, calls = directory
    row = auth_client.get(users + "?defer_badges=true").json()["items"][0]
    assert row["roles_unknown"] and calls == {"/users": 1}
    labels = auth_client.post(users + "/badges", json={"ids": ["u"]}).json()
    assert labels["roles"]["u"] == [{"id": "r", "display_name": "Reader"}]
    assert not labels["roles_unknown"] and sum(calls.values()) == 3
    assert auth_client.post(users + "/badges", json={"ids": ["x"] * 201}).status_code == 400
    auth_client.get(f"/api/orgs/{oid}/summary").raise_for_status()
    calls.clear()
    auth_client.post("/api/skus", json={"sku_part_number": "SPE_E3", "product_name": "Team SKU"}).raise_for_status()
    assert auth_client.get("/api/dashboard").json()["overview"][0]["licenses"][0]["product_name"] == "Team SKU"
    labels = auth_client.post(users + "/badges", json={"ids": ["u"]}).json()
    assert labels["sku_names"]["e3"] == "Team SKU"
    assert not calls
