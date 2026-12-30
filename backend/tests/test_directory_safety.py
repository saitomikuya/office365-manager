import time
from unittest.mock import AsyncMock

import pytest

from app.services.graph_client import GraphAPIError, GraphCredentials, graph_client
from app.services.user_service import assign_roles_with_retry, assign_licenses_with_retry


@pytest.mark.asyncio
async def test_uncertain_roles_and_licenses_stop_on_first_write(monkeypatch):
    creds = GraphCredentials("org", "global", "t", "c", "test")
    write = AsyncMock(side_effect=GraphAPIError("try again", 503, "WriteUncertain"))
    monkeypatch.setattr(graph_client, "request", write)
    with pytest.raises(GraphAPIError, match="待核实"):
        await assign_roles_with_retry(creds, "id", ["role"])
    with pytest.raises(GraphAPIError):
        await assign_licenses_with_retry(creds, "id", ["sku"], newly_created=True)
    assert write.await_count == 2


def test_concurrent_edits_rejected_and_failed_add_keeps_old_role(auth_client, create_sample_org, monkeypatch):
    org = create_sample_org()["id"]
    url = f"/api/orgs/{org}/users/user"
    writes = []

    async def request(creds, method, path, **kwargs):
        if method == "GET":
            return {"displayName": "other", "assignedLicenses": [{"skuId": "one"}, {"skuId": "two"}]}
        writes.append(method)
        raise GraphAPIError("denied", 403)

    monkeypatch.setattr(graph_client, "request", request)
    monkeypatch.setattr(graph_client, "get_all_pages", AsyncMock(return_value=[{"roleDefinitionId": "old", "id": "assign"}]))
    assert auth_client.patch(url, json={"display_name": "new", "original": {"displayName": "previous"}}).status_code == 409
    assert auth_client.put(url + "/licenses", json={"target_sku_ids": ["one"], "original_sku_ids": ["one"]}).status_code == 409
    assert auth_client.put(url + "/licenses", json={"target_sku_ids": ["one"]}).status_code == 409
    assert auth_client.put(url + "/roles", json={"role_definition_ids": ["new"], "original_role_ids": []}).status_code == 409
    assert not writes
    res = auth_client.put(url + "/roles", json={"role_definition_ids": ["new"], "original_role_ids": ["old"]})
    assert res.status_code == 400 and "旧角色已保留" in res.text
    assert writes == ["POST"]


def test_guest_license_request_encodes_upn_once(auth_client, create_sample_org, monkeypatch):
    org = create_sample_org()["id"]
    paths = []

    async def request(creds, method, path, **kwargs):
        paths.append(path)
        return {"usageLocation": "HK"}

    monkeypatch.setattr(graph_client, "request", request)
    body = dict(name="guest", org_id=org, task_type="batch_license", auto_start=True,
                config={"add_sku_ids": ["sku"]}, upn_text="person_example.org#EXT#@sample.example")
    res = auth_client.post("/api/tasks", json=body)
    assert res.status_code == 200
    for _ in range(60):
        result = auth_client.get("/api/tasks/" + str(res.json()["id"])).json()
        if result["status"] == "completed":
            break
        time.sleep(0.02)
    assert result["success_count"] == 1
    assert paths[-1].lower() == "/users/person_example.org%23ext%23@sample.example/assignlicense"


def test_partial_creation_reports_actual_licensing(auth_client, create_sample_org, monkeypatch):
    org = create_sample_org()["id"]

    async def request(creds, method, path, **kwargs):
        if path == "/users":
            return {"id": "created"}
        raise GraphAPIError("quota", 400)

    monkeypatch.setattr(graph_client, "request", request)
    monkeypatch.setattr(graph_client, "get_all_pages", AsyncMock(return_value=[{"id": "sample.example", "isVerified": True}]))
    result = auth_client.post(f"/api/orgs/{org}/users", json=dict(
        display_name="User", domain="sample.example", local_part="member", usage_location="HK", sku_ids=["sku"]
    )).json()
    assert result["status"] == "partial" and result["id"] == "created"
    assert result["license_status"] == "failed"
    log = auth_client.get("/api/audit-logs?category=user").json()["items"][0]
    assert log["status"] == "warning" and "许可=failed" in log["detail"]
