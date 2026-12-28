import asyncio
from unittest.mock import AsyncMock

from fastapi.testclient import TestClient

from app.services.graph_client import GraphAPIError, graph_client
from app.services import org_service, user_service


def test_org_meta_combined_and_partial_failure(auth_client: TestClient, create_sample_org, monkeypatch):
    org = create_sample_org()
    org_id = org["id"]

    # Missing org returns 404
    assert auth_client.get("/api/orgs/does-not-exist/meta").status_code == 404

    monkeypatch.setattr(
        "app.api.orgs.get_org_domains",
        AsyncMock(return_value={"domains": [{"id": "example.com", "is_verified": True, "is_default": True}], "default_domain": "example.com"}),
    )
    monkeypatch.setattr(
        "app.api.orgs.get_org_skus",
        AsyncMock(side_effect=GraphAPIError("许可查询失败", status_code=502)),
    )
    monkeypatch.setattr(
        "app.api.orgs.list_activated_roles",
        AsyncMock(return_value=[{"id": "r1", "display_name": "Global Administrator"}]),
    )

    resp = auth_client.get(f"/api/orgs/{org_id}/meta")
    assert resp.status_code == 200, resp.text
    data = resp.json()
    assert data["default_domain"] == "example.com"
    assert len(data["domains"]) == 1
    assert data["skus"] == []
    assert len(data["roles"]) == 1
    assert data["errors"] == {"skus": "许可查询失败"}


def test_test_credentials_direct_and_fallback(auth_client: TestClient, create_sample_org, monkeypatch):
    org = create_sample_org()
    seen_secrets = []

    async def fake_request(creds, method, url, **kwargs):
        seen_secrets.append(creds.client_secret)
        assert method == "GET" and url == "/subscribedSkus"
        return {"value": []}

    monkeypatch.setattr(graph_client, "request", fake_request)

    # Direct credentials
    r1 = auth_client.post(
        "/api/orgs/test-credentials",
        json={
            "cloud_env": "global",
            "tenant_id": "11111111-1111-1111-1111-111111111111",
            "client_id": "22222222-2222-2222-2222-222222222222",
            "client_secret": "direct-secret",
        },
    )
    assert r1.status_code == 200, r1.text
    assert r1.json()["ok"] is True
    assert r1.json()["error"] is None
    assert seen_secrets[-1] == "direct-secret"

    # Fallback to stored secret via org_id
    r2 = auth_client.post(
        "/api/orgs/test-credentials",
        json={
            "cloud_env": "global",
            "tenant_id": "11111111-1111-1111-1111-111111111111",
            "client_id": "22222222-2222-2222-2222-222222222222",
            "org_id": org["id"],
        },
    )
    assert r2.status_code == 200, r2.text
    assert r2.json()["ok"] is True
    assert seen_secrets[-1] == "super-secret-value-xyz"

    # Missing secret and org_id -> 400
    r3 = auth_client.post(
        "/api/orgs/test-credentials",
        json={
            "cloud_env": "global",
            "tenant_id": "11111111-1111-1111-1111-111111111111",
            "client_id": "22222222-2222-2222-2222-222222222222",
        },
    )
    assert r3.status_code == 400

    # Failure from Graph returns ok=False without modifying stored org status
    monkeypatch.setattr(graph_client, "request", AsyncMock(side_effect=GraphAPIError("认证失败", status_code=401)))
    r4 = auth_client.post(
        "/api/orgs/test-credentials",
        json={
            "cloud_env": "global",
            "tenant_id": "11111111-1111-1111-1111-111111111111",
            "client_id": "22222222-2222-2222-2222-222222222222",
            "client_secret": "bad-secret",
        },
    )
    assert r4.status_code == 200
    assert r4.json()["ok"] is False
    assert r4.json()["error"] == "认证失败"

    # Ensure stored org remained untested
    orgs = auth_client.get("/api/orgs").json()
    assert orgs[0]["api_status"] == "untested"


def test_role_filter_batches_without_n_plus_one(auth_client: TestClient, create_sample_org, monkeypatch):
    org = create_sample_org()
    member_ids = [f"00000000-0000-0000-0000-{i:012d}" for i in range(1, 21)]  # 20 members -> 2 chunks (15 + 5)

    monkeypatch.setattr(
        graph_client,
        "get_all_pages",
        AsyncMock(return_value=[{"principalId": pid} for pid in member_ids]),
    )
    monkeypatch.setattr(user_service, "_get_role_assignment_map", AsyncMock(return_value=({}, {})))
    monkeypatch.setattr(user_service, "_get_sku_id_to_product_name", AsyncMock(return_value={}))

    calls = []

    async def fake_request(creds, method, url, params=None, **kwargs):
        calls.append((method, url, params))
        assert not url.startswith("/users/"), f"Unexpected per-user call: {url}"
        flt = (params or {}).get("$filter", "")
        assert url == "/users" and flt.startswith("id in (")
        matched = [pid for pid in member_ids if f"'{pid}'" in flt]
        # Simulate one non-user principal omitted by Graph
        return {
            "value": [
                {
                    "id": pid,
                    "displayName": f"User {idx}",
                    "userPrincipalName": f"u{idx}@example.com",
                    "accountEnabled": True,
                    "assignedLicenses": [],
                }
                for idx, pid in enumerate(matched)
                if not pid.endswith("000000000020")
            ]
        }

    monkeypatch.setattr(graph_client, "request", fake_request)
    res = auth_client.get(f"/api/orgs/{org['id']}/users?role_id=role-global&page=1&page_size=50")
    assert res.status_code == 200, res.text
    body = res.json()
    assert len(calls) == 2  # 20 ids chunked into 15 + 5
    assert body["total"] == 19
    assert len(body["items"]) == 19


def test_spa_head_returns_200(client: TestClient):
    resp = client.head("/users")
    assert resp.status_code == 200


def test_summary_total_users_fallback_to_odata_count(auth_client: TestClient, create_sample_org, monkeypatch):
    org = create_sample_org()

    async def fake_request(creds, method, url, params=None, **kwargs):
        if url == "/users/$count":
            raise GraphAPIError("count unsupported", status_code=400)
        if url == "/users" and (params or {}).get("$count") == "true":
            return {"value": [{"id": "u1"}], "@odata.count": 246}
        if url == "/organization":
            return {"value": [{"displayName": "Test Tenant", "countryLetterCode": "HK"}]}
        return {"value": []}

    monkeypatch.setattr(graph_client, "request", fake_request)
    monkeypatch.setattr(graph_client, "get_all_pages", AsyncMock(return_value=[]))

    resp = auth_client.get(f"/api/orgs/{org['id']}/summary?refresh=true")
    assert resp.status_code == 200, resp.text
    assert resp.json()["total_users"] == 246
