from unittest.mock import AsyncMock

from fastapi.testclient import TestClient

from app.db.database import db_session
from app.db.init_db import init_db
from app.db.models import SkuMapping
from app.services.graph_client import GraphAPIError, graph_client
from app.services.org_service import is_free_or_viral_sku
from app.services import user_service


def test_role_filter_skips_service_principals_and_expands_groups(
    auth_client: TestClient, create_sample_org, monkeypatch
):
    org = create_sample_org()
    user_queries = []

    async def fake_pages(creds, endpoint, params=None, **kwargs):
        if endpoint == "/roleManagement/directory/roleAssignments":
            flt = (params or {}).get("$filter", "")
            if "role-dir-readers" in flt:
                return [
                    {
                        "principalId": "sp-only-1",
                        "principal": {"@odata.type": "#microsoft.graph.servicePrincipal", "id": "sp-only-1"},
                    }
                ]
            return [
                {
                    "principalId": "sp-1",
                    "principal": {"@odata.type": "#microsoft.graph.servicePrincipal", "id": "sp-1"},
                },
                {
                    "principalId": "grp-1",
                    "principal": {"@odata.type": "#microsoft.graph.group", "id": "grp-1"},
                },
                {
                    "principalId": "u-direct",
                    "principal": {"@odata.type": "#microsoft.graph.user", "id": "u-direct"},
                },
            ]
        if endpoint == "/groups/grp-1/transitiveMembers":
            return [
                {"@odata.type": "#microsoft.graph.user", "id": "u-group"},
                {"@odata.type": "#microsoft.graph.servicePrincipal", "id": "sp-nested"},
            ]
        return []

    async def fake_req(creds, method, endpoint, params=None, allow_404=False, **kwargs):
        user_queries.append((endpoint, params))
        if endpoint == "/users":
            flt = (params or {}).get("$filter", "")
            assert "sp-1" not in flt
            assert "sp-nested" not in flt
            return {
                "value": [
                    {
                        "id": "u-direct",
                        "displayName": "Direct User",
                        "userPrincipalName": "direct@mjj.edu.hk",
                        "accountEnabled": True,
                        "assignedLicenses": [],
                    },
                    {
                        "id": "u-group",
                        "displayName": "Group User",
                        "userPrincipalName": "group@other.example",
                        "accountEnabled": True,
                        "assignedLicenses": [],
                    },
                ]
            }
        return {}

    monkeypatch.setattr(graph_client, "get_all_pages", fake_pages)
    monkeypatch.setattr(graph_client, "request", fake_req)
    monkeypatch.setattr(user_service, "_get_role_assignment_map", AsyncMock(return_value=({}, {})))
    monkeypatch.setattr(user_service, "_get_sku_id_to_product_name", AsyncMock(return_value={}))

    # ServicePrincipal-only role returns empty 200 without hitting /users
    r_sp = auth_client.get(f"/api/orgs/{org['id']}/users?role_id=role-dir-readers")
    assert r_sp.status_code == 200, r_sp.text
    assert r_sp.json()["total"] == 0
    assert len(user_queries) == 0

    # Mixed role skips SPs, expands group users, and respects domain filter
    r_mix = auth_client.get(f"/api/orgs/{org['id']}/users?role_id=role-mixed&domain=mjj.edu.hk")
    assert r_mix.status_code == 200, r_mix.text
    assert r_mix.json()["total"] == 1
    assert r_mix.json()["items"][0]["id"] == "u-direct"


def test_role_filter_404_chunk_fallback(auth_client: TestClient, create_sample_org, monkeypatch):
    org = create_sample_org()

    async def fake_pages(creds, endpoint, params=None, **kwargs):
        return [{"principalId": "u-good"}, {"principalId": "u-stale"}]

    async def fake_req(creds, method, endpoint, params=None, allow_404=False, **kwargs):
        if endpoint == "/users":
            raise GraphAPIError("Resource 'u-stale' does not exist", status_code=404)
        if endpoint == "/users/u-stale" and allow_404:
            return None
        if endpoint == "/users/u-good" and allow_404:
            return {
                "id": "u-good",
                "displayName": "Good User",
                "userPrincipalName": "good@example.com",
                "accountEnabled": True,
                "assignedLicenses": [],
            }
        return {}

    monkeypatch.setattr(graph_client, "get_all_pages", fake_pages)
    monkeypatch.setattr(graph_client, "request", fake_req)
    monkeypatch.setattr(user_service, "_get_role_assignment_map", AsyncMock(return_value=({}, {})))
    monkeypatch.setattr(user_service, "_get_sku_id_to_product_name", AsyncMock(return_value={}))

    res = auth_client.get(f"/api/orgs/{org['id']}/users?role_id=role-stale")
    assert res.status_code == 200, res.text
    assert res.json()["total"] == 1
    assert res.json()["items"][0]["id"] == "u-good"


def test_activated_roles_and_deleted_users_caching(auth_client: TestClient, create_sample_org, monkeypatch):
    org = create_sample_org()
    calls = {"roles": 0, "deleted": 0}

    async def fake_pages(creds, endpoint, params=None, **kwargs):
        if endpoint == "/directoryRoles":
            calls["roles"] += 1
            return [{"id": "r1", "roleTemplateId": "rt1", "displayName": "Global Administrator"}]
        if endpoint == "/directory/deletedItems/microsoft.graph.user":
            calls["deleted"] += 1
            return []
        return []

    monkeypatch.setattr(graph_client, "get_all_pages", fake_pages)

    assert auth_client.get(f"/api/orgs/{org['id']}/roles?activated_only=true").status_code == 200
    assert auth_client.get(f"/api/orgs/{org['id']}/roles?activated_only=true").status_code == 200
    assert calls["roles"] == 1

    assert auth_client.get(f"/api/orgs/{org['id']}/roles?activated_only=true&refresh=true").status_code == 200
    assert calls["roles"] == 2

    assert auth_client.get(f"/api/orgs/{org['id']}/deleted-users").status_code == 200
    assert auth_client.get(f"/api/orgs/{org['id']}/deleted-users").status_code == 200
    assert calls["deleted"] == 1

    assert auth_client.get(f"/api/orgs/{org['id']}/deleted-users?refresh=true").status_code == 200
    assert calls["deleted"] == 2


def test_domain_filter_and_substring_search_fallback(auth_client: TestClient, create_sample_org, monkeypatch):
    org = create_sample_org()
    seen = []

    async def fake_req(creds, method, endpoint, params=None, **kwargs):
        seen.append(params or {})
        if "$search" in (params or {}):
            return {
                "value": [
                    {
                        "id": "u-mid",
                        "displayName": "dung sino",
                        "userPrincipalName": "dungsino888@mjj.edu.hk",
                        "accountEnabled": True,
                        "assignedLicenses": [],
                    }
                ],
                "@odata.count": 1,
            }
        flt = (params or {}).get("$filter", "")
        if "endswith(userPrincipalName,'@mjj.edu.hk')" in flt:
            return {
                "value": [
                    {
                        "id": "u-dom",
                        "displayName": "Domain User",
                        "userPrincipalName": "u@mjj.edu.hk",
                        "accountEnabled": True,
                        "assignedLicenses": [],
                    }
                ],
                "@odata.count": 1,
            }
        return {"value": [], "@odata.count": 0}

    monkeypatch.setattr(graph_client, "request", fake_req)
    monkeypatch.setattr(user_service, "_get_role_assignment_map", AsyncMock(return_value=({}, {})))
    monkeypatch.setattr(user_service, "_get_sku_id_to_product_name", AsyncMock(return_value={}))

    # @domain search uses endswith filter
    r1 = auth_client.get(f"/api/orgs/{org['id']}/users?search=@mjj.edu.hk")
    assert r1.status_code == 200 and r1.json()["total"] == 1

    # Explicit domain filter works
    r2 = auth_client.get(f"/api/orgs/{org['id']}/users?domain=mjj.edu.hk")
    assert r2.status_code == 200 and r2.json()["total"] == 1

    # Mid-string search triggers $search fallback
    r3 = auth_client.get(f"/api/orgs/{org['id']}/users?search=ngsino888")
    assert r3.status_code == 200 and r3.json()["total"] == 1
    assert r3.json()["items"][0]["id"] == "u-mid"
    assert any("$search" in p for p in seen)


def test_sku_classification_and_seed_upgrade(auth_client: TestClient):
    assert is_free_or_viral_sku("ENTERPRISEPACK", "Office 365 E3") is False
    assert is_free_or_viral_sku("STANDARDWOFFPACK_STUDENT", "面向学生的 Office 365 A1") is False
    assert is_free_or_viral_sku("FLOW_FREE", "Microsoft Power Automate 免费版") is True
    assert is_free_or_viral_sku("CCIBOTS_PRIVPREV_VIRAL", "Microsoft Copilot Studio 自助试用版") is True
    assert is_free_or_viral_sku("WINDOWS_STORE", "适用于企业的 Windows 应用商店") is True

    # Simulate pre-2.4.0 DB containing old built-in translation + custom override
    with db_session() as db:
        builtin = db.get(SkuMapping, "CCIBOTS_PRIVPREV_VIRAL")
        assert builtin is not None
        builtin.product_name = "Microsoft Copilot Studio 病毒试用版"
        builtin.is_custom = False

        custom = db.get(SkuMapping, "AAD_BASIC")
        assert custom is not None
        custom.product_name = "我的自定义 Entra"
        custom.is_custom = True

    init_db()

    with db_session() as db:
        assert db.get(SkuMapping, "CCIBOTS_PRIVPREV_VIRAL").product_name == "Microsoft Copilot Studio 自助试用版"
        assert db.get(SkuMapping, "AAD_BASIC").product_name == "我的自定义 Entra"

    bad = auth_client.get("/api/skus?search=病毒试用版").json()
    assert bad["total"] == 0
