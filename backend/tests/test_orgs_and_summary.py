from datetime import datetime, timedelta, timezone
import io
import json

from app.core.security import cipher
from app.db.database import db_session
from app.db.models import Organization
from app.services.graph_client import graph_client


def test_org_crud_no_secret_leak(auth_client, create_sample_org):
    org = create_sample_org(name="Contoso CN", cloud_env="china")
    assert org["cloud_env"] == "china"
    assert org["cloud_env_label"] == "世纪互联"
    assert "client_secret" not in org
    assert "client_secret_enc" not in org

    # Ensure secret is encrypted at rest in DB
    with db_session() as db:
        row = db.get(Organization, org["id"])
        assert row is not None
        assert "super-secret-value-xyz" not in row.client_secret_enc

    # Update without secret keeps existing secret
    upd = auth_client.put(f"/api/orgs/{org['id']}", json={"name": "Contoso China", "notes": "updated"})
    assert upd.status_code == 200
    assert upd.json()["name"] == "Contoso China"

    # CSV template & export omit secret
    tpl = auth_client.get("/api/orgs/template")
    assert tpl.status_code == 200
    assert "cloud_env" in tpl.text

    # Full migration backup export (CSV & JSON) includes client_secret and can be re-imported cleanly
    for fmt in ("csv", "json"):
        inventory = auth_client.get(f"/api/orgs/export?fmt={fmt}")
        assert inventory.status_code == 200
        assert "super-secret-value-xyz" not in inventory.text and "client_secret" not in inventory.text
    backup = {"count": 1, "password": "Test-Workspace#18", "fmt": "csv"}
    assert auth_client.post("/api/orgs/backup", json=dict(backup, password="wrong")).status_code == 400
    assert auth_client.post("/api/orgs/backup", json=dict(backup, count=3)).status_code == 409
    exp = auth_client.post("/api/orgs/backup", json=backup)
    assert exp.status_code == 200
    assert "organizations_backup.csv" in exp.headers.get("content-disposition", "")
    assert "super-secret-value-xyz" in exp.text
    assert "Contoso China" in exp.text

    exp_json = auth_client.post("/api/orgs/backup", json=dict(backup, fmt="json"))
    assert exp_json.status_code == 200
    assert "organizations_backup.json" in exp_json.headers.get("content-disposition", "")
    exported_items = exp_json.json()
    assert exported_items[0]["client_secret"] == "super-secret-value-xyz"
    assert exported_items[0]["name"] == "Contoso China"

    # Regular list endpoint still never exposes client_secret
    listed = auth_client.get("/api/orgs").json()
    assert "client_secret" not in listed[0]

    # Delete and restore losslessly from exported CSV backup
    del_resp = auth_client.delete(f"/api/orgs/{org['id']}")
    assert del_resp.status_code == 200

    preview = auth_client.post("/api/orgs/import?preview=true",
                               files={"file": ("backup.csv", io.BytesIO(exp.content), "text/csv")})
    assert preview.json()["names"] == ["Contoso China"]
    assert auth_client.get("/api/orgs").json() == []
    restored = auth_client.post(
        "/api/orgs/import",
        files={"file": ("organizations_backup.csv", io.BytesIO(exp.content), "text/csv")},
    )
    assert restored.status_code == 200
    assert restored.json()["added"] == 1
    with db_session() as db:
        row = db.query(Organization).filter_by(name="Contoso China").first()
        assert row is not None
        assert cipher.decrypt(row.client_secret_enc) == "super-secret-value-xyz"

    # CSV import
    csv_data = (
        "name,cloud_env,client_id,tenant_id,client_secret,notes\n"
        "Imported Org,global,cid-1,tid-1,sec-1,from csv\n"
    ).encode("utf-8")
    imp = auth_client.post("/api/orgs/import", files={"file": ("orgs.csv", io.BytesIO(csv_data), "text/csv")})
    assert imp.status_code == 200
    assert imp.json()["added"] == 1


def test_org_test_and_summary_alerts(auth_client, create_sample_org, monkeypatch):
    org = create_sample_org()
    soon = (datetime.now(timezone.utc) + timedelta(days=10)).isoformat()

    async def fake_request(creds, method, endpoint, params=None, json_body=None, extra_headers=None, allow_404=False):
        if endpoint == "/organization":
            return {"value": [{"displayName": "Test Tenant", "countryLetterCode": "SG"}]}
        if endpoint == "/users/$count":
            return "42"
        if endpoint == "/subscribedSkus":
            return {"value": []}
        return {}

    async def fake_get_all_pages(creds, endpoint, params=None, extra_headers=None, max_pages=200):
        if endpoint == "/subscribedSkus":
            return [
                {
                    "skuId": "sku-e3",
                    "skuPartNumber": "SPE_E3",
                    "capabilityStatus": "Enabled",
                    "consumedUnits": 98,
                    "prepaidUnits": {"enabled": 100, "warning": 0, "suspended": 0},
                }
            ]
        if endpoint == "/directory/subscriptions":
            return [{"skuId": "sku-e3", "status": "Enabled", "nextLifecycleDateTime": soon}]
        if endpoint == "/domains":
            return [{"id": "contoso.com", "isVerified": True, "isDefault": True, "isInitial": False}]
        if endpoint == "/directoryRoles":
            return [{"id": "r-ga", "displayName": "Global Administrator"}]
        if endpoint == "/directoryRoles/r-ga/members":
            return [{"id": "admin-1"}, {"id": "admin-2"}]
        return []

    monkeypatch.setattr(graph_client, "request", fake_request)
    monkeypatch.setattr(graph_client, "get_all_pages", fake_get_all_pages)

    test_res = auth_client.post(f"/api/orgs/{org['id']}/test")
    assert test_res.status_code == 200
    assert test_res.json()["api_status"] == "ok"

    summary = auth_client.get(f"/api/orgs/{org['id']}/summary")
    assert summary.status_code == 200
    data = summary.json()
    assert data["total_users"] == 42
    assert data["country_code"] == "SG"
    assert data["global_admin_count"] == 2
    lic = data["licenses"][0]
    assert lic["sku_part_number"] == "SPE_E3"
    assert "E3" in lic["product_name"]
    assert lic["is_low_stock"] is True
    assert lic["is_expiring_soon"] is True
    assert len(lic["alerts"]) == 2


def test_import_legacy_config_json_and_csv(auth_client):
    # 1. Legacy office365-manager config.json (ignores password_hash and old id, encrypts secret)
    legacy_cfg = {
        "password_hash": "8c6976e5b5410415bde908bd4dee15dfb167a9c873fc4bb8a81f6f2ab448a918",
        "organizations": [
            {
                "id": "old-id-1",
                "name": "Legacy Global A",
                "client_id": "legacy-cid-a",
                "tenant_id": "legacy-tid-a",
                "client_secret": "legacy-secret-alpha",
            },
            {
                "id": "old-id-2",
                "name": "Legacy Global A",  # duplicate name should be skipped
                "client_id": "legacy-cid-dup",
                "tenant_id": "legacy-tid-dup",
                "client_secret": "legacy-secret-dup",
            },
            {
                "id": "old-id-3",
                "name": "Legacy Invalid",
                "client_id": "legacy-cid-bad",
                "tenant_id": "none",
                "client_secret": "legacy-secret-bad",
            },
        ],
    }
    raw_cfg = json.dumps(legacy_cfg).encode("utf-8")
    r1 = auth_client.post("/api/orgs/import", files={"file": ("config.json", io.BytesIO(raw_cfg), "application/json")})
    assert r1.status_code == 200, r1.text
    assert r1.json()["added"] == 1
    assert len(r1.json()["errors"]) == 2

    # 2. Legacy 4-column CSV without cloud_env or notes
    legacy_csv = (
        "name,client_id,tenant_id,client_secret\n"
        "Legacy CSV Org,csv-cid-1,csv-tid-1,csv-secret-1\n"
    ).encode("utf-8")
    r2 = auth_client.post("/api/orgs/import", files={"file": ("old_orgs.csv", io.BytesIO(legacy_csv), "text/csv")})
    assert r2.status_code == 200, r2.text
    assert r2.json()["added"] == 1
    assert r2.json()["errors"] == []

    # 3. Plain JSON array with explicit china cloud_env
    arr_json = json.dumps(
        [
            {
                "name": "Array CN Org",
                "cloud_env": "china",
                "client_id": "cn-cid-1",
                "tenant_id": "cn-tid-1",
                "client_secret": "cn-secret-1",
                "notes": "21v",
            }
        ]
    ).encode("utf-8")
    r3 = auth_client.post("/api/orgs/import", files={"file": ("export.json", io.BytesIO(arr_json), "application/json")})
    assert r3.status_code == 200, r3.text
    assert r3.json()["added"] == 1

    # Verify API responses never leak secrets, while DB stores Fernet-encrypted secrets
    orgs = auth_client.get("/api/orgs").json()
    by_name = {o["name"]: o for o in orgs}
    assert set(by_name.keys()) >= {"Legacy Global A", "Legacy CSV Org", "Array CN Org"}
    assert by_name["Legacy Global A"]["cloud_env"] == "global"
    assert by_name["Legacy Global A"]["id"] != "old-id-1"
    assert "client_secret" not in by_name["Legacy Global A"]
    assert by_name["Legacy CSV Org"]["cloud_env"] == "global"
    assert by_name["Array CN Org"]["cloud_env"] == "china"

    with db_session() as db:
        row = db.get(Organization, by_name["Legacy Global A"]["id"])
        assert row is not None
        assert "legacy-secret-alpha" not in row.client_secret_enc
        assert cipher.decrypt(row.client_secret_enc) == "legacy-secret-alpha"


def test_org_check_permissions_full_and_partial(auth_client, create_sample_org, monkeypatch):
    import base64

    org_full = create_sample_org(name="Perm Full")
    org_partial = create_sample_org(name="Perm Partial")

    def make_jwt(roles, oid):
        hdr = base64.urlsafe_b64encode(b'{"alg":"none"}').decode().rstrip("=")
        pay = base64.urlsafe_b64encode(json.dumps({"roles": roles, "oid": oid}).encode()).decode().rstrip("=")
        return f"{hdr}.{pay}.sig"

    async def fake_token(creds, force_refresh=False):
        if creds.org_id == org_full["id"]:
            return make_jwt(
                [
                    "User.ReadWrite.All",
                    "Directory.ReadWrite.All",
                    "RoleManagement.ReadWrite.Directory",
                    "Organization.Read.All",
                    "Domain.Read.All",
                ],
                "sp-full",
            )
        return make_jwt(["User.ReadWrite.All", "Directory.ReadWrite.All"], "sp-part")

    async def fake_req(creds, method, endpoint, **kwargs):
        if endpoint == "/subscribedSkus":
            if creds.org_id == org_full["id"]:
                return {
                    "value": [
                        {
                            "skuId": "sku-e3",
                            "skuPartNumber": "SPE_E3",
                            "capabilityStatus": "Enabled",
                            "consumedUnits": 2,
                            "prepaidUnits": {"enabled": 20, "warning": 0, "suspended": 0},
                        },
                        {
                            "skuId": "sku-free",
                            "skuPartNumber": "FLOW_FREE",
                            "capabilityStatus": "Enabled",
                            "consumedUnits": 1,
                            "prepaidUnits": {"enabled": 10000, "warning": 0, "suspended": 0},
                        },
                    ]
                }
            return {
                "value": [
                    {
                        "skuId": "sku-free",
                        "skuPartNumber": "FLOW_FREE",
                        "capabilityStatus": "Enabled",
                        "consumedUnits": 1,
                        "prepaidUnits": {"enabled": 10000, "warning": 0, "suspended": 0},
                    },
                    {
                        "skuId": "sku-susp",
                        "skuPartNumber": "SPE_E5",
                        "capabilityStatus": "Suspended",
                        "consumedUnits": 0,
                        "prepaidUnits": {"enabled": 0, "warning": 0, "suspended": 10},
                    },
                ]
            }
        return {"value": []}

    async def fake_pages(creds, endpoint, params=None, **kwargs):
        if "sp-full" in str((params or {}).get("$filter", "")):
            return [
                {"roleDefinition": {"displayName": "User Administrator"}},
                {"roleDefinition": {"displayName": "Privileged Role Administrator"}},
            ]
        return []

    monkeypatch.setattr(graph_client, "get_access_token", fake_token)
    monkeypatch.setattr(graph_client, "request", fake_req)
    monkeypatch.setattr(graph_client, "get_all_pages", fake_pages)

    r_full = auth_client.post(f"/api/orgs/{org_full['id']}/check-permissions")
    assert r_full.status_code == 200
    assert r_full.json()["fully_authorized"] is True
    assert r_full.json()["status"] == "full"
    assert r_full.json()["missing_required"] == []
    assert r_full.json()["has_active_core_licenses"] is True
    assert len(r_full.json()["active_core_licenses"]) == 1
    assert r_full.json()["active_core_licenses"][0]["sku_part_number"] == "SPE_E3"
    assert r_full.json()["active_core_licenses"][0]["available"] == 18

    r_part = auth_client.post(f"/api/orgs/{org_partial['id']}/check-permissions")
    assert r_part.status_code == 200
    assert r_part.json()["fully_authorized"] is False
    assert r_part.json()["status"] == "partial"
    assert "User Administrator" in r_part.json()["missing_required"]
    assert "Organization.Read.All" in r_part.json()["missing_required"]
    assert r_part.json()["has_active_core_licenses"] is False
    assert r_part.json()["active_core_licenses"] == []
    stored = {o["id"]: o for o in auth_client.get("/api/orgs").json()}
    assert stored[org_partial["id"]]["permission_status"] == "partial"
    assert stored[org_partial["id"]]["permission_checked_at"]
    assert stored[org_full["id"]]["permission_status"] == "full"

    r_all = auth_client.post("/api/orgs/check-permissions-all")
    assert r_all.status_code == 200
    assert r_all.json()["total"] == 2
    assert r_all.json()["full"] == 1
    assert r_all.json()["partial"] == 1
    assert r_all.json()["error"] == 0
    assert r_all.json()["with_active_licenses"] == 1


def test_duplicate_api_and_tenant_checks(auth_client, create_sample_org):
    org1 = create_sample_org(
        name="Primary Org",
        cloud_env="global",
        tenant_id="aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa",
        client_id="bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb",
    )
    org2 = create_sample_org(
        name="Secondary Org",
        cloud_env="global",
        tenant_id="cccccccc-cccc-cccc-cccc-cccccccccccc",
        client_id="dddddddd-dddd-dddd-dddd-dddddddddddd",
    )

    # 1. Exact duplicate API (case-insensitive GUID) is blocked with 400 on create
    dup_api = auth_client.post(
        "/api/orgs",
        json={
            "name": "Dup API Org",
            "cloud_env": "global",
            "tenant_id": "AAAAAAAA-AAAA-AAAA-AAAA-AAAAAAAAAAAA",
            "client_id": "BBBBBBBB-BBBB-BBBB-BBBB-BBBBBBBBBBBB",
            "client_secret": "sec",
        },
    )
    assert dup_api.status_code == 400
    assert "相同的 API 配置" in dup_api.json()["detail"]
    assert "Primary Org" in dup_api.json()["detail"]

    # 2. Exact duplicate API is also blocked on update
    dup_upd = auth_client.put(
        f"/api/orgs/{org2['id']}",
        json={
            "tenant_id": org1["tenant_id"].upper(),
            "client_id": org1["client_id"].upper(),
        },
    )
    assert dup_upd.status_code == 400
    assert "相同的 API 配置" in dup_upd.json()["detail"]

    # 3. Same tenant with different client_id returns 409 warning unless confirmed
    dup_tenant = auth_client.post(
        "/api/orgs",
        json={
            "name": "Same Tenant App2",
            "cloud_env": "global",
            "tenant_id": "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa",
            "client_id": "eeeeeeee-eeee-eeee-eeee-eeeeeeeeeeee",
            "client_secret": "sec",
        },
    )
    assert dup_tenant.status_code == 409
    assert "相同租户" in dup_tenant.json()["detail"]
    assert "Primary Org" in dup_tenant.json()["detail"]

    # Confirmed duplicate tenant succeeds
    dup_tenant_ok = auth_client.post(
        "/api/orgs",
        json={
            "name": "Same Tenant App2",
            "cloud_env": "global",
            "tenant_id": "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa",
            "client_id": "eeeeeeee-eeee-eeee-eeee-eeeeeeeeeeee",
            "client_secret": "sec",
            "allow_duplicate_tenant": True,
        },
    )
    assert dup_tenant_ok.status_code == 200

    # Updating org2 to share org1's tenant_id also warns with 409 until confirmed
    upd_same_tenant = auth_client.put(
        f"/api/orgs/{org2['id']}",
        json={
            "tenant_id": "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa",
            "client_id": "ffffffff-ffff-ffff-ffff-ffffffffffff",
        },
    )
    assert upd_same_tenant.status_code == 409

    # 4. Batch import skips duplicate API and duplicate tenant with clear errors
    csv_data = (
        "name,cloud_env,client_id,tenant_id,client_secret,notes\n"
        "Imp Dup API,global,bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb,aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa,sec,\n"
        "Imp Dup Tenant,global,99999999-9999-9999-9999-999999999999,aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa,sec,\n"
        "Imp Fresh,global,12345678-1234-1234-1234-1234567890ab,87654321-4321-4321-4321-ba0987654321,sec,\n"
    ).encode("utf-8")
    imp = auth_client.post("/api/orgs/import", files={"file": ("dups.csv", io.BytesIO(csv_data), "text/csv")})
    assert imp.status_code == 200
    body = imp.json()
    assert body["added"] == 1
    assert len(body["errors"]) == 2
    assert any("相同的 API 配置" in e for e in body["errors"])
    assert any("相同租户" in e for e in body["errors"])


def test_developerpack_classified_as_core_subscription(auth_client, create_sample_org, monkeypatch):
    import base64
    from app.services.org_service import is_free_or_viral_sku

    assert is_free_or_viral_sku("DEVELOPERPACK", "Office 365 E3 开发人员版") is False
    assert is_free_or_viral_sku("DEVELOPERPACK_E5", "Microsoft 365 E5 开发人员版（不带 Windows 和音频会议）") is False
    assert is_free_or_viral_sku("POWERAPPS_DEV", "Microsoft PowerApps 开发人员版") is True

    org = create_sample_org(name="Dev E3 Org")
    hdr = base64.urlsafe_b64encode(b'{"alg":"none"}').decode().rstrip("=")
    pay = base64.urlsafe_b64encode(json.dumps({"roles": ["User.ReadWrite.All"], "oid": "sp-dev"}).encode()).decode().rstrip("=")

    async def fake_token(creds, force_refresh=False):
        return f"{hdr}.{pay}.sig"

    async def fake_req(creds, method, endpoint, **kwargs):
        if endpoint == "/subscribedSkus":
            return {
                "value": [
                    {
                        "skuId": "sku-dev-e3",
                        "skuPartNumber": "DEVELOPERPACK",
                        "capabilityStatus": "Enabled",
                        "consumedUnits": 0,
                        "prepaidUnits": {"enabled": 25, "warning": 0, "suspended": 0},
                    }
                ]
            }
        return {"value": []}

    async def fake_pages(creds, endpoint, params=None, **kwargs):
        return []

    monkeypatch.setattr(graph_client, "get_access_token", fake_token)
    monkeypatch.setattr(graph_client, "request", fake_req)
    monkeypatch.setattr(graph_client, "get_all_pages", fake_pages)

    res = auth_client.post(f"/api/orgs/{org['id']}/check-permissions")
    assert res.status_code == 200
    data = res.json()
    assert data["has_active_core_licenses"] is True
    assert len(data["active_core_licenses"]) == 1
    assert data["active_core_licenses"][0]["sku_part_number"] == "DEVELOPERPACK"
    assert data["active_core_licenses"][0]["available"] == 25


def test_count_uses_text_plain_and_strips_bom(monkeypatch):
    import asyncio
    from app.services.graph_client import GraphCredentials

    captured = {}

    class FakeResp:
        status_code = 200
        headers = {"content-type": "text/plain"}
        content = b"\xef\xbb\xbf43\n"
        text = "\ufeff43\n"
        is_redirect = False

    async def fake_send(creds, method, url, kind, attempt=0, **kwargs):
        captured["headers"] = kwargs.get("headers") or {}
        captured["url"] = url
        return FakeResp()

    async def fake_token(creds, force_refresh=False):
        return "tok"

    monkeypatch.setattr(graph_client, "get_access_token", fake_token)
    monkeypatch.setattr(graph_client, "_send", fake_send)

    creds = GraphCredentials(
        org_id="o1", cloud_env="global", tenant_id="t1", client_id="c1", client_secret="s1", config_version="v1"
    )
    out = asyncio.run(
        graph_client.request(creds, "GET", "/users/$count", extra_headers={"ConsistencyLevel": "eventual"})
    )
    assert out == "43"
    assert captured["headers"].get("Accept") == "text/plain"


def test_sync_scan_updates_overview_and_permissions_together(auth_client, create_sample_org, monkeypatch):
    import base64
    import time
    from collections import Counter

    org = create_sample_org(name="Sync Org")
    hdr = base64.urlsafe_b64encode(b'{"alg":"none"}').decode().rstrip("=")
    pay = base64.urlsafe_b64encode(
        json.dumps(
            {
                "roles": [
                    "User.ReadWrite.All",
                    "Directory.ReadWrite.All",
                    "RoleManagement.ReadWrite.Directory",
                    "Organization.Read.All",
                    "Domain.Read.All",
                ],
                "oid": "sp-sync",
            }
        ).encode()
    ).decode().rstrip("=")
    token_calls = []
    sku_calls = Counter()

    async def fake_token(creds, force_refresh=False):
        token_calls.append(force_refresh)
        return f"{hdr}.{pay}.sig"

    async def fake_req(creds, method, endpoint, **kwargs):
        if endpoint == "/users/$count":
            return "\ufeff43"
        if endpoint == "/organization":
            return {"value": [{"displayName": "Sync Tenant", "countryLetterCode": "CN"}]}
        if endpoint == "/subscribedSkus":
            sku_calls["req"] += 1
            return {"value": []}
        return {"value": []}

    async def fake_pages(creds, endpoint, params=None, **kwargs):
        if endpoint == "/subscribedSkus":
            sku_calls["pages"] += 1
            return [
                {
                    "skuId": "sku-e3",
                    "skuPartNumber": "ENTERPRISEPACK",
                    "capabilityStatus": "Enabled",
                    "consumedUnits": 12,
                    "prepaidUnits": {"enabled": 25, "warning": 0, "suspended": 0},
                }
            ]
        if endpoint == "/domains":
            return [{"id": "sync.example.com", "isVerified": True, "isDefault": True}]
        if endpoint == "/directoryRoles":
            return [{"id": "r-ga", "displayName": "Global Administrator"}]
        if endpoint == "/directoryRoles/r-ga/members":
            return [{"id": "u-admin"}]
        if endpoint == "/roleManagement/directory/roleAssignments":
            return [{"roleDefinition": {"displayName": "User Administrator"}}]
        return []

    monkeypatch.setattr(graph_client, "get_access_token", fake_token)
    monkeypatch.setattr(graph_client, "request", fake_req)
    monkeypatch.setattr(graph_client, "get_all_pages", fake_pages)

    started = auth_client.post("/api/orgs/scans/sync")
    assert started.status_code == 200
    for _ in range(60):
        prog = auth_client.get("/api/orgs/scans/sync").json()
        if not prog["running"]:
            break
        time.sleep(0.02)
    assert prog["running"] is False
    assert prog["result"]["full"] == 1
    assert prog["result"]["results"][0]["overview"]["total_users"] == 43
    assert sku_calls["pages"] == 1 and sku_calls["req"] == 0

    ov = auth_client.get(f"/api/orgs/overview?ids={org['id']}").json()["items"][0]
    assert ov["total_users"] == 43
    assert ov["seats_used"] == 12
    listed = auth_client.get("/api/orgs").json()[0]
    assert listed["permission_status"] == "full"


