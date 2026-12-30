"""Regression tests for v2.6.0 features: SKU protection, audit export, cache sharing."""
from app.services.graph_client import graph_client


def test_health_version_is_260(client):
    r = client.get("/api/health")
    assert r.status_code == 200
    assert r.json() == {"status": "ok", "version": "2.7.10"}


def test_builtin_sku_protection_and_reset(auth_client):
    # Built-in unmodified SKU is marked is_builtin=True and cannot be deleted directly
    res = auth_client.get("/api/skus?search=AAD_BASIC")
    assert res.status_code == 200
    item = next(x for x in res.json()["items"] if x["sku_part_number"] == "AAD_BASIC")
    assert item["is_builtin"] is True
    assert item["is_custom"] is False
    default_name = item["product_name"]

    del_blocked = auth_client.delete("/api/skus/AAD_BASIC")
    assert del_blocked.status_code == 400
    assert "受保护" in del_blocked.json()["detail"]

    # Overriding a built-in SKU allows restoring back to default via DELETE
    upd = auth_client.post("/api/skus", json={"sku_part_number": "AAD_BASIC", "product_name": "自定义 Entra"})
    assert upd.status_code == 200
    assert upd.json()["is_custom"] is True
    assert upd.json()["is_builtin"] is True

    rst = auth_client.delete("/api/skus/AAD_BASIC")
    assert rst.status_code == 200
    assert rst.json() == {"ok": True, "action": "reset"}

    after = next(
        x for x in auth_client.get("/api/skus?search=AAD_BASIC").json()["items"] if x["sku_part_number"] == "AAD_BASIC"
    )
    assert after["is_custom"] is False
    assert after["product_name"] == default_name

    # Pure custom SKU can be deleted cleanly
    created = auth_client.post("/api/skus", json={"sku_part_number": "BRAND_NEW_TEST", "product_name": "测试SKU"})
    assert created.status_code == 200
    assert created.json()["is_builtin"] is False
    removed = auth_client.delete("/api/skus/BRAND_NEW_TEST")
    assert removed.status_code == 200
    assert removed.json() == {"ok": True, "action": "deleted"}


def test_audit_logs_csv_export(auth_client):
    auth_client.put("/api/settings", json={"settings": {"default_concurrency": "9"}})
    resp = auth_client.get("/api/audit-logs/export?category=settings")
    assert resp.status_code == 200
    assert resp.headers["content-type"].startswith("text/csv")
    assert "audit_logs.csv" in resp.headers.get("content-disposition", "")
    text = resp.content.decode("utf-8-sig")
    lines = text.splitlines()
    assert lines[0].startswith("时间 (UTC),操作人,分类")
    assert any("更新系统与预警配置" in line for line in lines[1:])


def test_summary_warms_meta_cache(auth_client, create_sample_org, monkeypatch):
    org = create_sample_org()
    calls = []

    async def fake_request(creds, method, endpoint, params=None, **kwargs):
        calls.append(endpoint)
        if endpoint == "/organization":
            return {"value": [{"displayName": "Cache Org", "countryLetterCode": "HK"}]}
        if endpoint == "/users/$count":
            return "10"
        return {"value": []}

    async def fake_pages(creds, endpoint, params=None, **kwargs):
        calls.append(endpoint)
        if endpoint == "/domains":
            return [{"id": "cache.example", "isVerified": True, "isDefault": True, "isInitial": False}]
        if endpoint == "/subscribedSkus":
            return [
                {
                    "skuId": "sku-1",
                    "skuPartNumber": "SPE_E3",
                    "capabilityStatus": "Enabled",
                    "consumedUnits": 1,
                    "prepaidUnits": {"enabled": 20, "warning": 0, "suspended": 0},
                }
            ]
        if endpoint == "/directoryRoles":
            return [{"id": "r1", "roleTemplateId": "rt1", "displayName": "Global Administrator"}]
        return []

    monkeypatch.setattr(graph_client, "request", fake_request)
    monkeypatch.setattr(graph_client, "get_all_pages", fake_pages)

    s = auth_client.get(f"/api/orgs/{org['id']}/summary")
    assert s.status_code == 200
    assert s.json()["total_users"] == 10
    calls_after_summary = len(calls)
    assert calls_after_summary > 0

    meta = auth_client.get(f"/api/orgs/{org['id']}/meta")
    assert meta.status_code == 200
    data = meta.json()
    assert data["default_domain"] == "cache.example"
    assert len(data["skus"]) == 1
    assert len(data["roles"]) == 1
    # Zero additional Graph API calls!
    assert len(calls) == calls_after_summary


def test_country_code_sku_names_cache_and_ok_probe_preserves_cache(auth_client, create_sample_org, monkeypatch):
    import asyncio
    from app.services import user_service
    from app.services.cache import org_cache
    from app.services.graph_client import GraphCredentials

    org = create_sample_org()
    creds = GraphCredentials(org["id"], "global", "t", "c", "s")
    org_calls = []

    async def fake_request(c, method, endpoint, params=None, **kwargs):
        org_calls.append((method, endpoint))
        if endpoint == "/organization":
            return {"value": [{"countryLetterCode": "hk"}]}
        return {"value": []}

    async def fake_pages(c, endpoint, params=None, **kwargs):
        org_calls.append(("PAGES", endpoint))
        return []

    monkeypatch.setattr(graph_client, "request", fake_request)
    monkeypatch.setattr(graph_client, "get_all_pages", fake_pages)

    # get_tenant_country_code caches valid 2-letter code
    cc1 = asyncio.run(user_service.get_tenant_country_code(creds))
    cc2 = asyncio.run(user_service.get_tenant_country_code(creds))
    assert cc1 == "HK" and cc2 == "HK"
    assert org_calls.count(("GET", "/organization")) == 1

    # _get_sku_id_to_product_name reuses cached {org_id}:skus with 0 Graph calls
    org_cache.set(f"{org['id']}:skus", [{"sku_id": "sku-e3", "product_name": "Office 365 E3"}], 300)
    org_cache.invalidate_prefix(f"{org['id']}:sku_names")
    org_calls.clear()
    names = asyncio.run(user_service._get_sku_id_to_product_name(creds))
    assert names == {"sku-e3": "Office 365 E3"}
    assert org_calls == []

    # First probe transitions untested -> ok; subsequent probe on ok org preserves warm cache
    t1 = auth_client.post(f"/api/orgs/{org['id']}/test")
    assert t1.status_code == 200 and t1.json()["api_status"] == "ok"
    org_cache.set(f"{org['id']}:domains", {"domains": [{"id": "keep.example", "is_verified": True}]}, 600)
    t2 = auth_client.post(f"/api/orgs/{org['id']}/test")
    assert t2.status_code == 200 and t2.json()["api_status"] == "ok"
    assert org_cache.get(f"{org['id']}:domains") is not None
