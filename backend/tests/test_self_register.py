import pytest

from app.core.security import public_check_rate_limiter, public_invalid_code_rate_limiter
from app.db.database import db_session
from app.services import self_register_service
from app.services.graph_client import GraphAPIError, graph_client


def _make_campaign(auth_client, org_id, **overrides):
    payload = {
        "name": "测试自助注册",
        "slug": "test-reg",
        "org_id": org_id,
        "enabled": True,
        "allowed_domains": ["demo.example.com"],
        "default_domain": "demo.example.com",
        "sku_ids": ["sku-e3"],
        "check_license_quota": True,
        "password_mode": "auto_generate",
        "force_change_password": True,
        "display_name_mode": "optional",
        "prefix_min_len": 3,
        "prefix_max_len": 20,
        "public_title": "欢迎开通 M365 账号",
        "public_description": "请输入注册码与想要的邮箱前缀",
        "success_message": "请及时保存密码",
    }
    payload.update(overrides)
    resp = auth_client.post("/api/self-register/campaigns", json=payload)
    assert resp.status_code == 200, resp.text
    return resp.json()


def _mock_graph_env(
    monkeypatch,
    *,
    active_upns=None,
    active_nicks=None,
    group_nicks=None,
    deleted_upns=None,
    sku_available=10,
    fail_assign_times=0,
    fail_assign_msg="License assignment failed",
    deleted_filter_400=False,
):
    from app.services.cache import org_cache
    org_cache.clear()  # A new simulated directory replaces any earlier preflight response.
    active_set = {u.lower() for u in (active_upns or [])}
    nick_set = {n.lower() for n in (active_nicks or [])}
    group_nick_set = {n.lower() for n in (group_nicks or [])}
    deleted_set = {u.lower() for u in (deleted_upns or [])}
    state = {"calls": [], "assign_attempts": 0}

    async def fake_request(creds, method, path, params=None, json_body=None, extra_headers=None):
        state["calls"].append((method, path, params, json_body))
        if method == "GET" and path == "/users":
            flt = (params or {}).get("$filter", "").lower()
            hit = any(f"'{u}'" in flt for u in active_set) or any(
                f"mailnickname eq '{n}'" in flt or f"smtp:{n}@" in flt for n in nick_set
            )
            return {"value": [{"id": "existing-user"}] if hit else []}
        if method == "GET" and path == "/groups":
            flt = (params or {}).get("$filter", "").lower()
            hit = any(f"mailnickname eq '{n}'" in flt or f"smtp:{n}@" in flt for n in group_nick_set)
            return {"value": [{"id": "existing-group"}] if hit else []}
        if method == "GET" and path == "/directory/deletedItems/microsoft.graph.user":
            if deleted_filter_400:
                raise GraphAPIError("Unsupported filter", status_code=400)
            flt = (params or {}).get("$filter", "").lower()
            hit = any(f"'{u}'" in flt for u in deleted_set)
            return {"value": [{"id": "deleted-user"}] if hit else []}
        if method == "GET" and path == "/directory/deletedItems/microsoft.graph.group":
            return {"value": []}
        if method == "GET" and path == "/organization":
            return {"value": [{"countryLetterCode": "US"}]}
        if method == "POST" and path == "/users":
            upn = (json_body or {}).get("userPrincipalName", "").lower()
            if upn in active_set:
                raise GraphAPIError("userPrincipalName already exists", status_code=409)
            active_set.add(upn)
            return {"id": "new-uid-123", "userPrincipalName": upn}
        if method == "POST" and path.endswith("/assignLicense"):
            state["assign_attempts"] += 1
            if state["assign_attempts"] <= fail_assign_times:
                raise GraphAPIError(fail_assign_msg, status_code=400)
            return {}
        if method == "DELETE" and path == "/users/new-uid-123":
            # Simulate soft delete
            return {}
        if method == "DELETE" and path == "/directory/deletedItems/new-uid-123":
            return {}
        return {}

    async def fake_get_all_pages(creds, path, params=None, extra_headers=None, max_pages=50):
        state["calls"].append(("GET_ALL", path, params, None))
        if path == "/domains":
            return [
                {"id": "demo.example.com", "isVerified": True, "isDefault": True},
                {"id": "demo.onmicrosoft.com", "isVerified": True, "isInitial": True},
            ]
        if path == "/subscribedSkus":
            return [
                {
                    "skuId": "sku-e3",
                    "skuPartNumber": "ENTERPRISEPACK",
                    "capabilityStatus": "Enabled",
                    "prepaidUnits": {"enabled": sku_available + 5, "warning": 0, "suspended": 0},
                    "consumedUnits": 5,
                }
            ]
        if path == "/directory/subscriptions":
            return []
        if path == "/directory/deletedItems/microsoft.graph.user":
            return [{"id": "del-1", "userPrincipalName": u, "displayName": u} for u in deleted_set]
        return []

    monkeypatch.setattr(graph_client, "request", fake_request)
    monkeypatch.setattr(graph_client, "get_all_pages", fake_get_all_pages)
    return state


@pytest.fixture(autouse=True)
def default_publishing_directory(monkeypatch):
    # Campaign publication now checks verified domains and available subscriptions.
    _mock_graph_env(monkeypatch)


def test_campaign_crud_clone_and_codes(auth_client, create_sample_org):
    org = create_sample_org()
    camp = _make_campaign(auth_client, org["id"])
    cid = camp["id"]

    # Duplicate slug rejected
    dup = auth_client.post(
        "/api/self-register/campaigns",
        json={
            "name": "重复短码",
            "slug": "test-reg",
            "org_id": org["id"],
            "allowed_domains": ["demo.example.com"],
        },
    )
    assert dup.status_code == 400

    # Clone creates disabled copy
    cloned = auth_client.post(f"/api/self-register/campaigns/{cid}/clone")
    assert cloned.status_code == 200
    assert cloned.json()["enabled"] is False
    assert cloned.json()["slug"] != camp["slug"]

    # Shared code & batch generate
    sc = auth_client.post(
        f"/api/self-register/campaigns/{cid}/codes/shared",
        json={"code": "TEAM2026", "max_uses": 5, "batch_note": "通用口令"},
    )
    assert sc.status_code == 200
    assert sc.json()["code_type"] == "shared"

    bg = auth_client.post(
        f"/api/self-register/campaigns/{cid}/codes/batch",
        json={"count": 5, "prefix": "VIP-", "code_length": 8, "max_uses": 1, "batch_note": "首批"},
    )
    assert bg.status_code == 200
    assert bg.json()["created"] == 5
    assert all(c.startswith("VIP-") for c in bg.json()["codes"])

    # List & revoke & export
    listed = auth_client.get(f"/api/self-register/campaigns/{cid}/codes")
    assert listed.status_code == 200
    assert listed.json()["total"] == 6
    target_id = listed.json()["items"][0]["id"]

    rev = auth_client.post(
        f"/api/self-register/campaigns/{cid}/codes/revoke",
        json={"code_ids": [target_id], "revoked": True},
    )
    assert rev.status_code == 200
    assert rev.json()["updated"] == 1

    exp_csv = auth_client.get(f"/api/self-register/campaigns/{cid}/codes/export?format=csv")
    assert exp_csv.status_code == 200
    assert "text/csv" in exp_csv.headers["content-type"]
    assert "TEAM2026" in exp_csv.text

    exp_txt = auth_client.get(f"/api/self-register/campaigns/{cid}/codes/export?format=txt")
    assert exp_txt.status_code == 200
    assert "TEAM2026" in exp_txt.text


def test_public_info_hides_sensitive_fields_and_checks_status(auth_client, create_sample_org):
    org = create_sample_org(name="Secret Org Name")
    camp = _make_campaign(auth_client, org["id"], slug="pub-check")

    pub = auth_client.get("/api/public/register/pub-check")
    assert pub.status_code == 200
    data = pub.json()
    assert data["available"] is True
    assert "org_id" not in data
    assert "org_name" not in data
    assert "sku_ids" not in data
    assert "Secret Org Name" not in pub.text

    # Disable campaign
    upd = auth_client.put(f"/api/self-register/campaigns/{camp['id']}", json={"enabled": False})
    assert upd.status_code == 200
    pub2 = auth_client.get("/api/public/register/pub-check")
    assert pub2.status_code == 200
    assert pub2.json()["available"] is False
    assert pub2.json()["status"] == "disabled"


def test_availability_anti_enumeration_rules_and_conflicts(auth_client, create_sample_org, monkeypatch):
    org = create_sample_org()
    camp = _make_campaign(auth_client, org["id"], slug="chk-slug")
    auth_client.post(
        f"/api/self-register/campaigns/{camp['id']}/codes/shared",
        json={"code": "VALIDCODE", "max_uses": 10},
    )
    state = _mock_graph_env(
        monkeypatch,
        active_upns=["taken@demo.example.com"],
        deleted_upns=["ghost@demo.example.com"],
        deleted_filter_400=True,
    )

    # Invalid code must NOT hit Graph
    bad = auth_client.post(
        "/api/public/register/chk-slug/check-availability",
        json={"code": "WRONGCODE", "prefix": "alice", "domain": "demo.example.com"},
    )
    assert bad.status_code == 400
    assert not state["calls"]

    # Reserved word blocked locally without hitting Graph
    resv = auth_client.post(
        "/api/public/register/chk-slug/check-availability",
        json={"code": "VALIDCODE", "prefix": "admin", "domain": "demo.example.com"},
    )
    assert resv.status_code == 200
    assert resv.json()["available"] is False
    assert "保留词" in resv.json()["reason"]
    assert not state["calls"]

    # Active user conflict
    taken = auth_client.post(
        "/api/public/register/chk-slug/check-availability",
        json={"code": "VALIDCODE", "prefix": "taken", "domain": "demo.example.com"},
    )
    assert taken.status_code == 200
    assert taken.json()["available"] is False

    # Deleted recycle-bin conflict (using fallback when $filter returns 400)
    ghost = auth_client.post(
        "/api/public/register/chk-slug/check-availability",
        json={"code": "VALIDCODE", "prefix": "ghost", "domain": "demo.example.com"},
    )
    assert ghost.status_code == 200
    assert ghost.json()["available"] is False
    assert "回收站" in ghost.json()["reason"]

    # Available
    ok = auth_client.post(
        "/api/public/register/chk-slug/check-availability",
        json={"code": "VALIDCODE", "prefix": "alice", "domain": "demo.example.com"},
    )
    assert ok.status_code == 200
    assert ok.json()["available"] is True
    assert ok.json()["upn"] == "alice@demo.example.com"


def test_submit_auto_password_and_user_defined_password(auth_client, create_sample_org, monkeypatch):
    org_global = create_sample_org(name="Global Org", cloud_env="global")
    camp1 = _make_campaign(auth_client, org_global["id"], slug="auto-pw", password_mode="auto_generate")
    auth_client.post(
        f"/api/self-register/campaigns/{camp1['id']}/codes/shared",
        json={"code": "AUTOCODE", "max_uses": 1},
    )
    _mock_graph_env(monkeypatch, sku_available=5)

    r1 = auth_client.post(
        "/api/public/register/auto-pw/submit",
        json={"code": "autocode", "prefix": "bob", "domain": "demo.example.com"},
    )
    assert r1.status_code == 200, r1.text
    d1 = r1.json()
    assert d1["user_principal_name"] == "bob@demo.example.com"
    assert d1["password"] and len(d1["password"]) >= 12
    assert d1["login_url"] == "https://portal.office.com"

    # Exhausted single-use code rejected
    r1_dup = auth_client.post(
        "/api/public/register/auto-pw/submit",
        json={"code": "autocode", "prefix": "bob2", "domain": "demo.example.com"},
    )
    assert r1_dup.status_code == 400

    # Ensure password is never stored in records or CSV export
    recs = auth_client.get("/api/self-register/records").json()
    assert recs["total"] == 1
    assert d1["password"] not in str(recs)
    exp = auth_client.get("/api/self-register/records/export")
    assert exp.status_code == 200
    assert d1["password"] not in exp.text
    assert "bob@demo.example.com" in exp.text

    # China cloud + user-defined password + required display name
    org_cn = create_sample_org(name="China Org", cloud_env="china")
    camp2 = _make_campaign(
        auth_client,
        org_cn["id"],
        slug="cn-custom",
        password_mode="user_defined",
        display_name_mode="required",
    )
    auth_client.post(
        f"/api/self-register/campaigns/{camp2['id']}/codes/shared",
        json={"code": "CNCODE", "max_uses": 5},
    )
    # Weak password rejected
    weak = auth_client.post(
        "/api/public/register/cn-custom/submit",
        json={
            "code": "CNCODE",
            "prefix": "chen",
            "domain": "demo.example.com",
            "display_name": "陈同学",
            "password": "weak",
        },
    )
    assert weak.status_code == 400

    # Missing display name rejected
    no_name = auth_client.post(
        "/api/public/register/cn-custom/submit",
        json={
            "code": "CNCODE",
            "prefix": "chen",
            "domain": "demo.example.com",
            "password": "Strong!Password99",
        },
    )
    assert no_name.status_code == 400

    ok_cn = auth_client.post(
        "/api/public/register/cn-custom/submit",
        json={
            "code": "CNCODE",
            "prefix": "chen",
            "domain": "demo.example.com",
            "display_name": "陈同学",
            "password": "Strong!Password99",
        },
    )
    assert ok_cn.status_code == 200, ok_cn.text
    assert ok_cn.json()["password"] is None
    assert ok_cn.json()["login_url"] == "https://portal.partner.microsoftonline.cn"


def test_license_quota_precheck_blocks_without_consuming_code(auth_client, create_sample_org, monkeypatch):
    org = create_sample_org()
    camp = _make_campaign(auth_client, org["id"], slug="no-quota")
    auth_client.post(
        f"/api/self-register/campaigns/{camp['id']}/codes/shared",
        json={"code": "QUOTACODE", "max_uses": 1},
    )
    state = _mock_graph_env(monkeypatch, sku_available=0)

    resp = auth_client.post(
        "/api/public/register/no-quota/submit",
        json={"code": "QUOTACODE", "prefix": "frank", "domain": "demo.example.com"},
    )
    assert resp.status_code == 409
    assert "余量不足" in resp.json()["detail"]
    # User must NOT be created
    assert not any(m == "POST" and p == "/users" for m, p, _, _ in state["calls"])
    # Code must NOT be consumed
    codes = auth_client.get(f"/api/self-register/campaigns/{camp['id']}/codes").json()["items"]
    assert codes[0]["used_count"] == 0


def test_license_failure_retains_account_and_allows_only_explicit_repair(auth_client, create_sample_org, monkeypatch):
    org = create_sample_org()
    camp = _make_campaign(auth_client, org["id"], slug="rollback-test")
    auth_client.post(
        f"/api/self-register/campaigns/{camp['id']}/codes/shared",
        json={"code": "ONECODE", "max_uses": 1},
    )
    # Fail on first assignLicense call (400 is non-retryable in assign_licenses_with_retry), succeed on retry
    state = _mock_graph_env(monkeypatch, sku_available=10, fail_assign_times=1)

    fail_resp = auth_client.post(
        "/api/public/register/rollback-test/submit",
        json={"code": "ONECODE", "prefix": "retryme", "domain": "demo.example.com"},
    )
    assert fail_resp.status_code == 409
    assert "已保留注册码" in fail_resp.json()["detail"]
    assert not any(item[0] == "DELETE" for item in state["calls"])
    codes = auth_client.get(f"/api/self-register/campaigns/{camp['id']}/codes").json()["items"]
    assert codes[0]["used_count"] == 1
    rec = auth_client.get("/api/self-register/records?status=review").json()["items"][0]
    assert rec["status"] == "partial"
    assert rec["object_id"] == "new-uid-123"
    path = f"/api/self-register/records/{rec['id']}/review"
    body = {"action": "repair", "confirmation": rec["user_principal_name"]}
    assert auth_client.post(path, json={"action": "repair"}).status_code == 400
    assert auth_client.delete(f"/api/self-register/campaigns/{camp['id']}").status_code == 409
    assert auth_client.post(f"/api/self-register/campaigns/{camp['id']}/codes/delete",
                            json={"code_ids": [codes[0]["id"]]}).status_code == 409
    old = graph_client.request

    async def directory(creds, method, url, **kwargs):
        if url == "/users/new-uid-123" and method == "GET":
            return {"id": "new-uid-123", "userPrincipalName": body["confirmation"], "assignedLicenses": []}
        return await old(creds, method, url, **kwargs)

    monkeypatch.setattr(graph_client, "request", directory)
    assert auth_client.post(path, json=body).json()["status"] == "success"
    assert auth_client.post(path, json=body).status_code == 409
    assert state["assign_attempts"] == 2
    assert sum(x[:2] == ("POST", "/users") for x in state["calls"]) == 1
    assert auth_client.get("/api/self-register/records?status=review").json()["total"] == 0
    assert "ONECODE" not in auth_client.get("/api/audit-logs").text


def test_turnstile_settings_and_verification(auth_client, create_sample_org, monkeypatch):
    # Initially unconfigured
    cfg = auth_client.get("/api/settings/turnstile").json()
    assert cfg["site_key"] == ""
    assert cfg["secret_configured"] is False

    # Save encrypted secret
    saved = auth_client.put(
        "/api/settings/turnstile",
        json={"site_key": "site-123", "secret_key": "super-turnstile-secret"},
    )
    assert saved.status_code == 200
    assert saved.json() == {"site_key": "site-123", "secret_configured": True}

    # Regular /api/settings must NOT leak turnstile secret
    sys_s = auth_client.get("/api/settings").json()
    assert "turnstile_secret_key_enc" not in sys_s
    assert "super-turnstile-secret" not in str(sys_s)

    org = create_sample_org()
    camp = _make_campaign(auth_client, org["id"], slug="ts-test", turnstile_enabled=True)
    auth_client.post(
        f"/api/self-register/campaigns/{camp['id']}/codes/shared",
        json={"code": "TSCODE", "max_uses": 5},
    )
    _mock_graph_env(monkeypatch, sku_available=5)

    # Missing token rejected
    miss = auth_client.post(
        "/api/public/register/ts-test/submit",
        json={"code": "TSCODE", "prefix": "tsuser", "domain": "demo.example.com"},
    )
    assert miss.status_code == 400
    assert "人机验证" in miss.json()["detail"]

    # Mock Turnstile verifier
    async def fake_verify(token, ip, secret):
        return token == "good-token" and secret == "super-turnstile-secret"

    monkeypatch.setattr(self_register_service, "verify_turnstile_token", fake_verify)

    bad = auth_client.post(
        "/api/public/register/ts-test/submit",
        json={"code": "TSCODE", "prefix": "tsuser", "domain": "demo.example.com", "turnstile_token": "bad"},
    )
    assert bad.status_code == 400

    ok = auth_client.post(
        "/api/public/register/ts-test/submit",
        json={"code": "TSCODE", "prefix": "tsuser", "domain": "demo.example.com", "turnstile_token": "good-token"},
    )
    assert ok.status_code == 200, ok.text


def test_public_rate_limiter_and_delete_campaign_preserves_records(auth_client, create_sample_org, monkeypatch):
    org = create_sample_org()
    camp = _make_campaign(auth_client, org["id"], slug="rl-test")
    auth_client.post(
        f"/api/self-register/campaigns/{camp['id']}/codes/shared",
        json={"code": "RLCODE", "max_uses": 5},
    )
    _mock_graph_env(monkeypatch, sku_available=5)

    ok = auth_client.post(
        "/api/public/register/rl-test/submit",
        json={"code": "RLCODE", "prefix": "kept", "domain": "demo.example.com"},
    )
    assert ok.status_code == 200

    # Delete campaign preserves registration record snapshot
    d = auth_client.delete(f"/api/self-register/campaigns/{camp['id']}")
    assert d.status_code == 200
    recs = auth_client.get("/api/self-register/records").json()
    assert recs["total"] == 1
    assert recs["items"][0]["campaign_name"] == "测试自助注册"

    # Rate limit triggers 429
    for _ in range(public_invalid_code_rate_limiter.max_attempts):
        public_invalid_code_rate_limiter.record_failure("testclient")
    limited = auth_client.post(
        "/api/public/register/nonexistent/check-availability",
        json={"code": "X", "prefix": "abc", "domain": "demo.example.com"},
    )
    assert limited.status_code == 429
    public_check_rate_limiter._failures.clear()


def test_proxy_address_group_and_assign_conflict_handling(auth_client, create_sample_org, monkeypatch):
    org = create_sample_org()
    camp = _make_campaign(auth_client, org["id"], slug="proxy-test")
    auth_client.post(
        f"/api/self-register/campaigns/{camp['id']}/codes/shared",
        json={"code": "PROXYCODE", "max_uses": 5},
    )
    _mock_graph_env(
        monkeypatch,
        active_nicks=["olduser"],
        group_nicks=["sales"],
        sku_available=5,
        fail_assign_times=1,
        fail_assign_msg="Another object with the same value for property proxyAddresses already exists.",
    )

    # Blocked by mailNickname / initial domain proxyAddresses
    r_nick = auth_client.post(
        "/api/public/register/proxy-test/check-availability",
        json={"code": "PROXYCODE", "prefix": "olduser", "domain": "demo.example.com"},
    )
    assert r_nick.status_code == 200
    assert r_nick.json()["available"] is False

    # Blocked by group mail/proxyAddresses
    r_grp = auth_client.post(
        "/api/public/register/proxy-test/check-availability",
        json={"code": "PROXYCODE", "prefix": "sales", "domain": "demo.example.com"},
    )
    assert r_grp.status_code == 200
    assert r_grp.json()["available"] is False
    assert "邮件组" in r_grp.json()["reason"]

    # A conflicting proxy address cannot justify destroying an existing account.
    r_sub = auth_client.post(
        "/api/public/register/proxy-test/submit",
        json={"code": "PROXYCODE", "prefix": "edgecase", "domain": "demo.example.com"},
    )
    assert r_sub.status_code == 409
    assert "已保留注册码" in r_sub.json()["detail"]
    codes = auth_client.get(f"/api/self-register/campaigns/{camp['id']}/codes").json()["items"]
    assert codes[0]["used_count"] == 1


def test_partial_time_update_warning_sku_deleted_hex_and_csv_sanitize(auth_client, create_sample_org, monkeypatch):
    from app.services.org_service import enrich_skus_with_alerts

    org = create_sample_org()
    camp = _make_campaign(
        auth_client,
        org["id"],
        slug="edge-reg",
        starts_at="2026-01-01T00:00:00Z",
        password_mode="user_defined",
    )

    # Partial update setting only expires_at must not crash with naive vs aware TypeError
    upd = auth_client.put(
        f"/api/self-register/campaigns/{camp['id']}",
        json={"expires_at": "2030-01-01T00:00:00Z"},
    )
    assert upd.status_code == 200, upd.text

    # Warning SKU with seats in warning bucket must show available > 0 and active sub beats deleted sub
    enriched = enrich_skus_with_alerts(
        raw_skus=[
            {
                "skuId": "sku-w",
                "skuPartNumber": "ENTERPRISEPACK",
                "capabilityStatus": "Warning",
                "prepaidUnits": {"enabled": 0, "warning": 10, "suspended": 0},
                "consumedUnits": 3,
            }
        ],
        subscriptions=[
            {"skuId": "sku-w", "status": "Deleted", "nextLifecycleDateTime": "2020-01-01T00:00:00Z"},
            {"skuId": "sku-w", "status": "Warning", "nextLifecycleDateTime": "2027-06-01T00:00:00Z"},
        ],
        sku_map={},
        alert_cfg={"low_threshold": 2, "low_percent": 10, "expiry_days": 30},
    )
    assert enriched[0]["available"] == 7
    assert enriched[0]["renewal_date"] == "2027-06-01T00:00:00Z"

    # 32-hex soft-deleted UPN fallback detection
    auth_client.post(
        f"/api/self-register/campaigns/{camp['id']}/codes/shared",
        json={"code": "EDGECODE", "max_uses": 5},
    )
    _mock_graph_env(
        monkeypatch,
        deleted_upns=["0123456789abcdef0123456789abcdefhexuser@demo.example.com"],
        deleted_filter_400=True,
        sku_available=5,
    )
    chk = auth_client.post(
        "/api/public/register/edge-reg/check-availability",
        json={"code": "EDGECODE", "prefix": "hexuser", "domain": "demo.example.com"},
    )
    assert chk.status_code == 200
    assert chk.json()["available"] is False

    # Leading/trailing spaces in user_defined password must be rejected instead of silently stripped
    bad_pw = auth_client.post(
        "/api/public/register/edge-reg/submit",
        json={
            "code": "EDGECODE",
            "prefix": "cleanuser",
            "domain": "demo.example.com",
            "password": "  Strong!Pass99  ",
        },
    )
    assert bad_pw.status_code == 400
    assert "空格" in bad_pw.json()["detail"]

    # CSV formula injection in display_name is neutralized on export
    ok = auth_client.post(
        "/api/public/register/edge-reg/submit",
        json={
            "code": "EDGECODE",
            "prefix": "cleanuser",
            "domain": "demo.example.com",
            "display_name": "=HYPERLINK(\"http://evil\")",
            "password": "Strong!Pass99",
        },
    )
    assert ok.status_code == 200, ok.text
    csv_exp = auth_client.get("/api/self-register/records/export")
    assert csv_exp.status_code == 200
    assert "'=HYPERLINK" in csv_exp.text


def test_interrupted_license_is_held_across_restart_and_reconciled_without_post(
    auth_client, create_sample_org, monkeypatch
):
    import asyncio
    from app.db.models import RegistrationHold, utcnow
    from app.services.registration_review import check_due, recover_holds

    org = create_sample_org()
    camp = _make_campaign(auth_client, org["id"], slug="uncertain")
    entry = f"/api/self-register/campaigns/{camp['id']}"
    auth_client.post(entry + "/codes/shared", json={"code": "RESERVE", "max_uses": 1})
    state = _mock_graph_env(monkeypatch)
    old = graph_client.request
    calls = []

    async def fault(creds, method, url, **kwargs):
        if url.endswith("assignLicense"):
            calls.append(url)
            raise GraphAPIError("unknown", error_code="WriteUncertain")
        if method == "GET" and url == "/users/new-uid-123":
            return {"id": "new-uid-123", "userPrincipalName": "member@demo.example.com",
                    "assignedLicenses": [{"skuId": "sku-e3"}]}
        return await old(creds, method, url, **kwargs)

    monkeypatch.setattr(graph_client, "request", fault)
    result = auth_client.post("/api/public/register/uncertain/submit",
                              json={"prefix": "member", "code": "RESERVE"})
    assert result.status_code == 409 and "已保留" in result.text
    assert not any(x[0] == "DELETE" for x in state["calls"])
    assert auth_client.get(entry).json()["used_count"] == 1
    assert auth_client.get(entry).json()["pending_count"] == 1
    rec = auth_client.get("/api/self-register/records?status=pending").json()["items"][0]
    path = f"/api/self-register/records/{rec['id']}/review"
    assert auth_client.post(path, json={"action": "repair", "confirmation": rec["user_principal_name"]}).status_code == 409
    with db_session() as db:
        hold = db.get(RegistrationHold, rec["id"])
        assert hold.object_id == "new-uid-123"
        hold.step = "licensing"
        hold.check_after = None
    recover_holds()
    with db_session() as db:
        hold = db.get(RegistrationHold, rec["id"])
        assert hold.step == "unknown" and hold.check_after is not None
        hold.check_after = utcnow()
    asyncio.run(check_due())
    assert len(calls) == 1
    assert auth_client.get(entry).json()["success_count"] == 1
    assert auth_client.get(entry).json()["used_count"] == 1
    assert auth_client.get("/api/self-register/records?status=review").json()["total"] == 0


def test_missing_user_does_not_mean_refund(auth_client, create_sample_org, monkeypatch):
    org = create_sample_org()
    camp = _make_campaign(auth_client, org["id"], slug="release")
    entry = f"/api/self-register/campaigns/{camp['id']}"
    auth_client.post(entry + "/codes/shared", json={"code": "REFUND", "max_uses": 2})
    _mock_graph_env(monkeypatch, fail_assign_times=1)
    assert auth_client.post("/api/public/register/release/submit",
                            json={"prefix": "member", "code": "REFUND"}).status_code == 409
    rec = auth_client.get("/api/self-register/records?status=partial").json()["items"][0]
    path = f"/api/self-register/records/{rec['id']}/review"
    body = {"action": "release", "confirmation": rec["user_principal_name"]}
    tombstone = {}

    async def directory(creds, method, url, **kwargs):
        assert method == "GET"
        return tombstone or None if "/deletedItems/" in url else None

    monkeypatch.setattr(graph_client, "request", directory)
    assert auth_client.post(path, json=body).status_code == 409
    assert auth_client.get(entry).json()["used_count"] == 1
    tombstone["id"] = "new-uid-123"
    assert auth_client.post(path, json=body).status_code == 200
    assert auth_client.post(path, json=body).status_code == 409
    assert auth_client.get(entry).json()["used_count"] == 0
    assert auth_client.get(entry + "/codes").json()["items"][0]["used_count"] == 0


def test_publication_checks_current_configuration(auth_client, create_sample_org, monkeypatch):
    org_id = create_sample_org()["id"]
    camp = _make_campaign(auth_client, org_id, enabled=False)
    endpoint = f"/api/self-register/campaigns/{camp['id']}"
    for change, reason in [
        ({"allowed_domains": ["fake.example.com"], "default_domain": "fake.example.com"}, "验证"),
        ({"sku_ids": ["sku-removed"]}, "许可"),
        ({"turnstile_enabled": True}, "Turnstile"),
    ]:
        response = auth_client.put(endpoint, json={**change, "enabled": True})
        assert response.status_code == 400 and reason in response.text
        assert not auth_client.get(endpoint).json()["enabled"]
    _mock_graph_env(monkeypatch, sku_available=0)
    response = auth_client.put(endpoint, json={"enabled": True})
    assert response.status_code == 400 and "余量不足" in response.text
    _mock_graph_env(monkeypatch, sku_available=1)
    assert auth_client.put(endpoint, json={"enabled": True}).json()["enabled"]


def test_code_confirmations_reject_stale_lists(auth_client, create_sample_org):
    camp = _make_campaign(auth_client, create_sample_org()["id"])
    root = f"/api/self-register/campaigns/{camp['id']}/codes"
    code = auth_client.post(root + "/shared", json={"code": "test-2356"}).json()
    body = {"code_ids": [code["id"]], "versions": {code["id"]: code["version"]}}
    assert auth_client.post(root + "/revoke", json=body).json()["updated"] == 1
    assert auth_client.post(root + "/delete", json=body).status_code == 409
    row = auth_client.get(root).json()["items"][0]
    assert row["is_revoked"] and row["version"] != code["version"]
    body["versions"][row["id"]] = row["version"]
    assert auth_client.post(root + "/delete", json=body).json()["deleted"] == 1
    auth_client.post(root + "/shared", json={"code": "test-2357"})
    assert auth_client.post(root + "/delete", json=body).status_code == 409
    assert auth_client.get(root).json()["total"] == 1


def test_stale_tab_cannot_replace_campaign(auth_client, create_sample_org):
    campaign = _make_campaign(auth_client, create_sample_org()["id"])
    path = f"/api/self-register/campaigns/{campaign['id']}"
    version = campaign["updated_at"]
    valid = auth_client.put(path, json={"enabled": False, "expected_updated_at": version})
    assert valid.status_code == 200
    stale = auth_client.put(path, json={"enabled": True, "expected_updated_at": version})
    assert stale.status_code == 409
    assert not auth_client.get(path).json()["enabled"]


@pytest.mark.asyncio
async def test_concurrent_availability_shared_only_while_in_flight(auth_client, create_sample_org, monkeypatch):
    import asyncio

    campaign = _make_campaign(auth_client, create_sample_org()["id"])
    auth_client.post(f"/api/self-register/campaigns/{campaign['id']}/codes/shared",
                     json={"code": "SHAREDTEST", "max_uses": 20}).raise_for_status()
    calls = []

    async def lookup(creds, org_id, upn, **kwargs):
        calls.append(upn)
        await asyncio.sleep(0.01)
        return False, None

    monkeypatch.setattr(self_register_service, "_check_upn_exists_in_graph", lookup)

    async def check():
        return await self_register_service.check_prefix_availability(
            campaign["slug"], "SHAREDTEST", "sample", "demo.example.com", "127.0.0.1",
        )

    results = await asyncio.gather(*(check() for _ in range(8)))
    assert all(r["available"] for r in results) and len(calls) == 1
    assert (await check())["available"] and len(calls) == 2


def test_code_quota_reuse_respects_campaign_cap_and_lists_all_used_upns(auth_client, create_sample_org, monkeypatch):
    from app.db.models import RegistrationRecord

    org = create_sample_org()
    camp = _make_campaign(auth_client, org["id"], slug="reuse-cap", max_registrations=15)
    root = f"/api/self-register/campaigns/{camp['id']}/codes"
    _mock_graph_env(monkeypatch, sku_available=30)

    created = auth_client.post(root + "/shared", json={"code": "SHARED15", "max_uses": 10}).json()
    assert created["max_uses"] == 10

    # Duplicate shared code creation gives friendly reuse guidance
    dup = auth_client.post(root + "/shared", json={"code": "shared15", "max_uses": 2})
    assert dup.status_code == 400 and "新增额度" in dup.json()["detail"]

    # Exceeding campaign total on new shared code is rejected
    over = auth_client.post(root + "/shared", json={"code": "OTHER", "max_uses": 16})
    assert over.status_code == 400 and "入口总额度" in over.json()["detail"]
    unlim = auth_client.post(root + "/shared", json={"code": "UNLIM", "max_uses": None})
    assert unlim.status_code == 400 and "不限次数" in unlim.json()["detail"]

    # Consume all 10 uses on SHARED15 and verify status becomes exhausted
    for i in range(10):
        res = auth_client.post(
            "/api/public/register/reuse-cap/submit",
            json={"code": "SHARED15", "prefix": f"user{i:02d}", "domain": "demo.example.com"},
        )
        assert res.status_code == 200, res.text

    item = auth_client.get(root).json()["items"][0]
    assert item["status"] == "exhausted" and item["used_count"] == 10 and item["max_uses"] == 10

    # Trying to add 6 (would be 16 > campaign max 15) is blocked
    bad_add = auth_client.patch(f"{root}/{created['id']}", json={"add_uses": 6, "version": item["version"]})
    assert bad_add.status_code == 400 and "超出入口总额度" in bad_add.json()["detail"]
    bad_unlim = auth_client.patch(f"{root}/{created['id']}", json={"clear_max_uses": True})
    assert bad_unlim.status_code == 400 and "不限次数" in bad_unlim.json()["detail"]
    bad_low = auth_client.patch(f"{root}/{created['id']}", json={"max_uses": 9})
    assert bad_low.status_code == 400 and "已使用次数" in bad_low.json()["detail"]

    # Adding 5 fits exactly within campaign max 15 and re-activates the code
    ok_add = auth_client.patch(
        f"{root}/{created['id']}",
        json={"add_uses": 5, "batch_note": "追加5个名额", "version": item["version"]},
    )
    assert ok_add.status_code == 200, ok_add.text
    updated = ok_add.json()
    assert updated["max_uses"] == 15 and updated["status"] == "active" and updated["batch_note"] == "追加5个名额"

    # Consume remaining 5 uses and confirm all 15 UPNs are returned (no 10-item truncation)
    from app.core.security import public_submit_rate_limiter
    public_submit_rate_limiter.reset("testclient")
    public_check_rate_limiter.reset("testclient")
    for i in range(10, 15):
        res = auth_client.post(
            "/api/public/register/reuse-cap/submit",
            json={"code": "SHARED15", "prefix": f"user{i:02d}", "domain": "demo.example.com"},
        )
        assert res.status_code == 200, res.text

    final_item = auth_client.get(root).json()["items"][0]
    assert final_item["status"] == "exhausted" and final_item["used_count"] == 15
    assert len(final_item["used_upns"]) == 15

    # Now campaign remaining is 0, so adding even 1 is blocked
    full_add = auth_client.patch(f"{root}/{created['id']}", json={"add_uses": 1})
    assert full_add.status_code == 400 and "超出入口总额度" in full_add.json()["detail"]

    # Confirm 15 success records exist in DB linked to this code
    with db_session() as db:
        cnt = db.query(RegistrationRecord).filter_by(code_id=created["id"], status="success").count()
        assert cnt == 15
