from datetime import datetime, timedelta, timezone

from app.services.graph_client import graph_client


def test_users_crud_roles_sessions_and_recycle_bin(auth_client, create_sample_org, monkeypatch):
    org = create_sample_org()
    recorded = []

    async def fake_request(creds, method, endpoint, params=None, json_body=None, extra_headers=None, allow_404=False):
        recorded.append((method, endpoint, json_body))
        if method == "GET" and endpoint == "/organization":
            return {"value": [{"countryLetterCode": "CN"}]}
        if method == "GET" and endpoint == "/users":
            return {
                "value": [
                    {
                        "id": "u1",
                        "displayName": "Alice Zhang",
                        "givenName": "Alice",
                        "surname": "Zhang",
                        "userPrincipalName": "alice@contoso.com",
                        "accountEnabled": True,
                        "assignedLicenses": [{"skuId": "sku-e3"}],
                    }
                ],
                "@odata.count": 1,
            }
        if method == "GET" and endpoint == "/users/u1":
            return {
                "id": "u1",
                "displayName": "Alice Zhang",
                "givenName": "Alice",
                "surname": "Zhang",
                "userPrincipalName": "alice@contoso.com",
                "accountEnabled": True,
                "usageLocation": "",
                "assignedLicenses": [{"skuId":"sku-e3"}],
                "licenseAssignmentStates": [{"skuId": "sku-e3", "assignedByGroup": None}],
            }
        if method == "POST" and endpoint == "/users":
            return {"id": "u-new", "userPrincipalName": json_body["userPrincipalName"]}
        if method == "POST" and endpoint == "/users/u1/revokeSignInSessions":
            return {"value": True}
        if method == "POST" and endpoint == "/directory/deletedItems/del-1/restore":
            return {"id": "del-1"}
        return {}

    async def fake_get_all_pages(creds, endpoint, params=None, extra_headers=None, max_pages=200):
        if endpoint == "/domains":
            return [{"id":"contoso.com","isVerified":True}]
        if endpoint == "/roleManagement/directory/roleDefinitions":
            return [
                {"id": "role-ga", "displayName": "Global Administrator", "isBuiltIn": True, "isEnabled": True},
                {"id": "role-hd", "displayName": "Helpdesk Administrator", "isBuiltIn": True, "isEnabled": True},
            ]
        if endpoint == "/roleManagement/directory/roleAssignments":
            return [
                {
                    "id": "assign-1",
                    "principalId": "u1",
                    "principal":{"@odata.type":"#microsoft.graph.user"},
                    "roleDefinitionId": "role-hd",
                    "roleDefinition": {"id": "role-hd", "displayName": "Helpdesk Administrator"},
                }
            ]
        if endpoint == "/subscribedSkus":
            return [{"skuId": "sku-e3", "skuPartNumber": "SPE_E3"}]
        if endpoint == "/users/u1/licenseDetails":
            return [{"skuId": "sku-e3", "skuPartNumber": "SPE_E3"}]
        if endpoint == "/directory/deletedItems/microsoft.graph.user":
            return [
                {
                    "id": "del-1",
                    "displayName": "Former User",
                    "userPrincipalName": "former@contoso.com",
                    "deletedDateTime": (datetime.now(timezone.utc) - timedelta(days=5)).isoformat(),
                }
            ]
        return []

    monkeypatch.setattr(graph_client, "request", fake_request)
    monkeypatch.setattr(graph_client, "get_all_pages", fake_get_all_pages)

    # List users
    lst = auth_client.get(f"/api/orgs/{org['id']}/users")
    assert lst.status_code == 200
    assert lst.json()["items"][0]["roles"][0]["display_name"] == "Helpdesk Administrator"

    # Dynamic roles endpoint
    roles = auth_client.get(f"/api/orgs/{org['id']}/roles")
    assert roles.status_code == 200
    assert len(roles.json()) == 2

    # Create user with auto country code, multi-SKU, and role
    crt = auth_client.post(
        f"/api/orgs/{org['id']}/users",
        json={
            "display_name": "Bob Li",
            "given_name": "Bob",
            "surname": "Li",
            "local_part": "bob.li",
            "domain": "contoso.com",
            "sku_ids": ["sku-e3", "sku-f3"],
            "role_definition_ids": ["role-hd"],
        },
    )
    assert crt.status_code == 200
    assert crt.json()["usage_location"] == "CN"
    assert crt.json()["id"] == "u-new"

    # Revoke sessions
    rev = auth_client.post(f"/api/orgs/{org['id']}/users/u1/revoke-sessions")
    assert rev.status_code == 200
    assert any(ep == "/users/u1/revokeSignInSessions" for _, ep, _ in recorded)

    # Update licenses (removes sku-e3, adds sku-e5; ensures usageLocation patched)
    lic_upd = auth_client.put(
        f"/api/orgs/{org['id']}/users/u1/licenses",
        json={"target_sku_ids": ["sku-e5"], "original_sku_ids": ["sku-e3"]},
    )
    assert lic_upd.status_code == 200
    assert lic_upd.json()["added"] == ["sku-e5"]
    assert lic_upd.json()["removed"] == ["sku-e3"]

    # Never revoke a privileged user's assignments as a side effect of deletion.
    d = auth_client.delete(f"/api/orgs/{org['id']}/users/u1")
    assert d.status_code == 400
    assert not any(m == "DELETE" for m, _, _ in recorded)
    assert auth_client.delete(f"/api/orgs/{org['id']}/users/u2").status_code == 200
    assert any(m == "DELETE" and ep == "/users/u2" for m,ep,_ in recorded)

    # Recycle bin list, restore, and permanent delete
    rb = auth_client.get(f"/api/orgs/{org['id']}/deleted-users")
    assert rb.status_code == 200
    assert rb.json()[0]["days_remaining"] in (24, 25)

    res = auth_client.post(f"/api/orgs/{org['id']}/deleted-users/del-1/restore")
    assert res.status_code == 200

    purge = auth_client.delete(f"/api/orgs/{org['id']}/deleted-users/del-1")
    assert purge.status_code == 200

    # Export Excel
    exp = auth_client.get(f"/api/orgs/{org['id']}/users/export?fmt=xlsx")
    assert exp.status_code == 200
    assert len(exp.content) > 100

    # Empty selected export returns 400
    empty_sel = auth_client.get(f"/api/orgs/{org['id']}/users/export?fmt=csv&scope=selected&ids=")
    assert empty_sel.status_code == 400


def test_create_user_and_license_retries_and_role_fast_fail(auth_client, create_sample_org, monkeypatch):
    import asyncio
    from app.services import user_service
    from app.services.graph_client import GraphAPIError, GraphCredentials

    monkeypatch.setattr(user_service, "_LICENSE_RETRY_DELAYS", (0.0, 0.0, 0.0))
    org = create_sample_org()
    create_assign_calls = []
    update_assign_calls = []
    role_calls = []

    async def fake_request(creds, method, endpoint, params=None, json_body=None, extra_headers=None, allow_404=False):
        if method == "GET" and endpoint == "/organization":
            return {"value": [{"countryLetterCode": "US"}]}
        if method == "POST" and endpoint == "/users":
            assert json_body["mailNickname"] == "a!b'c".replace("!", "").replace("'", "")
            return {"id": "u-new-retry", "userPrincipalName": json_body["userPrincipalName"]}
        if method == "POST" and endpoint == "/users/u-new-retry/assignLicense":
            create_assign_calls.append(endpoint)
            if len(create_assign_calls) < 3:
                raise GraphAPIError("Resource 'u-new-retry' does not exist", status_code=404, error_code="Request_ResourceNotFound")
            return {}
        if method == "GET" and endpoint == "/users/u-loc":
            return {"id": "u-loc", "usageLocation": ""}
        if method == "PATCH" and endpoint == "/users/u-loc":
            return {}
        if method == "POST" and endpoint == "/users/u-loc/assignLicense":
            update_assign_calls.append(endpoint)
            if len(update_assign_calls) == 1:
                raise GraphAPIError("User without a usage location", status_code=400, error_code="Request_BadRequest")
            return {}
        if method == "POST" and endpoint == "/roleManagement/directory/roleAssignments":
            role_calls.append(json_body["roleDefinitionId"])
            raise GraphAPIError("Forbidden", status_code=403, error_code="Authorization_RequestDenied")
        return {}

    async def fake_pages(creds, endpoint, *args, **kwargs):
        if endpoint == "/domains":
            return [{"id": "contoso.com", "isVerified": True}]
        return []

    monkeypatch.setattr(graph_client, "request", fake_request)
    monkeypatch.setattr(graph_client, "get_all_pages", fake_pages)

    crt = auth_client.post(
        f"/api/orgs/{org['id']}/users",
        json={
            "display_name": "Special User",
            "local_part": ".a!b'c.",
            "domain": "contoso.com",
            "sku_ids": ["sku-e3"],
        },
    )
    assert crt.status_code == 200
    assert crt.json()["warnings"] == []
    assert len(create_assign_calls) == 3

    lic = auth_client.put(
        f"/api/orgs/{org['id']}/users/u-loc/licenses",
        json={"add_sku_ids": ["sku-e3"]},
    )
    assert lic.status_code == 200
    assert len(update_assign_calls) == 2

    creds = GraphCredentials(org["id"], "global", "t", "c", "s")
    errs = asyncio.run(user_service.assign_roles_with_retry(creds, "u1", ["role-ga"], attempts=4))
    assert len(errs) == 1
    assert len(role_calls) == 1


def test_quick_batch_and_recycle_batch_use_graph_batch(auth_client, create_sample_org, monkeypatch):
    org = create_sample_org()
    batch_payloads = []

    async def fake_batch(creds, specs, chunk_size=20, max_concurrency=3, retry_404_attempts=0):
        batch_payloads.append([(s["method"], s["url"]) for s in specs])
        return {
            str(s["id"]): (
                (404, {"error": {"message": "missing"}}) if s["url"].endswith("u-miss") else (204, {})
            )
            for s in specs
        }

    async def fake_pages(creds, endpoint, *args, **kwargs):
        return []

    monkeypatch.setattr(graph_client, "batch_request", fake_batch)
    monkeypatch.setattr(graph_client, "get_all_pages", fake_pages)

    # Delete batch
    r_del = auth_client.post(
        f"/api/orgs/{org['id']}/users/quick-batch",
        json={"user_ids": ["u1", "u-miss"], "action": "delete"},
    )
    assert r_del.status_code == 200
    assert r_del.json()["success"] == 1 and r_del.json()["fail"] == 1

    # Disable + revoke only runs revoke for succeeded IDs
    r_dis = auth_client.post(
        f"/api/orgs/{org['id']}/users/quick-batch",
        json={"user_ids": ["u1", "u-miss"], "action": "disable", "revoke_sessions": True},
    )
    assert r_dis.status_code == 200
    assert r_dis.json()["success"] == 1 and r_dis.json()["fail"] == 1
    assert batch_payloads[-1] == [("POST", "/users/u1/revokeSignInSessions")]

    # Recycle bin permanent_delete batch
    r_rb = auth_client.post(
        f"/api/orgs/{org['id']}/deleted-users/batch",
        json={"user_ids": ["d1", "u-miss"], "action": "permanent_delete"},
    )
    assert r_rb.status_code == 200
    assert r_rb.json()["success"] == 1 and r_rb.json()["fail"] == 1


def test_invalidate_org_user_cache_preserves_static_meta():
    from app.services.cache import invalidate_org_user_cache, org_cache

    oid = "org-cache-test"
    org_cache.set(f"{oid}:domains", {"domains": []}, 120)
    org_cache.set(f"{oid}:sku_names", {"s1": "E3"}, 120)
    org_cache.set(f"{oid}:role_defs", [{"id": "r1"}], 120)
    org_cache.set(f"{oid}:users_page:1", {"items": []}, 120)
    org_cache.set(f"{oid}:deleted_users", [], 120)
    org_cache.set(f"{oid}:summary", {}, 120)

    invalidate_org_user_cache(oid)
    assert org_cache.get(f"{oid}:domains") is not None
    assert org_cache.get(f"{oid}:sku_names") is not None
    assert org_cache.get(f"{oid}:role_defs") is not None
    assert org_cache.get(f"{oid}:users_page:1") is None
    assert org_cache.get(f"{oid}:deleted_users") is None
    assert org_cache.get(f"{oid}:summary") is None


def test_quick_batch_licenses_use_graph_batch_and_handle_missing_location(auth_client, create_sample_org, monkeypatch):
    from app.services import user_service

    monkeypatch.setattr(user_service, "_LICENSE_RETRY_DELAYS", (0.0, 0.0))
    org = create_sample_org()
    batch_calls = []
    req_calls = []

    async def fake_batch(creds, specs, chunk_size=20, max_concurrency=3, retry_404_attempts=0):
        batch_calls.append([(s["method"], s["url"], s.get("body")) for s in specs])
        if specs[0]["url"].endswith("/assignLicense"):
            out = {}
            for s in specs:
                if s["url"].startswith("/users/u-noloc/"):
                    out[str(s["id"])] = (
                        400,
                        {"error": {"code": "Request_BadRequest", "message": "User without a usage location"}},
                    )
                else:
                    out[str(s["id"])] = (200, {})
            return out
        # PATCH usageLocation batch
        return {str(s["id"]): (204, {}) for s in specs}

    async def fake_request(creds, method, endpoint, params=None, json_body=None, **kwargs):
        req_calls.append((method, endpoint))
        if method == "GET" and endpoint == "/organization":
            return {"value": [{"countryLetterCode": "CN"}]}
        if method == "GET" and endpoint == "/users":
            assert "licenseAssignmentStates" in params["$select"]
            return {"value": [{"id": uid, "assignedLicenses": [{"skuId": "sku-e3"}],
                               "licenseAssignmentStates": [{"skuId": "sku-e3", "assignedByGroup": None}]}
                              for uid in ("u1", "u2")]}
        if method == "POST" and endpoint == "/users/u-noloc/assignLicense":
            return {}
        return {}

    monkeypatch.setattr(graph_client, "batch_request", fake_batch)
    monkeypatch.setattr(graph_client, "request", fake_request)

    # remove_licenses uses single /$batch call
    r_rem = auth_client.post(
        f"/api/orgs/{org['id']}/users/quick-batch",
        json={"user_ids": ["u1", "u2"], "action": "remove_licenses", "sku_ids": ["sku-e3"]},
    )
    assert r_rem.status_code == 200
    assert r_rem.json()["success"] == 2 and r_rem.json()["fail"] == 0
    assert len(batch_calls) == 1
    assert len(batch_calls[0]) == 2
    assert batch_calls[0][0][2]["removeLicenses"] == ["sku-e3"]

    # assign_licenses: optimistic /$batch -> batch PATCH only u-noloc -> retry assignLicense for u-noloc
    batch_calls.clear()
    req_calls.clear()
    r_add = auth_client.post(
        f"/api/orgs/{org['id']}/users/quick-batch",
        json={"user_ids": ["u1", "u-noloc"], "action": "assign_licenses", "sku_ids": ["sku-e3"]},
    )
    assert r_add.status_code == 200
    assert r_add.json()["success"] == 2 and r_add.json()["fail"] == 0
    assert len(batch_calls) == 2
    assert batch_calls[1] == [("PATCH", "/users/u-noloc", {"usageLocation": "CN"})]
    assert ("POST", "/users/u-noloc/assignLicense") in req_calls
    assert ("GET", "/users/u1") not in req_calls


def test_single_user_reset_password_strips_and_audits(auth_client, create_sample_org, monkeypatch):
    org = create_sample_org()
    sent_bodies = []

    async def fake_request(creds, method, endpoint, params=None, json_body=None, extra_headers=None):
        if method == "PATCH" and endpoint == "/users/u-pw":
            sent_bodies.append(json_body)
            return {}
        return {}

    monkeypatch.setattr(graph_client, "request", fake_request)

    # 7 non-space chars + surrounding spaces must fail complexity after strip
    too_short = auth_client.patch(
        f"/api/orgs/{org['id']}/users/u-pw",
        json={"new_password": "  Aa1!bcd  ", "force_change_password": True, "target_upn": "alice@contoso.com"},
    )
    assert too_short.status_code == 400
    assert not sent_bodies

    # Valid password with surrounding spaces is stripped consistently and audited clearly
    ok = auth_client.patch(
        f"/api/orgs/{org['id']}/users/u-pw",
        json={"new_password": "  Valid!Pass123  ", "force_change_password": True, "target_upn": "alice@contoso.com"},
    )
    assert ok.status_code == 200
    assert sent_bodies == [
        {"passwordProfile": {"forceChangePasswordNextSignIn": True, "password": "Valid!Pass123"}}
    ]

    logs = auth_client.get("/api/audit-logs?category=user").json()["items"]
    assert logs[0]["action"] == "重置用户密码"
    assert logs[0]["target"] == "alice@contoso.com"


def test_admin_group_upn_protection_encoding_and_clear_names(auth_client, create_sample_org, monkeypatch):
    org = create_sample_org()
    seen_urls = []
    seen_patches = []

    async def fake_pages(creds, endpoint, *args, **kwargs):
        if endpoint == "/directoryRoles":
            return []
        if endpoint == "/roleManagement/directory/roleAssignments":
            return [
                {
                    "principalId": "grp-1",
                    "principal": {"@odata.type": "#microsoft.graph.group"},
                }
            ]
        if endpoint.startswith("/groups/grp-1/transitiveMembers"):
            return [{"id": "adm-uid", "userPrincipalName": "pagadmin@contoso.com"}]
        return []

    async def fake_request(creds, method, endpoint, params=None, json_body=None, extra_headers=None):
        seen_urls.append((method, endpoint))
        if method == "PATCH":
            seen_patches.append(json_body)
        return {}

    monkeypatch.setattr(graph_client, "get_all_pages", fake_pages)
    monkeypatch.setattr(graph_client, "request", fake_request)

    # Deleting PAG-assigned admin by UPN must be blocked
    blocked = auth_client.post(
        f"/api/orgs/{org['id']}/users/quick-batch",
        json={"action": "delete", "user_ids": ["pagadmin@contoso.com"]},
    )
    assert blocked.status_code == 409

    # Path traversal in quick-batch user_ids must be rejected
    trav = auth_client.post(
        f"/api/orgs/{org['id']}/users/quick-batch",
        json={"action": "enable", "user_ids": ["../organization"]},
    )
    assert trav.status_code == 400

    # #EXT# guest UPN must be URL-encoded
    async def fake_batch(creds, specs, chunk_size=20, max_concurrency=3, retry_404_attempts=0):
        seen_urls.extend((s["method"], s["url"]) for s in specs)
        return {str(s["id"]): (204, {}) for s in specs}

    monkeypatch.setattr(graph_client, "batch_request", fake_batch)
    guest = auth_client.post(
        f"/api/orgs/{org['id']}/users/quick-batch",
        json={"action": "enable", "user_ids": ["a_b.com#EXT#@contoso.onmicrosoft.com"]},
    )
    assert guest.status_code == 200
    assert ("PATCH", "/users/a_b.com%23EXT%23@contoso.onmicrosoft.com") in seen_urls

    # Clearing given_name/surname sends None instead of ""
    clr = auth_client.patch(
        f"/api/orgs/{org['id']}/users/u-1",
        json={"given_name": "", "surname": "  "},
    )
    assert clr.status_code == 200
    assert seen_patches[-1] == {"givenName": None, "surname": None}





def test_verify_changed_users_is_bounded_and_does_not_read_metadata(auth_client, create_sample_org, monkeypatch):
    from app.services.graph_client import graph_client
    org = create_sample_org()
    url = f"/api/orgs/{org['id']}/users/verify"
    calls = []

    async def directory(creds, method, path, params):
        assert method == "GET" and path == "/users"
        calls.append(params["$filter"])
        assert params["$top"] <= 15
        return {"value": [{"id": "u1", "userPrincipalName": "u1@demo.test",
                           "accountEnabled": False, "assignedLicenses": []}]} if len(calls) == 1 else {"value": []}

    monkeypatch.setattr(graph_client, "request", directory)
    ids = ",".join(f"u{i}" for i in range(20))
    assert auth_client.get(url, params={"ids": ids + ",u20"}).status_code == 400
    assert auth_client.get(url, params={"ids": "u1,bad/id"}).status_code == 400
    rows = auth_client.get(url, params={"ids": ids}).json()
    assert len(calls) == 2 and len(rows) == 1 and rows[0]["account_enabled"] is False
    assert rows[0]["roles_unknown"]

    async def incomplete(*args, **kwargs):
        return {"value": [{"id": "u1"}]}

    monkeypatch.setattr(graph_client, "request", incomplete)
    assert auth_client.get(url, params={"ids": "u1"}).status_code == 502
