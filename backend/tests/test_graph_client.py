import asyncio
import json

import httpx
import pytest

from app.services.graph_client import (
    GraphAPIError,
    GraphClient,
    GraphCredentials,
    normalize_error_message,
)


def _creds(cloud_env: str = "global", org_id: str = "org-1") -> GraphCredentials:
    return GraphCredentials(
        org_id=org_id,
        cloud_env=cloud_env,
        tenant_id="11111111-1111-1111-1111-111111111111",
        client_id="22222222-2222-2222-2222-222222222222",
        client_secret="secret",
    )


def test_error_normalization():
    raw1 = "Token acquisition failed Trace ID: 11111111-2222-3333-4444-555555555555 Timestamp: 2026-12-28T01:02:03Z"
    raw2 = "Token acquisition failed Trace ID: aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee Timestamp: 2026-12-28T09:08:07Z"
    assert normalize_error_message(raw1) == normalize_error_message(raw2)
    assert "11111111" not in normalize_error_message(raw1)

    raw_json = 'Insufficient privileges {"error":{"code":"Authorization_RequestDenied"}}'
    assert normalize_error_message(raw_json) == "Insufficient privileges"


@pytest.mark.asyncio
async def test_dual_cloud_routing_and_token_cache():
    calls = []

    def handler(request: httpx.Request) -> httpx.Response:
        calls.append((request.method, str(request.url)))
        if "oauth2/v2.0/token" in str(request.url):
            return httpx.Response(200, json={"access_token": "tok-" + request.url.host, "expires_in": 3600})
        return httpx.Response(200, json={"value": [{"id": "ok"}]})

    gc = GraphClient(max_retries=2)
    gc._http = httpx.AsyncClient(transport=httpx.MockTransport(handler))

    # Global cloud concurrent calls share single token request
    g_creds = _creds("global", "g1")
    await asyncio.gather(
        gc.request(g_creds, "GET", "/users"),
        gc.request(g_creds, "GET", "/subscribedSkus"),
        gc.request(g_creds, "GET", "/domains"),
    )
    g_token_calls = [u for _, u in calls if "login.microsoftonline.com" in u]
    assert len(g_token_calls) == 1
    assert any("graph.microsoft.com/v1.0/users" in u for _, u in calls)

    # China (21Vianet) cloud routes to chinacloudapi.cn endpoints
    c_creds = _creds("china", "c1")
    await gc.request(c_creds, "GET", "/domains")
    assert any("login.chinacloudapi.cn" in u for _, u in calls)
    assert any("microsoftgraph.chinacloudapi.cn/v1.0/domains" in u for _, u in calls)

    await gc.close()


@pytest.mark.asyncio
async def test_429_retry_and_401_refresh():
    state = {"token_seq": 0, "sku_attempts": 0, "user_attempts": 0}

    def handler(request: httpx.Request) -> httpx.Response:
        url = str(request.url)
        if "oauth2/v2.0/token" in url:
            state["token_seq"] += 1
            return httpx.Response(200, json={"access_token": f"tok-{state['token_seq']}", "expires_in": 3600})
        if url.endswith("/subscribedSkus"):
            state["sku_attempts"] += 1
            if state["sku_attempts"] == 1:
                return httpx.Response(429, headers={"Retry-After": "0.05"}, json={"error": {"message": "throttled"}})
            return httpx.Response(200, json={"value": []})
        if url.endswith("/users"):
            state["user_attempts"] += 1
            if state["user_attempts"] == 1:
                return httpx.Response(401, json={"error": {"message": "expired"}})
            return httpx.Response(200, json={"value": [{"id": "u1"}]})
        return httpx.Response(404)

    gc = GraphClient(max_retries=3)
    gc._http = httpx.AsyncClient(transport=httpx.MockTransport(handler))
    creds = _creds()

    await gc.request(creds, "GET", "/subscribedSkus")
    assert state["sku_attempts"] == 2

    res = await gc.request(creds, "GET", "/users")
    assert state["user_attempts"] == 2
    assert state["token_seq"] == 2
    assert res["value"][0]["id"] == "u1"

    await gc.close()


@pytest.mark.asyncio
async def test_full_pagination():
    def handler(request: httpx.Request) -> httpx.Response:
        url = str(request.url)
        if "oauth2/v2.0/token" in url:
            return httpx.Response(200, json={"access_token": "tok", "expires_in": 3600})
        if "page=2" in url:
            return httpx.Response(200, json={"value": [{"id": "3"}]})
        return httpx.Response(
            200,
            json={
                "value": [{"id": "1"}, {"id": "2"}],
                "@odata.nextLink": "https://graph.microsoft.com/v1.0/users?page=2",
            },
        )

    gc = GraphClient()
    gc._http = httpx.AsyncClient(transport=httpx.MockTransport(handler))
    items = await gc.get_all_pages(_creds(), "/users")
    assert [i["id"] for i in items] == ["1", "2", "3"]
    await gc.close()


@pytest.mark.asyncio
async def test_batch_request_chunking_retry_and_partial_failure():
    batch_calls = []
    seen_retry_id = {"count": 0}

    def handler(request: httpx.Request) -> httpx.Response:
        url = str(request.url)
        if "oauth2/v2.0/token" in url:
            return httpx.Response(200, json={"access_token": "tok", "expires_in": 3600})
        if url.endswith("/$batch"):
            payload = json.loads(request.content.decode())
            reqs = payload["requests"]
            batch_calls.append(len(reqs))
            responses = []
            for r in reqs:
                rid = r["id"]
                if rid == "3" and seen_retry_id["count"] == 0:
                    seen_retry_id["count"] += 1
                    responses.append({"id": rid, "status": 429, "headers": {"Retry-After": "0.05"}, "body": {"error": {"message": "throttled"}}})
                elif rid == "5":
                    responses.append({"id": rid, "status": 404, "body": {"error": {"message": "Not found"}}})
                else:
                    responses.append({"id": rid, "status": 204, "body": {}})
            return httpx.Response(200, json={"responses": responses})
        return httpx.Response(404)

    gc = GraphClient(max_retries=2)
    gc._http = httpx.AsyncClient(transport=httpx.MockTransport(handler))
    specs = [{"id": str(i), "method": "DELETE", "url": f"/users/u{i}"} for i in range(25)]
    res = await gc.batch_request(_creds(), specs, chunk_size=20, max_concurrency=2)

    assert len(res) == 25
    assert res["3"][0] == 204
    assert res["5"][0] == 404
    assert seen_retry_id["count"] == 1
    assert 20 in batch_calls and 5 in batch_calls and 1 in batch_calls
    await gc.close()


@pytest.mark.asyncio
async def test_missing_batch_result_must_not_replay_deletion(monkeypatch):
    gc = GraphClient()
    called = []

    async def fake_req(creds, method, endpoint, **kwargs):
        called.append((method, endpoint))
        if endpoint == "/$batch":
            return {}
        return {"ok": True}

    monkeypatch.setattr(gc, "request", fake_req)
    res = await gc.batch_request(_creds(), [{"id": "0", "method": "DELETE", "url": "/users/a"}])
    assert res["0"][0] == 500
    assert res["0"][1]["error"]["code"] == "WriteUncertain"
    assert called == [("POST", "/$batch")]


@pytest.mark.asyncio
async def test_batch_request_retry_404_attempts(monkeypatch):
    import asyncio

    async def fast_sleep(_delay):
        return None

    monkeypatch.setattr(asyncio, "sleep", fast_sleep)
    attempts = {"count": 0}

    def handler(request: httpx.Request) -> httpx.Response:
        url = str(request.url)
        if "oauth2/v2.0/token" in url:
            return httpx.Response(200, json={"access_token": "tok", "expires_in": 3600})
        if url.endswith("/$batch"):
            attempts["count"] += 1
            status = 404 if attempts["count"] < 3 else 204
            return httpx.Response(200, json={"responses": [{"id": "0", "status": status, "body": {}}]})
        return httpx.Response(404)

    gc = GraphClient(max_retries=2)
    gc._http = httpx.AsyncClient(transport=httpx.MockTransport(handler))
    res = await gc.batch_request(
        _creds(),
        [{"id": "0", "method": "DELETE", "url": "/directory/deletedItems/d1"}],
        retry_404_attempts=2,
    )
    assert res["0"][0] == 204
    assert attempts["count"] == 3
    await gc.close()


@pytest.mark.asyncio
async def test_per_tenant_429_shared_cooldown(monkeypatch):
    import time as _time

    slept = []
    real_sleep = asyncio.sleep

    async def tracked_sleep(delay):
        slept.append(delay)
        await real_sleep(0)

    monkeypatch.setattr(asyncio, "sleep", tracked_sleep)

    def handler(request: httpx.Request) -> httpx.Response:
        url = str(request.url)
        if "oauth2/v2.0/token" in url:
            return httpx.Response(200, json={"access_token": "tok", "expires_in": 3600})
        return httpx.Response(200, json={"ok": True})

    gc = GraphClient(max_retries=2)
    gc._http = httpx.AsyncClient(transport=httpx.MockTransport(handler))
    creds = _creds("global", "cool-org")
    # Simulate a sibling request having just hit 429 Retry-After: 5
    gc._note_tenant_cooldown(creds.org_id, 5.0)
    assert gc._tenant_cooldown_until[creds.org_id] > _time.monotonic()

    # Clear cooldown right after first sleep call so the loop terminates cleanly
    async def clear_after_first_sleep(delay):
        slept.append(delay)
        gc._tenant_cooldown_until.pop(creds.org_id, None)
        await real_sleep(0)

    monkeypatch.setattr(asyncio, "sleep", clear_after_first_sleep)
    res = await gc.request(creds, "GET", "/users")
    assert res == {"ok": True}
    assert len(slept) == 1 and 4.0 < slept[0] <= 5.5

    # Other tenant is unaffected by cool-org's cooldown
    slept.clear()
    gc._note_tenant_cooldown("cool-org", 5.0)
    other = _creds("global", "other-org")
    res_other = await gc.request(other, "GET", "/users")
    assert res_other == {"ok": True}
    assert slept == []

    await gc.close()




def test_retry_after_handles_http_date_and_randomized_fallback():
    from email.utils import formatdate
    from time import time

    parse = GraphClient._retry_seconds
    assert parse("90", 2) == 90
    assert 87 < parse(formatdate(time() + 90, usegmt=True), 0) <= 91
    for value in (None, "incorrect format", "nan"):
        assert 1 < parse(value, 0) <= 1.5
        assert 4 < parse(value, 2) <= 4.5
        assert 30 < parse(value, 7) <= 30.5


@pytest.mark.asyncio
async def test_long_wait_in_batch_only_defers_the_same_cloud_and_tenant():
    calls = []

    def handler(req):
        calls.append(req.url.host)
        if req.url.path.endswith("/token"):
            return httpx.Response(200, json={"access_token": "demo", "expires_in": 3600})
        if req.url.path.endswith("/$batch"):
            return httpx.Response(200, json={"responses": [
                {"id": "1", "status": 204},
                {"id": "2", "status": 429, "headers": {"Retry-After": "90"}},
                {"id": "3", "status": 503, "headers": {"Retry-After": "30"}},
            ]})
        return httpx.Response(200, json={"value": []})

    gc = GraphClient()
    gc._http = httpx.AsyncClient(transport=httpx.MockTransport(handler))
    try:
        specs = [{"id": str(i), "method": "PATCH", "url": f"/users/{i}"} for i in range(1, 5)]
        result = await gc.batch_request(_creds(), specs)
        assert [result[str(i)][0] for i in range(1, 5)] == [204, 429, 500, 500]
        assert result["3"][1]["error"]["code"] == result["4"][1]["error"]["code"] == "WriteUncertain"
        with pytest.raises(GraphAPIError) as err:
            await gc.request(_creds(org_id="same-tenant"), "GET", "/users")
        assert err.value.status_code == 429 and err.value.retry_after >= 85
        assert len(calls) == 2
        await gc.request(_creds("china", "other-cloud"), "GET", "/users")
        assert len(calls) == 4
    finally:
        await gc.close()


@pytest.mark.asyncio
async def test_failed_credentials_coalesce_and_rotation_takes_effect_immediately():
    from dataclasses import replace

    calls = []

    async def handler(req):
        calls.append(req.url.host)
        await asyncio.sleep(.01)
        if len(calls) == 1:
            return httpx.Response(401, json={"error": "invalid_client"})
        return httpx.Response(200, json={"access_token":"test", "expires_in":3600})

    gc = GraphClient()
    gc._http = httpx.AsyncClient(transport=httpx.MockTransport(handler))
    try:
        bad = _creds()
        results = await asyncio.gather(*(gc.get_access_token(bad) for _ in range(8)), return_exceptions=True)
        assert all(isinstance(r, GraphAPIError) for r in results) and len(calls) == 1
        assert await gc.get_access_token(replace(bad, client_secret="updated")) == "test"
        assert len(calls) == 2
    finally:
        await gc.close()


@pytest.mark.asyncio
@pytest.mark.parametrize("status", [202, 408, 500, 503])
async def test_no_automatic_replay_when_write_acknowledgement_is_incomplete(status):
    writes = []

    def handler(req):
        if req.url.path.endswith("/token"):
            return httpx.Response(200, json={"access_token":"demo", "expires_in":3600})
        writes.append(req.method)
        return httpx.Response(status, headers={"Retry-After": "90"} if status == 503 else {})

    gc = GraphClient()
    gc._http = httpx.AsyncClient(transport=httpx.MockTransport(handler))
    try:
        with pytest.raises(GraphAPIError) as err:
            await gc.request(_creds(), "PATCH", "/users/1")
        assert err.value.error_code == "WriteUncertain" and writes == ["PATCH"]
        if status == 503:
            assert gc.cooldown(_creds()) >= 85
    finally:
        await gc.close()
