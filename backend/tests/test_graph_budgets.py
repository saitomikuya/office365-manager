import asyncio
import json
from collections import Counter

import httpx
import pytest

from app.services.cache import TTLCache, get_or_load_async
from app.services.graph_client import GraphAPIError, GraphClient, GraphCredentials
from app.services.graph_gate import background_reads


def creds(i=1, secret="secret"):
    return GraphCredentials(f"org-{i}", "global", f"tenant-{i}", "client", secret)


@pytest.mark.asyncio
async def test_concurrent_401_only_refreshes_the_rejected_generation():
    counts = Counter()

    async def handler(req):
        await asyncio.sleep(0.005)
        if req.url.path.endswith("token"):
            counts["token"] += 1
            return httpx.Response(200, json={"access_token": f"t{counts['token']}"})
        if req.headers["authorization"] == "Bearer t1":
            return httpx.Response(401)
        return httpx.Response(200, json={"ok": True})

    client = GraphClient()
    client._http = httpx.AsyncClient(transport=httpx.MockTransport(handler))
    results = await asyncio.gather(*(client.request(creds(), "GET", "/users") for _ in range(8)))
    assert all(r["ok"] for r in results)
    assert counts["token"] == 2
    await client.get_access_token(creds(secret="rotated"))
    assert counts["token"] == 3
    await client.close()


@pytest.mark.asyncio
@pytest.mark.parametrize("batch", [False, True])
async def test_long_retry_after_blocks_only_that_tenant_without_sleeping(batch):
    sent = []

    def handler(req):
        if req.url.path.endswith("token"):
            return httpx.Response(200, json={"access_token": "tok"})
        sent.append(req.url.path)
        if batch and req.method == "POST":
            return httpx.Response(200, json={"responses": [
                {"id": "1", "status": 429, "headers": {"retry-after": "90"}},
                {"id": "2", "status": 204},
            ]})
        if len(sent) == 1:
            return httpx.Response(429, headers={"Retry-After": "90"})
        return httpx.Response(200, json={"ok": True})

    client = GraphClient()
    client._http = httpx.AsyncClient(transport=httpx.MockTransport(handler))
    if batch:
        result = await asyncio.wait_for(client.batch_request(creds(), [
            {"id": str(i), "method": "DELETE", "url": f"/users/{i}"} for i in (1, 2)
        ]), 1)
        assert result["1"][0] == 429
        assert result["2"][0] == 204
    else:
        with pytest.raises(GraphAPIError, match="90"):
            await asyncio.wait_for(client.request(creds(), "GET", "/users"), 1)
    assert client.cooldown(creds()) > 89
    with pytest.raises(GraphAPIError, match="90"):
        await client.request(creds(), "GET", "/users")
    assert len(sent) == 1
    assert await client.request(creds(2), "GET", "/users") == {"ok": True}
    await client.close()


@pytest.mark.asyncio
async def test_mixed_batch_never_replays_ambiguous_results():
    calls = []

    async def handler(req):
        if req.url.path.endswith("token"):
            return httpx.Response(200, json={"access_token": "tok"})
        calls.append([r["id"] for r in json.loads(req.content)["requests"]])
        return httpx.Response(200, json={"responses": [
            {"id": "1", "status": 204},
            {"id": "2", "status": "bad"},
            {"id": "3", "status": 204}, {"id": "3", "status": 429},
            {"id": "4", "status": 503}, {"id": "5", "status": 202},
        ]})

    client = GraphClient()
    client._http = httpx.AsyncClient(transport=httpx.MockTransport(handler))
    specs = [{"id": str(i), "method": "PATCH", "url": f"/users/{i}"} for i in range(1, 7)]
    results = await client.batch_request(creds(), specs)
    assert calls == [["1", "2", "3", "4", "5", "6"]]
    assert results["1"][0] == 204
    assert all(results[str(i)][1]["error"]["code"] == "WriteUncertain" for i in range(2, 7))
    await client.close()


@pytest.mark.asyncio
async def test_budgets_are_global_and_release_slots_on_cancel():
    client = GraphClient()
    gate = client.gate
    started = asyncio.Event()
    release = asyncio.Event()
    running = Counter()

    async def hold(key, kind):
        with background_reads():
            async with gate.slot(key, kind):
                running[key] += 1
                if sum(running.values()) == 5:
                    started.set()
                try:
                    await release.wait()
                finally:
                    running[key] -= 1

    jobs = [asyncio.create_task(hold(str(i), "write")) for i in range(8) for _ in range(3)]
    await asyncio.wait_for(started.wait(), 1)
    assert max(running.values()) == 1
    assert gate.metrics()["running"] == 5
    async with gate.slot("0", "read"):
        assert gate.metrics()["running"] == 6
    for job in jobs:
        job.cancel()
    await asyncio.gather(*jobs, return_exceptions=True)
    assert gate.metrics()["running"] == gate.metrics()["queued"] == 0


@pytest.mark.asyncio
async def test_force_refreshes_coalesce_with_other_force_refreshes():
    cache = TTLCache()
    calls = []

    async def load():
        calls.append(True)
        await asyncio.sleep(0)
        return "ok"

    await asyncio.gather(*(get_or_load_async(cache, "org:summary", 60, load, True) for _ in range(5)))
    assert calls == [True]


@pytest.mark.asyncio
async def test_waiting_requests_recheck_before_counting_transport_attempts():
    client = GraphClient()
    client._http = httpx.AsyncClient(transport=httpx.MockTransport(
        lambda r: httpx.Response(200, json={"access_token": "tok"})))
    await client.get_access_token(creds())
    tenant = creds().tenant_key
    async with client.gate.slot(tenant, "write"):
        waiting = [asyncio.create_task(client.request(creds(), "DELETE", "/users/1")) for _ in range(5)]
        await asyncio.sleep(0)
        assert client.gate.metrics()["queued"] == 5
        client._note_tenant_cooldown(tenant, 90)
    blocked = await asyncio.gather(*waiting, return_exceptions=True)
    assert all(isinstance(e, GraphAPIError) and e.status_code == 429 for e in blocked)
    assert client.gate.metrics()["write"] == 1
    assert client.gate.metrics()["running"] == 0
    await client.close()


@pytest.mark.asyncio
async def test_batch_respects_backoff_even_for_a_service_error_or_duplicate_response():
    def handler(req):
        if req.url.path.endswith("token"):
            return httpx.Response(200, json={"access_token": "tok"})
        return httpx.Response(200, json={"responses": [
            {"id": "1", "status": 503, "headers": {"Retry-After": "90"}},
            {"id": "2", "status": 429, "headers": {"retry-after": "120"}},
            {"id": "2", "status": 200},
        ]})

    client = GraphClient()
    client._http = httpx.AsyncClient(transport=httpx.MockTransport(handler))
    results = await client.batch_request(creds(), [
        {"id": str(i), "method": "DELETE", "url": f"/users/{i}"} for i in (1, 2)
    ])
    assert all(row[1]["error"]["code"] == "WriteUncertain" for row in results.values())
    assert client.cooldown(creds()) > 119
    assert client.gate.metrics()["write"] == 1
    await client.close()
