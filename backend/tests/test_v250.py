"""Regression tests for independent paging, export and concurrent refreshes."""
import asyncio
import io
from unittest.mock import AsyncMock

import pytest
from openpyxl import load_workbook

from app.services.cache import TTLCache, get_or_load_async
from app.services.graph_client import graph_client


@pytest.mark.asyncio
@pytest.mark.parametrize("action", ["refresh", "invalidate", "clear"])
async def test_outdated_request_cannot_repopulate_cache(action):
    cache = TTLCache()
    started, finish = asyncio.Event(), asyncio.Event()

    async def delayed():
        started.set()
        await finish.wait()
        return "old"

    key = "tenant:summary"
    first = asyncio.create_task(get_or_load_async(
        cache, key, 60, delayed, on_store=lambda: cache.set("tenant:cursor", "old")
    ))
    await started.wait()
    if action == "invalidate":
        cache.invalidate_prefix("tenant:")
    elif action == "clear":
        cache.clear()
    assert await get_or_load_async(cache, key, 60, AsyncMock(return_value="new"), action == "refresh") == "new"
    finish.set()
    assert await first == "old"
    assert cache.get(key) == "new"
    assert cache.get("tenant:cursor") is None


@pytest.mark.asyncio
async def test_concurrent_reads_share_one_load_within_same_cache():
    cache = TTLCache()
    loader = AsyncMock(return_value=["tenant"])
    results = await asyncio.gather(*(get_or_load_async(cache, "key", 60, loader) for _ in range(12)))
    assert results == [["tenant"]] * 12
    loader.assert_awaited_once()
    other = TTLCache()
    assert await get_or_load_async(other, "key", 60, AsyncMock(return_value=[])) == []


@pytest.mark.parametrize("fallback", ["prefix", "search", "scan"])
def test_export_does_not_mutate_paged_search(auth_client, create_sample_org, monkeypatch, fallback):
    org = create_sample_org()
    users = [{"id": str(n), "displayName": f"User {n}", "userPrincipalName": f"user{n}@example.com"}
             for n in range(23)]
    url = f"/api/orgs/{org['id']}/users"

    async def pages(creds, path, **kwargs):
        return users if path == "/users" else []

    async def request(creds, method, path, params=None, **kwargs):
        if path == "/users":
            if params.get("$top") == "1":
                return {"@odata.count": len(users), "value": users[:1]}
            if fallback == "scan" or (fallback == "search" and "$search" not in params):
                return {"value": [], "@odata.count": 0}
            start = 0
        else:
            start = int(path.split("=")[-1])
        result = {"value": users[start:start + 10]}
        if not start:
            result["@odata.count"] = len(users)
        if start + 10 < len(users):
            result["@odata.nextLink"] = f"/users?skip={start+10}"
        return result

    monkeypatch.setattr(graph_client, "get_all_pages", pages)
    monkeypatch.setattr(graph_client, "request", request)
    params = {"search": "user", "page_size": 10}
    first = auth_client.get(url, params=params).json()
    assert first["total_pages"] == 3
    assert len(first["items"]) == 10
    exported = auth_client.get(url + "/export", params={**params, "scope": "all", "fmt": "csv"})
    assert exported.status_code == 200, exported.text
    assert len(exported.content.decode("utf-8-sig").splitlines()) == 24
    workbook = auth_client.get(url + "/export", params={**params, "scope": "all", "fmt": "xlsx"})
    assert workbook.status_code == 200
    book = load_workbook(io.BytesIO(workbook.content), read_only=True)
    rows = list(book["用户列表"].values)
    book.close()
    assert rows[0][3] == "登录名 (UPN)"
    assert [row[3] for row in rows[1:]] == [u["userPrincipalName"] for u in users]
    assert auth_client.get(url, params=params).json() == first
    final = auth_client.get(url, params={**params, "page": 3}).json()
    assert [u["id"] for u in final["items"]] == ["20", "21", "22"]
    refresh = auth_client.get(url, params={**params, "page": 2, "refresh": True}).json()
    assert refresh["items"][0]["id"] == "10"


def test_malformed_exclusion_blocks_delete_preview(auth_client, monkeypatch):
    load_users = AsyncMock(return_value=[])
    monkeypatch.setattr("app.api.tasks.list_normal_users_for_delete", load_users)
    response = auth_client.post("/api/tasks/preview-delete", json={
        "org_id": "example", "exclude_upns": ["keep@example.com", "keep@"],
    })
    assert response.status_code == 400
    assert "白名单第 2 行" in response.json()["detail"]
    load_users.assert_not_awaited()
