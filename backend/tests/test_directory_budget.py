from collections import Counter

import pytest

from app.services.graph_client import GraphAPIError, graph_client


@pytest.mark.parametrize("case", ["denied", "missing", "truncated", "unknown"])
def test_incomplete_membership_never_exports(auth_client, create_sample_org, monkeypatch, case):
    org = create_sample_org()["id"]

    async def pages(creds, path, **kwargs):
        if path.endswith("roleAssignments"):
            return [{"principalId": "g", "principal": {"@odata.type": "#microsoft.graph.group"}}]
        if path.endswith("transitiveMembers"):
            if case == "denied":
                raise GraphAPIError("denied", 403)
            return [{"id": "one", "@odata.type": "#microsoft.graph.user" if case != "unknown" else ""}]
        return []

    async def req(*args, **kw):
        return {"value": [], "@odata.nextLink": "next" if case == "truncated" else None}

    monkeypatch.setattr(graph_client, "get_all_pages", pages)
    monkeypatch.setattr(graph_client, "request", req)
    path = f"/api/orgs/{org}/users"
    result = auth_client.get(path + "?role_id=group")
    assert result.status_code == 502 or result.json()["incomplete"]
    for scope in ["page", "all"]:
        assert auth_client.get(path + f"/export?role_id=group&scope={scope}").status_code in (409, 502)


def test_role_members_fetched_once_per_export(auth_client, create_sample_org, monkeypatch):
    org = create_sample_org()["id"]
    reads = Counter()
    people = [{"id": str(i), "userPrincipalName": f"test{i}@team.example"} for i in range(450)]

    async def pages(creds, path, **kwargs):
        reads[path] += 1
        if path.endswith("roleAssignments"):
            return [{"principalId": p["id"], "principal": {"@odata.type": "#microsoft.graph.user"}} for p in people]
        return []

    async def request(creds, method, endpoint, params, **kwargs):
        reads[endpoint] += 1
        return {"value": [person for person in people if "'" + person["id"] + "'" in params["$filter"]]}

    monkeypatch.setattr(graph_client, "get_all_pages", pages)
    monkeypatch.setattr(graph_client, "request", request)
    url = f"/api/orgs/{org}/users"
    assert auth_client.get(url + "?role_id=demo").json()["total"] == 450
    reads.clear()
    assert auth_client.get(url + "?role_id=demo&page=2").json()["page"] == 2
    assert not reads
    result = auth_client.get(url + "/export?role_id=demo&scope=all&fmt=csv")
    assert result.status_code == 200 and len(set(result.text.splitlines()[1:])) == 450
    assert sum(reads.values()) == 31 and reads["/users"] == 30


@pytest.mark.asyncio
async def test_first_subscriber_can_leave_without_cancelling_the_others():
    import asyncio
    from app.services.cache import TTLCache, get_or_load_async

    cache = TTLCache()
    started, finish = asyncio.Event(), asyncio.Event()
    calls = []

    async def read():
        started.set()
        calls.append(1)
        await finish.wait()
        return 42

    first = asyncio.create_task(get_or_load_async(cache, "sample", 5, read))
    await started.wait()
    second = asyncio.create_task(get_or_load_async(cache, "sample", 5, read))
    await asyncio.sleep(0)
    first.cancel()
    with pytest.raises(asyncio.CancelledError):
        await first
    finish.set()
    assert await second == 42
    assert cache.get("sample") == 42 and len(calls) == 1
