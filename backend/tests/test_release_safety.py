import json
import time

import pytest

from app.db.database import db_session
from app.db.models import BatchTask, BatchTaskItem
from app.services.graph_client import GraphAPIError, graph_client
from app.services.task_engine import preview_create_csv


def finish(client, tid):
    for _ in range(160):
        item = client.get(f"/api/tasks/{tid}").json()
        if item["status"] in ("completed", "cancelled", "failed"):
            return item
        time.sleep(.04)
    pytest.fail("task timeout")


def test_optional_password_and_revoke(client):
    login = dict(username="admin", password="admin")
    assert client.post("/api/auth/login", json=login).status_code == 200
    assert client.get("/api/orgs").status_code == 200
    assert client.get("/api/dashboard").status_code == 200
    assert client.get("/api/settings").status_code == 200
    first = client.cookies.get("o365_session")
    assert client.post("/api/auth/login", json=login).status_code == 200
    second = client.cookies.get("o365_session")
    pw = "Valid-Admin-2!test"
    payload = dict(current_password="admin", new_password=pw, confirm_password=pw)
    assert client.post("/api/auth/change-password", json=dict(payload, current_password="wrong")).status_code == 400
    assert client.post("/api/auth/change-password", json=payload).status_code == 200
    for cookie in (first, second):
        client.cookies.set("o365_session", cookie, domain="testserver.local")
        assert client.get("/api/auth/me").status_code == 401
    assert client.post("/api/auth/login", json=dict(login, password=pw)).status_code == 200
    assert client.get("/api/orgs").status_code == 200
    assert client.post("/api/auth/change-password", json=dict(current_password=pw,new_password="admin",confirm_password="admin")).status_code==200
    assert client.get("/api/orgs").status_code == 401
    assert client.post("/api/auth/login", json=login).status_code==200
    assert client.get("/api/tasks").status_code == 200
    client.post("/api/auth/logout")
    assert client.get("/api/orgs").status_code == 401


def test_role_group_block_and_snapshot(auth_client, create_sample_org, monkeypatch):
    org = create_sample_org()["id"]
    state = dict(mode="ok", uid="a")

    async def pages(creds, path, **kwargs):
        if path.endswith("/roleAssignments"):
            if state["mode"] == "denied":
                raise GraphAPIError("denied", 403)
            if state["mode"] == "unknown":
                return [{"principalId": "group"}]
            return [{"principalId":"group", "principal":{"@odata.type":"#microsoft.graph.group"}}]
        if path == "/groups/group/transitiveMembers":
            return [{"id":"b"}]
        if path == "/users":
            return [{"id":state["uid"], "userPrincipalName":"a@test.example"},
                    {"id":"b", "userPrincipalName":"b@test.example"}]
        return []

    calls = []
    async def req(creds, method, path, **kw):
        if method == "GET":
            return {"id": "b", "userPrincipalName": "b@test.example"}
        calls.append(method)
        return {}
    monkeypatch.setattr(graph_client, "get_all_pages", pages)
    monkeypatch.setattr(graph_client, "request", req)
    post = auth_client.post
    preview = "/api/tasks/preview-delete"
    for mode in ["denied", "unknown"]:
        state["mode"] = mode
        assert post(preview, json={"org_id":org}).status_code == 502
        assert post(f"/api/orgs/{org}/users/quick-batch", json={"action":"delete","user_ids":["a"]}).status_code == 409
    state["mode"] = "ok"
    assert post(preview,json={"org_id":org,"upn_text":"b@test.example"}).status_code == 409
    review = post(preview, json={"org_id":org}).json()
    assert review["count"] == 1
    body = dict(name="snapshot", task_type="batch_delete", org_id=org,
                review_token=review["review_token"], config={"delete_all_normal":True})
    assert post("/api/tasks",json=dict(body,org_id="other")).status_code == 409
    tid = post("/api/tasks", json=body).json()["id"]
    assert post("/api/tasks",json=body).status_code == 409
    state["uid"] = "changed"
    assert post(f"/api/tasks/{tid}/start").status_code >= 400
    state["uid"] = "a"
    with db_session() as db:
        task=db.get(BatchTask,tid)
        task.config_json=json.dumps(dict(json.loads(task.config_json),_reviewed_at=0))
    assert post(f"/api/tasks/{tid}/start").status_code >= 400
    assert not calls


@pytest.mark.parametrize("renamed", [False, True])
def test_partial_license_failure_and_replay(auth_client, create_sample_org, monkeypatch, renamed):
    org=create_sample_org()["id"]
    calls=[]
    created=[]
    async def req(creds,method,path,**kw):
        if method == "GET" and path == "/users":
            assert "one" in kw["params"]["$filter"]
            return {"value":[{"id":"one","userPrincipalName":"other@test.example" if renamed else created[0]}]}
        calls.append(path)
        if path == "/users":
            created.append(kw["json_body"]["userPrincipalName"])
            return {"id":"one"}
        if path.endswith("/assignLicense") and calls.count(path)==1:
            raise GraphAPIError("no seats",400)
        return {}
    async def pages(*args,**kw):
        return [{"id":"test.example","isVerified":True}]
    monkeypatch.setattr(graph_client,"request",req)
    monkeypatch.setattr(graph_client,"get_all_pages",pages)
    pw="Private!user18"
    body=dict(name="partial",org_id=org,task_type="batch_create_rule",auto_start=True,
              request_id="partial-"+org,config=dict(total_count=1,domain="test.example",
              password_rule="same",custom_password=pw,sku_ids=["sku"],usage_location="US"))
    post=auth_client.post
    tid=post("/api/tasks",json=body).json()["id"]
    assert post("/api/tasks",json=body).status_code == 409
    item=finish(auth_client,tid)
    assert item["status_label"]=="全部失败"
    assert "账号已创建" in item["recent_items"][0]["message"]
    path=f"/api/tasks/{tid}"
    for url in [path,path+"/export?fmt=txt",path+"/export?fmt=csv","/api/tasks?page=1"]:
        res=auth_client.get(url)
        assert "no-store" in res.headers["Cache-Control"]
        assert pw not in res.text and "custom_password_enc" not in res.text
    assert post(path+"/credentials",json={"password":"wrong"}).status_code==400
    assert pw in post(path+"/credentials",json={"password":"Test-Workspace#18"}).text
    assert post(path+"/retry-failed").status_code==200
    assert finish(auth_client,tid)["success_count"] == (0 if renamed else 1)
    assert calls.count("/users")==1
    assert calls.count("/users/one/assignLicense") == (1 if renamed else 2)


def test_retry_never_starts_cancelled_pending(auth_client,create_sample_org,monkeypatch, task_directory):
    org=create_sample_org()["id"]
    calls=[]
    async def req(creds,method,path,**kw):
        calls.append(path)
        return {}
    monkeypatch.setattr(graph_client,"request",req)
    body=dict(name="cancelled",org_id=org,task_type="batch_status",config={"account_enabled":True},
              upn_text="\n".join(f"u{i}@sample.example" for i in range(12)))
    tid=auth_client.post("/api/tasks",json=body).json()["id"]
    with db_session() as db:
        rows=db.query(BatchTaskItem).filter_by(task_id=tid).order_by(BatchTaskItem.seq).all()
        for row in rows[:2]:
            row.status="success"
        rows[2].status="failed"
        task=db.get(BatchTask,tid)
        task.status="cancelled"
        task.success_count,task.processed_count,task.fail_count=2,3,1
    result=auth_client.post(f"/api/tasks/{tid}/retry-failed")
    assert result.json()["retried"]==1
    task=finish(auth_client,tid)
    assert task["processed_count"]==3 and task["success_count"]==3
    assert len(calls)==1 and "u2" in calls[0]
    assert task["skipped_count"]==9


def test_write_uncertain_is_not_replayed(auth_client,create_sample_org,monkeypatch, task_directory):
    org=create_sample_org()["id"]
    calls=[]
    async def req(*args,**kwargs):
        calls.append(True)
        raise GraphAPIError("unknown",error_code="WriteUncertain")
    monkeypatch.setattr(graph_client,"request",req)
    body=dict(name="unknown",org_id=org,task_type="batch_status",auto_start=True,
              config={"account_enabled":True},upn_text="a@sample.example")
    tid=auth_client.post("/api/tasks",json=body).json()["id"]
    assert finish(auth_client,tid)["fail_count"]==1
    assert auth_client.post(f"/api/tasks/{tid}/retry-failed").status_code>=400
    assert len(calls)==1


def test_input_checks(auth_client,create_sample_org):
    org=create_sample_org()["id"]
    body=dict(name="bad",org_id=org,task_type="batch_license",upn_text="a@sample.example",
              config={"add_sku_ids":["sku"],"remove_sku_ids":["sku"]})
    assert auth_client.post("/api/tasks",json=body).status_code==400
    assert auth_client.post("/api/tasks",json=dict(body,upn_text="a@")).status_code==400
    rows="username,domain\n"+("a,example.com\n"*5001)
    with pytest.raises(ValueError):
        preview_create_csv(rows.encode())

