import io
import time

from openpyxl import load_workbook

from app.core.security import cipher
from app.db.database import db_session
from app.db.init_db import init_db
from app.db.models import BatchTask, BatchTaskItem
from app.services.graph_client import GraphAPIError, graph_client


def _wait_task_done(auth_client, task_id: int, timeout: float = 10.0):
    deadline = time.time() + timeout
    while time.time() < deadline:
        r = auth_client.get(f"/api/tasks/{task_id}")
        assert r.status_code == 200
        data = r.json()
        if data["status"] in ("completed", "failed", "cancelled"):
            return data
        time.sleep(0.05)
    raise AssertionError(f"Task {task_id} did not finish within {timeout}s")


def test_all_six_batch_task_types_and_exports(auth_client, create_sample_org, monkeypatch):
    org = create_sample_org()
    created_users = []
    deleted_targets = []
    patched_users = []
    assigned_licenses = []
    revoked = []

    async def fake_request(creds, method, endpoint, params=None, json_body=None, extra_headers=None, allow_404=False):
        if method == "GET" and endpoint == "/organization":
            return {"value": [{"countryLetterCode": "US"}]}
        if method == "POST" and endpoint == "/users":
            if "failuser" in json_body["userPrincipalName"]:
                raise GraphAPIError("Duplicate proxy address Trace ID: 12345678-1234-1234-1234-1234567890ab")
            uid = f"id-{len(created_users) + 1}"
            created_users.append(json_body)
            return {"id": uid, "userPrincipalName": json_body["userPrincipalName"]}
        if method == "POST" and endpoint.endswith("/assignLicense"):
            assigned_licenses.append((endpoint, json_body))
            return {}
        if method == "DELETE" and endpoint.startswith("/users/"):
            deleted_targets.append(endpoint.split("/users/", 1)[1])
            return {}
        if method == "PATCH" and endpoint.startswith("/users/"):
            patched_users.append((endpoint, json_body))
            return {}
        if method == "POST" and endpoint.endswith("/revokeSignInSessions"):
            revoked.append(endpoint)
            return {"value": True}
        if method == "GET" and endpoint.startswith("/users/"):
            return {"id": "x", "usageLocation": ""}
        return {}

    async def fake_get_all_pages(creds, endpoint, params=None, extra_headers=None, max_pages=200):
        if endpoint == "/domains":
            return [{"id":"contoso.com","isVerified":True}]
        if endpoint == "/directoryRoles":
            return [{"id": "role-ga", "displayName": "Global Administrator"}]
        if endpoint == "/directoryRoles/role-ga/members":
            return [{"id": "admin-id", "userPrincipalName": "admin@contoso.com"}]
        if endpoint == "/roleManagement/directory/roleAssignments":
            return [{"principalId": "admin-id-2", "principal":{"@odata.type":"#microsoft.graph.user"}}]
        if endpoint == "/users":
            return [
                {"id": "admin-id", "displayName": "Admin", "userPrincipalName": "admin@contoso.com"},
                {"id": "admin-id-2", "displayName": "Role2", "userPrincipalName": "role2@contoso.com"},
                {"id": "keep-id", "displayName": "Keep", "userPrincipalName": "vip@contoso.com"},
                {"id": "norm-1", "displayName": "Normal 1", "userPrincipalName": "n1@contoso.com"},
            ]
        return []

    monkeypatch.setattr(graph_client, "request", fake_request)
    monkeypatch.setattr(graph_client, "get_all_pages", fake_get_all_pages)

    # 1. Rule-based batch create with multi-SKU
    t1 = auth_client.post(
        "/api/tasks",
        json={
            "name": "Rule Create",
            "org_id": org["id"],
            "task_type": "batch_create_rule",
            "concurrency": 4,
            "config": {
                "total_count": 3,
                "domain": "contoso.com",
                "prefix_type": "custom",
                "prefix_value": "emp_",
                "suffix_type": "sequential",
                "password_rule": "random",
                "sku_ids": ["sku-1", "sku-2"],
            },
        },
    ).json()
    assert auth_client.post(f"/api/tasks/{t1['id']}/start").status_code == 200
    d1 = _wait_task_done(auth_client, t1["id"])
    assert d1["status"] == "completed"
    assert d1["success_count"] == 3
    assert len(assigned_licenses) == 3

    # Export TXT, CSV, XLSX
    txt = auth_client.get(f"/api/tasks/{t1['id']}/export?fmt=txt")
    assert txt.status_code == 200
    assert " ---- " in txt.text
    creds = auth_client.post(f"/api/tasks/{t1['id']}/credentials", json={"password":"Test-Workspace#18"})
    assert creds.status_code == 200
    assert len(creds.text.splitlines()) == 3
    assert creds.text.splitlines()[0].split(" ---- ")[1] not in txt.text
    csv_res = auth_client.get(f"/api/tasks/{t1['id']}/export?fmt=csv")
    assert csv_res.status_code == 200
    assert "emp_001@contoso.com" in csv_res.text
    xlsx_res = auth_client.get(f"/api/tasks/{t1['id']}/export?fmt=xlsx")
    assert xlsx_res.status_code == 200
    wb = load_workbook(io.BytesIO(xlsx_res.content))
    assert wb.active.max_row == 4  # header + 3 rows

    # 2. CSV batch create (preview + validation + run with 1 normalized failure)
    csv_bytes = (
        "display_name,username,domain,password\n"
        "Good User,gooduser,contoso.com,\n"
        "Fail User,failuser,contoso.com,\n"
        "Bad Row,,contoso.com,weak\n"
    ).encode("utf-8")
    prev = auth_client.post(
        "/api/tasks/preview-csv",
        files={"file": ("users.csv", io.BytesIO(csv_bytes), "text/csv")},
    ).json()
    assert prev["valid_count"] == 2
    assert prev["error_count"] == 1

    t2 = auth_client.post(
        "/api/tasks",
        json={
            "name": "CSV Create",
            "org_id": org["id"],
            "task_type": "batch_create_csv",
            "csv_rows": prev["rows"],
        },
    ).json()
    auth_client.post(f"/api/tasks/{t2['id']}/start")
    d2 = _wait_task_done(auth_client, t2["id"])
    assert d2["success_count"] == 1
    assert d2["fail_count"] == 1
    assert len(d2["failures"]) == 1
    assert "12345678" not in d2["failures"][0]["reason"]

    # 3. Batch delete ALL normal users protects admins + whitelist
    p_del = auth_client.post(
        "/api/tasks/preview-delete",
        json={"org_id": org["id"], "exclude_upns": ["vip@contoso.com"]},
    ).json()
    assert p_del["count"] == 1
    assert p_del["sample"][0]["user_principal_name"] == "n1@contoso.com"

    t3 = auth_client.post(
        "/api/tasks",
        json={
            "name": "Delete Normal",
            "review_token":p_del["review_token"],
            "org_id": org["id"],
            "task_type": "batch_delete",
            "config": {"delete_all_normal": True, "exclude_upns": ["vip@contoso.com"], "preview_count": 1},
        },
    ).json()
    auth_client.post(f"/api/tasks/{t3['id']}/start")
    d3 = _wait_task_done(auth_client, t3["id"])
    assert d3["success_count"] == 1
    assert deleted_targets == ["norm-1"]

    # 4. Batch reset password
    t4 = auth_client.post(
        "/api/tasks",
        json={
            "name": "Reset PWs",
            "org_id": org["id"],
            "task_type": "batch_reset_password",
            "config": {"password_rule": "random", "force_change_password": True},
            "upn_text": "u1@contoso.com ---- oldpass\nu2@contoso.com",
        },
    ).json()
    auth_client.post(f"/api/tasks/{t4['id']}/start")
    d4 = _wait_task_done(auth_client, t4["id"])
    assert d4["success_count"] == 2

    # 5. Batch license (auto-patches missing usageLocation before assigning)
    t5 = auth_client.post(
        "/api/tasks",
        json={
            "name": "Assign Lics",
            "org_id": org["id"],
            "task_type": "batch_license",
            "config": {"add_sku_ids": ["sku-e3"], "remove_sku_ids": ["sku-old"]},
            "upn_text": "u1@contoso.com",
        },
    ).json()
    auth_client.post(f"/api/tasks/{t5['id']}/start")
    d5 = _wait_task_done(auth_client, t5["id"])
    assert d5["success_count"] == 1
    assert any(ep == "/users/u1@contoso.com" and body.get("usageLocation") == "US" for ep, body in patched_users)

    # 6. Batch status disable + revoke sessions
    t6 = auth_client.post(
        "/api/tasks",
        json={
            "name": "Disable Users",
            "org_id": org["id"],
            "task_type": "batch_status",
            "config": {"account_enabled": False, "revoke_sessions": True},
            "upn_text": "u1@contoso.com",
        },
    ).json()
    auth_client.post(f"/api/tasks/{t6['id']}/start")
    d6 = _wait_task_done(auth_client, t6["id"])
    assert d6["success_count"] == 1
    assert "/users/u1@contoso.com/revokeSignInSessions" in revoked


def test_restart_recovery_resumes_only_pending(auth_client, create_sample_org, monkeypatch):
    org = create_sample_org()
    processed_upns = []

    async def fake_request(creds, method, endpoint, params=None, json_body=None, extra_headers=None, allow_404=False):
        processed_upns.append(endpoint)
        return {}

    monkeypatch.setattr(graph_client, "request", fake_request)

    t = auth_client.post(
        "/api/tasks",
        json={
            "name": "Recovery Test",
            "org_id": org["id"],
            "task_type": "batch_status",
            "config": {"account_enabled": True},
            "upn_text": "done@contoso.com\nremain@contoso.com",
        },
    ).json()

    # Simulate crash mid-flight: task marked running, first item already success
    with db_session() as db:
        task = db.get(BatchTask, t["id"])
        task.status = "running"
        task.processed_count = 1
        task.success_count = 1
        first_item = db.query(BatchTaskItem).filter_by(task_id=t["id"], target_upn="done@contoso.com").first()
        first_item.status = "success"

    # Simulate server restart recovery
    init_db()
    detail = auth_client.get(f"/api/tasks/{t['id']}").json()
    assert detail["status"] == "paused"
    assert "断点恢复" in (detail["last_error"] or "")

    # Resume executes ONLY pending item
    auth_client.post(f"/api/tasks/{t['id']}/resume")
    final = _wait_task_done(auth_client, t["id"])
    assert final["status"] == "completed"
    assert final["success_count"] == 2
    assert processed_upns == ["/users/remain@contoso.com"]


def test_batch_create_retries_assign_license_404(auth_client, create_sample_org, monkeypatch):
    from app.services import user_service

    monkeypatch.setattr(user_service, "_LICENSE_RETRY_DELAYS", (0.0, 0.0, 0.0))
    monkeypatch.setattr(user_service, "_LICENSE_INITIAL_DELAY_RANGE", (0.0, 0.0))
    org = create_sample_org()
    create_calls = []
    assign_calls = []

    async def fake_request(creds, method, endpoint, params=None, json_body=None, extra_headers=None, allow_404=False):
        if method == "GET" and endpoint == "/organization":
            return {"value": [{"countryLetterCode": "US"}]}
        if method == "POST" and endpoint == "/users":
            create_calls.append(json_body["userPrincipalName"])
            return {"id": "new-uid-1", "userPrincipalName": json_body["userPrincipalName"]}
        if method == "POST" and endpoint == "/users/new-uid-1/assignLicense":
            assign_calls.append(endpoint)
            if len(assign_calls) == 1:
                raise GraphAPIError(
                    "Resource 'new-uid-1' does not exist or one of its queried reference-property objects are not present.",
                    status_code=404,
                    error_code="Request_ResourceNotFound",
                )
            if len(assign_calls) == 2:
                raise GraphAPIError(
                    "Conflict, please try again.",
                    status_code=409,
                    error_code="Directory_ConcurrencyViolation",
                )
            return {}
        return {}

    async def fake_pages(*args, **kwargs):
        return [{"id": "contoso.com", "isVerified": True}]

    monkeypatch.setattr(graph_client, "request", fake_request)
    monkeypatch.setattr(graph_client, "get_all_pages", fake_pages)

    t = auth_client.post(
        "/api/tasks",
        json={
            "name": "Retry Assign 404",
            "org_id": org["id"],
            "task_type": "batch_create_rule",
            "concurrency": 2,
            "config": {
                "total_count": 1,
                "domain": "contoso.com",
                "prefix_type": "custom",
                "prefix_value": "retry_",
                "suffix_type": "sequential",
                "password_rule": "random",
                "sku_ids": ["sku-e3"],
            },
        },
    ).json()
    assert auth_client.post(f"/api/tasks/{t['id']}/start").status_code == 200
    d = _wait_task_done(auth_client, t["id"])
    assert d["status"] == "completed"
    assert d["success_count"] == 1
    assert d["fail_count"] == 0
    assert len(create_calls) == 1
    assert len(assign_calls) == 3


def test_batch_license_retries_usage_location_lag(auth_client, create_sample_org, monkeypatch):
    from app.services import user_service

    monkeypatch.setattr(user_service, "_LICENSE_RETRY_DELAYS", (0.0, 0.0, 0.0))
    monkeypatch.setattr(user_service, "_LICENSE_INITIAL_DELAY_RANGE", (0.0, 0.0))
    org = create_sample_org()
    assign_calls = []
    patched_loc = []

    async def fake_request(creds, method, endpoint, params=None, json_body=None, extra_headers=None, allow_404=False):
        if method == "GET" and endpoint == "/organization":
            return {"value": [{"countryLetterCode": "US"}]}
        if method == "GET" and endpoint == "/users/u1@contoso.com":
            return {"id": "u1", "usageLocation": ""}
        if method == "PATCH" and endpoint == "/users/u1@contoso.com":
            patched_loc.append(json_body.get("usageLocation"))
            return {}
        if method == "POST" and endpoint == "/users/u1@contoso.com/assignLicense":
            assign_calls.append(endpoint)
            if len(assign_calls) == 1:
                raise GraphAPIError(
                    "License cannot be assigned to a user without a usage location specified.",
                    status_code=400,
                    error_code="Request_BadRequest",
                )
            return {}
        return {}

    monkeypatch.setattr(graph_client, "request", fake_request)

    t = auth_client.post(
        "/api/tasks",
        json={
            "name": "Retry Loc Lag",
            "org_id": org["id"],
            "task_type": "batch_license",
            "config": {"add_sku_ids": ["sku-e3"], "remove_sku_ids": []},
            "upn_text": "u1@contoso.com",
        },
    ).json()
    auth_client.post(f"/api/tasks/{t['id']}/start")
    d = _wait_task_done(auth_client, t["id"])
    assert d["status"] == "completed"
    assert d["success_count"] == 1
    assert patched_loc == ["US"]
    assert len(assign_calls) == 2


def test_task_detail_item_status_success_filter(auth_client, create_sample_org):
    from datetime import datetime, timedelta, timezone

    org = create_sample_org()
    t = auth_client.post(
        "/api/tasks",
        json={
            "name": "Filter Status",
            "org_id": org["id"],
            "task_type": "batch_status",
            "config": {"account_enabled": True},
            "upn_text": "ok@contoso.com\nfail@contoso.com",
        },
    ).json()
    base_time = datetime.now(timezone.utc)
    with db_session() as db:
        ok_item = db.query(BatchTaskItem).filter_by(task_id=t["id"], target_upn="ok@contoso.com").first()
        fail_item = db.query(BatchTaskItem).filter_by(task_id=t["id"], target_upn="fail@contoso.com").first()
        ok_item.status = "success"
        ok_item.processed_at = base_time - timedelta(seconds=10)
        fail_item.status = "failed"
        fail_item.processed_at = base_time
        task = db.get(BatchTask, t["id"])
        task.status = "completed"
        task.processed_count = 2
        task.success_count = 1
        task.fail_count = 1

    res_ok = auth_client.get(f"/api/tasks/{t['id']}?item_status=success&item_limit=10").json()
    assert [it["target_upn"] for it in res_ok["recent_items"]] == ["ok@contoso.com"]
    res_fail = auth_client.get(f"/api/tasks/{t['id']}?item_status=failed&item_limit=10").json()
    assert [it["target_upn"] for it in res_fail["recent_items"]] == ["fail@contoso.com"]


def test_serialize_task_hides_stale_rate_when_live_run_has_zero_processed(monkeypatch):
    from datetime import datetime, timedelta, timezone
    from app.services import task_engine as te

    fake_task = BatchTask(
        id=999,
        name="Retry Stale Rate",
        org_id="o1",
        org_name_snapshot="Org",
        task_type="batch_create_rule",
        status="running",
        config_json="{}",
        total_count=100,
        processed_count=32,
        success_count=32,
        fail_count=0,
        concurrency=8,
        started_at=datetime.now(timezone.utc) - timedelta(hours=2),
    )
    monkeypatch.setattr(te.task_engine, "is_running", lambda tid: tid == 999)
    monkeypatch.setattr(te.task_engine, "get_live_rate", lambda tid: None)
    data = te.serialize_task(fake_task)
    assert data["rate_per_min"] is None
    assert data["eta_seconds"] is None


