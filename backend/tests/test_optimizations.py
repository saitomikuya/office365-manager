import io
import time
from pathlib import Path
from urllib.parse import quote

from openpyxl import load_workbook

from app.services.graph_client import graph_client
from app.services.task_engine import read_task_log_tail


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


def test_chinese_task_export_rfc5987(auth_client, create_sample_org, monkeypatch):
    async def domains(*args, **kwargs):
        return [{"id":"contoso.com","isVerified":True}]
    monkeypatch.setattr(graph_client,"get_all_pages",domains)
    org = create_sample_org()
    csv_bytes = "display_name,username,domain,password\nAlice,alice,contoso.com,\n".encode("utf-8")
    prev = auth_client.post(
        "/api/tasks/preview-csv",
        files={"file": ("users.csv", io.BytesIO(csv_bytes), "text/csv")},
    ).json()
    task = auth_client.post(
        "/api/tasks",
        json={
            "name": "测试批量任务_导出验证",
            "org_id": org["id"],
            "task_type": "batch_create_csv",
            "csv_rows": prev["rows"],
        },
    ).json()

    for fmt in ("txt", "csv", "xlsx"):
        res = auth_client.get(f"/api/tasks/{task['id']}/export?fmt={fmt}")
        assert res.status_code == 200, f"{fmt} export failed: {res.text}"
        cd = res.headers.get("content-disposition", "")
        assert "filename*=UTF-8''" in cd
        assert quote("测试批量任务_导出验证", safe="") in cd
        if fmt == "xlsx":
            wb = load_workbook(io.BytesIO(res.content))
            assert wb.active.max_row == 2


def test_upload_size_limit_413(auth_client):
    oversized = b"x" * (10 * 1024 * 1024 + 1)
    r1 = auth_client.post(
        "/api/tasks/preview-csv",
        files={"file": ("big.csv", io.BytesIO(oversized), "text/csv")},
    )
    assert r1.status_code == 413

    r2 = auth_client.post(
        "/api/orgs/import",
        files={"file": ("big.csv", io.BytesIO(oversized), "text/csv")},
    )
    assert r2.status_code == 413

    r3 = auth_client.post(
        "/api/skus/import",
        files={"file": ("big.csv", io.BytesIO(oversized), "text/csv")},
    )
    assert r3.status_code == 413


def test_settings_validation_and_me_timezone(auth_client):
    for bad_payload in (
        {"license_low_threshold": "abc"},
        {"license_low_threshold": "-1"},
        {"license_low_percent": "101"},
        {"license_expiry_warning_days": "-5"},
        {"default_concurrency": "0"},
        {"default_concurrency": "21"},
        {"timezone": "Invalid/NotAZone"},
    ):
        r = auth_client.put("/api/settings", json={"settings": bad_payload})
        assert r.status_code == 400, f"Expected 400 for {bad_payload}, got {r.status_code}"

    rok = auth_client.put(
        "/api/settings",
        json={"settings": {"timezone": "UTC", "default_concurrency": "12"}},
    )
    assert rok.status_code == 200
    assert rok.json()["timezone"] == "UTC"
    assert rok.json()["default_concurrency"] == "12"

    rme = auth_client.get("/api/auth/me")
    assert rme.status_code == 200
    assert rme.json()["timezone"] == "UTC"


def test_api_404_and_security_headers(client):
    for path in ("/api", "/api/nonexistent"):
        r = client.get(path)
        assert r.status_code == 404
        assert "application/json" in r.headers.get("content-type", "")
        assert r.headers.get("x-content-type-options") == "nosniff"
        assert r.headers.get("x-frame-options") == "SAMEORIGIN"
        assert r.headers.get("referrer-policy") == "strict-origin-when-cross-origin"


def test_read_task_log_tail_large_file(tmp_path: Path):
    log_path = tmp_path / "task.log"
    lines = [f"[2026-12-28 00:00:00 UTC]\tSUCCESS\tuser{i:05d}@contoso.com\t{'x' * 80}" for i in range(2500)]
    log_path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    assert log_path.stat().st_size > 200 * 1024

    tail, truncated = read_task_log_tail(str(tmp_path), limit=120)
    assert truncated is True
    assert len(tail) == 120
    assert tail == lines[-120:]


def test_guest_ext_upn_url_encoding(auth_client, create_sample_org, monkeypatch):
    org = create_sample_org()
    seen_endpoints = []

    async def fake_request(creds, method, endpoint, params=None, json_body=None, extra_headers=None, allow_404=False):
        seen_endpoints.append((method, endpoint))
        user = {"id": "guest-id", "userPrincipalName": guest_upn}
        return {"value": [user]} if endpoint == "/users" else user

    monkeypatch.setattr(graph_client, "request", fake_request)

    guest_upn = "alice_example.com#EXT#@contoso.onmicrosoft.com"
    t = auth_client.post(
        "/api/tasks",
        json={
            "name": "Guest Disable",
            "org_id": org["id"],
            "task_type": "batch_status",
            "config": {"account_enabled": False, "revoke_sessions": True},
            "upn_text": guest_upn,
        },
    ).json()
    auth_client.post(f"/api/tasks/{t['id']}/start")
    final = _wait_task_done(auth_client, t["id"])
    assert final["status"] == "completed"
    assert final["success_count"] == 1
    assert ("GET", "/users/alice_example.com%23EXT%23@contoso.onmicrosoft.com") in seen_endpoints
    assert ("PATCH", "/users/guest-id") in seen_endpoints
    assert ("POST", "/users/guest-id/revokeSignInSessions") in seen_endpoints


def test_utc_iso_timestamps_include_z_suffix(auth_client, create_sample_org, task_directory):
    org = create_sample_org()
    assert org["created_at"].endswith("Z")
    assert org["updated_at"].endswith("Z")

    dash = auth_client.get("/api/dashboard").json()
    assert len(dash["recent_logs"]) >= 1
    assert dash["recent_logs"][0]["timestamp"].endswith("Z")

    audit = auth_client.get("/api/audit-logs").json()
    assert audit["items"][0]["timestamp"].endswith("Z")

    t = auth_client.post(
        "/api/tasks",
        json={
            "name": "TZ Verify Task",
            "org_id": org["id"],
            "task_type": "batch_status",
            "config": {"account_enabled": True},
            "upn_text": "u1@contoso.com",
        },
    ).json()
    assert t["created_at"].endswith("Z")


def test_org_cache_and_invalidation(auth_client, create_sample_org, monkeypatch):
    org = create_sample_org()
    calls = {"domains": 0, "skus": 0}

    async def fake_get_all_pages(creds, endpoint, params=None, extra_headers=None, max_pages=200):
        if endpoint == "/domains":
            calls["domains"] += 1
            return [{"id": "contoso.com", "isVerified": True, "isDefault": True, "isInitial": False}]
        if endpoint == "/subscribedSkus":
            calls["skus"] += 1
            return [{"skuId": "sku-1", "skuPartNumber": "SPE_E3", "consumedUnits": 1, "prepaidUnits": {"enabled": 10}, "capabilityStatus": "Enabled"}]
        return []

    monkeypatch.setattr(graph_client, "get_all_pages", fake_get_all_pages)

    r1 = auth_client.get(f"/api/orgs/{org['id']}/domains")
    r2 = auth_client.get(f"/api/orgs/{org['id']}/domains")
    assert r1.status_code == 200 and r2.status_code == 200
    assert calls["domains"] == 1

    r3 = auth_client.get(f"/api/orgs/{org['id']}/domains?refresh=true")
    assert r3.status_code == 200
    assert calls["domains"] == 2

    auth_client.get(f"/api/orgs/{org['id']}/skus")
    auth_client.get(f"/api/orgs/{org['id']}/skus")
    assert calls["skus"] == 1

    # Updating credentials invalidates org cache
    auth_client.put(f"/api/orgs/{org['id']}", json={"client_secret": "new-secret-value"})
    auth_client.get(f"/api/orgs/{org['id']}/domains")
    assert calls["domains"] == 3


def test_task_retry_failed_and_search_and_auto_start(auth_client, create_sample_org, monkeypatch, task_directory):
    org = create_sample_org()
    state = {"fail_second": True}

    async def fake_request(creds, method, endpoint, params=None, json_body=None, extra_headers=None, allow_404=False):
        if state["fail_second"] and "id-u2" in endpoint:
            from app.services.graph_client import GraphAPIError
            raise GraphAPIError("Permission denied", status_code=403)
        return {}

    monkeypatch.setattr(graph_client, "request", fake_request)

    t = auth_client.post(
        "/api/tasks",
        json={
            "name": "Alpha Retry Demo",
            "org_id": org["id"],
            "task_type": "batch_status",
            "config": {"account_enabled": True},
            "upn_text": "u1@contoso.com\nu2@contoso.com",
            "auto_start": True,
        },
    ).json()
    final = _wait_task_done(auth_client, t["id"])
    assert final["status"] == "completed"
    assert final["success_count"] == 1
    assert final["fail_count"] == 1

    # Search filter works
    found = auth_client.get("/api/tasks?search=Alpha%20Retry").json()
    assert len(found) == 1 and found[0]["id"] == t["id"]
    empty = auth_client.get("/api/tasks?search=NonExistentXYZ").json()
    assert len(empty) == 0

    # Retry failed items
    state["fail_second"] = False
    rr = auth_client.post(f"/api/tasks/{t['id']}/retry-failed")
    assert rr.status_code == 200
    assert rr.json()["retried"] == 1

    retried_final = _wait_task_done(auth_client, t["id"])
    assert retried_final["status"] == "completed"
    assert retried_final["success_count"] == 2
    assert retried_final["fail_count"] == 0
