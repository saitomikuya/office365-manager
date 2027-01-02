import sys
from pathlib import Path
from typing import Any, Callable, Dict, Optional

import pytest
from fastapi.testclient import TestClient

BACKEND_DIR = Path(__file__).resolve().parent.parent
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

from app.config import settings
from app.core.security import (
    login_rate_limiter,
    public_check_rate_limiter,
    public_invalid_code_rate_limiter,
    public_submit_rate_limiter,
)
from app.db.init_db import init_db
from app.main import app
from app.services.cache import org_cache, user_cache, role_cache
from app.services.graph_client import graph_client


@pytest.fixture()
def temp_env(tmp_path: Path, monkeypatch):
    """Isolate DATA_DIR, master key, and SQLite DB per test."""
    data_dir = tmp_path / "data"
    monkeypatch.setattr(settings, "data_dir", data_dir)
    monkeypatch.setattr(settings, "_encryption_key", None)
    monkeypatch.setattr(settings, "_secret_key", None)
    monkeypatch.setattr(settings, "admin_username", "admin")
    monkeypatch.setattr(settings, "admin_password", "admin")
    monkeypatch.delenv("ENCRYPTION_KEY", raising=False)
    monkeypatch.delenv("SECRET_KEY", raising=False)
    login_rate_limiter._failures.clear()
    public_check_rate_limiter._failures.clear()
    public_invalid_code_rate_limiter._failures.clear()
    public_submit_rate_limiter._failures.clear()
    graph_client._token_cache.clear()
    graph_client._token_failures.clear()
    graph_client._token_locks.clear()
    org_cache.clear()
    user_cache.clear()
    role_cache.clear()

    init_db()
    yield data_dir


@pytest.fixture()
def client(temp_env):
    with TestClient(app) as tc:
        yield tc


@pytest.fixture()
def auth_client(client: TestClient) -> TestClient:
    resp = client.post("/api/auth/login", json={"username": "admin", "password": "admin"})
    assert resp.status_code == 200, resp.text
    pw = "Test-Workspace#18"
    change = client.post("/api/auth/change-password", json={"current_password":"admin","new_password":pw,"confirm_password":pw})
    assert change.status_code == 200
    assert client.post("/api/auth/login", json={"username":"admin","password":pw}).status_code == 200
    return client


@pytest.fixture()
def create_sample_org(auth_client: TestClient) -> Callable[..., Dict[str, Any]]:
    seq = {"n": 0}

    def _create(
        name: str = "Test Global Org",
        cloud_env: str = "global",
        tenant_id: Optional[str] = None,
        client_id: Optional[str] = None,
    ) -> Dict[str, Any]:
        seq["n"] += 1
        n = seq["n"]
        default_tid = "11111111-1111-1111-1111-111111111111" if n == 1 else f"11111111-1111-1111-1111-{n:012d}"
        default_cid = "22222222-2222-2222-2222-222222222222" if n == 1 else f"22222222-2222-2222-2222-{n:012d}"
        resp = auth_client.post(
            "/api/orgs",
            json={
                "name": name,
                "cloud_env": cloud_env,
                "tenant_id": tenant_id or default_tid,
                "client_id": client_id or default_cid,
                "client_secret": "super-secret-value-xyz",
                "notes": "integration test",
            },
        )
        assert resp.status_code == 200, resp.text
        return resp.json()

    return _create


@pytest.fixture()
def task_directory(monkeypatch):
    """Isolate task unit tests from Graph. test_task_dispatch covers the real resolver."""
    users = {}

    async def resolve(creds, upns):
        rows = []
        for upn in upns:
            uid = "id-" + upn.split("@")[0]
            row = {"id": uid, "userPrincipalName": upn, "usageLocation": "",
                   "assignedLicenses": [{"skuId": "sku-old"}],
                   "licenseAssignmentStates": [{"skuId": "sku-old", "assignedByGroup": None}]}
            users[uid] = row
            rows.append(row)
        return rows

    async def by_id(creds, ids, fields):
        return {uid: users[uid] for uid in ids if uid in users}

    monkeypatch.setattr("app.api.tasks.resolve_login_names", resolve)
    monkeypatch.setattr("app.services.task_engine._read_by_id", by_id)
    return users
