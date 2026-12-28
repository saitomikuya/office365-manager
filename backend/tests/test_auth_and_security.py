from app.core.security import (
    check_password_complexity,
    cipher,
    generate_strong_password,
    hash_password,
    verify_password,
)
from app.db.database import db_session
from app.db.models import AdminUser, Organization


def test_health_unauthenticated(client):
    r = client.get("/api/health")
    assert r.status_code == 200
    assert r.json()["status"] == "ok"


def test_protected_endpoint_requires_auth(client):
    assert client.get("/api/orgs").status_code == 401
    assert client.get("/api/dashboard").status_code == 401
    assert client.get("/api/tasks").status_code == 401


def test_scrypt_and_fernet(temp_env):
    hashed = hash_password("MyStrongP@ss1")
    assert hashed.startswith("scrypt$")
    assert verify_password("MyStrongP@ss1", hashed)
    assert not verify_password("wrong", hashed)

    token = cipher.encrypt("tenant-client-secret-123")
    assert "tenant-client-secret-123" not in token
    assert cipher.decrypt(token) == "tenant-client-secret-123"


def test_password_complexity_and_generator():
    ok, _ = check_password_complexity("short")
    assert not ok
    ok, _ = check_password_complexity("alllowercase1!")
    assert not ok
    for _ in range(10):
        pw = generate_strong_password(14)
        valid, err = check_password_complexity(pw)
        assert valid, f"Generated password failed complexity: {pw} ({err})"


def test_login_change_password_and_rate_limit(client):
    # Wrong password returns 401
    bad = client.post("/api/auth/login", json={"username": "admin", "password": "wrong"})
    assert bad.status_code == 401

    # Valid default login sets default password flag
    good = client.post("/api/auth/login", json={"username": "admin", "password": "admin"})
    assert good.status_code == 200
    assert good.json()["is_default_password"] is True

    me = client.get("/api/auth/me")
    assert me.status_code == 200
    assert me.json()["username"] == "admin"

    # Change password clears default flag
    chg = client.post(
        "/api/auth/change-password",
        json={
            "current_password": "admin",
            "new_password": "NewSecurePassword!9",
            "confirm_password": "NewSecurePassword!9",
        },
    )
    assert chg.status_code == 200
    assert chg.json()["is_default_password"] is False

    client.post("/api/auth/logout")
    assert client.get("/api/auth/me").status_code == 401

    # Trigger rate limiting after 10 failures
    for _ in range(10):
        r = client.post("/api/auth/login", json={"username": "admin", "password": "bad"})
        assert r.status_code == 401
    limited = client.post("/api/auth/login", json={"username": "admin", "password": "NewSecurePassword!9"})
    assert limited.status_code == 429


def test_sqlite_wal_mode_enabled(temp_env):
    with db_session() as db:
        mode = db.execute(__import__("sqlalchemy").text("PRAGMA journal_mode")).scalar()
        assert str(mode).lower() == "wal"
