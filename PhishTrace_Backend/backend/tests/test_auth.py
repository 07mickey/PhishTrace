"""Unit tests for PhishTrace authentication endpoints."""
from __future__ import annotations

import pytest

from backend.app import create_app
from backend.utils.rate_limiter import rate_limiter


@pytest.fixture
def auth_app(tmp_path):
    db_path = tmp_path / "test_auth.sqlite3"
    app = create_app({
        "TESTING": True,
        "DATABASE_PATH": str(db_path),
        "SECRET_KEY": "test-secret-key-for-unit-testing",
        "RATE_LIMIT_ENABLED": True,
    })
    rate_limiter.reset()
    yield app
    rate_limiter.reset()


@pytest.fixture
def client(auth_app):
    return auth_app.test_client()


def test_unauthenticated_status(client):
    """GET /api/auth/me should return authenticated=False for new client."""
    res = client.get("/api/auth/me")
    assert res.status_code == 200
    data = res.get_json()
    assert data["authenticated"] is False
    assert data["user"] is None


def test_register_success(client):
    """POST /api/auth/register should create user and establish session."""
    res = client.post(
        "/api/auth/register",
        json={
            "username": "forensic_analyst",
            "password": "ValidPassword123!",
            "email": "analyst@example.com",
        },
    )
    assert res.status_code == 201
    data = res.get_json()
    assert data["status"] == "ok"
    assert data["user"]["username"] == "forensic_analyst"
    assert data["user"]["email"] == "analyst@example.com"
    assert "password" not in data["user"]
    assert "password_hash" not in data["user"]

    # Verify session is established
    me_res = client.get("/api/auth/me")
    assert me_res.status_code == 200
    me_data = me_res.get_json()
    assert me_data["authenticated"] is True
    assert me_data["user"]["username"] == "forensic_analyst"


def test_register_duplicate_username(client):
    """Registering with an existing username should return 409 Conflict."""
    client.post(
        "/api/auth/register",
        json={"username": "unique_user", "password": "Password123!"},
    )
    res = client.post(
        "/api/auth/register",
        json={"username": "unique_user", "password": "Password123!"},
    )
    assert res.status_code == 409
    assert "already exists" in res.get_json()["error"]


def test_register_invalid_inputs(client):
    """Validation errors should return 400 with clear message."""
    # Password too short (<8)
    res1 = client.post(
        "/api/auth/register",
        json={"username": "short_pw_user", "password": "123"},
    )
    assert res1.status_code == 400
    assert "at least 8 characters" in res1.get_json()["error"]

    # Username too short (<3)
    res2 = client.post(
        "/api/auth/register",
        json={"username": "ab", "password": "ValidPassword123!"},
    )
    assert res2.status_code == 400
    assert "3-30 characters" in res2.get_json()["error"]

    # Username with invalid special characters
    res3 = client.post(
        "/api/auth/register",
        json={"username": "user!@#$%", "password": "ValidPassword123!"},
    )
    assert res3.status_code == 400
    assert "contain only letters" in res3.get_json()["error"]

    # Missing username or password
    res4 = client.post("/api/auth/register", json={})
    assert res4.status_code == 400


def test_login_success(client):
    """Logging in with correct credentials returns 200 and sets session."""
    client.post(
        "/api/auth/register",
        json={"username": "valid_user", "password": "StrongPassword123!"},
    )
    # Log out first
    client.post("/api/auth/logout")

    # Now login
    res = client.post(
        "/api/auth/login",
        json={"username": "valid_user", "password": "StrongPassword123!"},
    )
    assert res.status_code == 200
    data = res.get_json()
    assert data["status"] == "ok"
    assert data["user"]["username"] == "valid_user"

    # Verify session persists
    me_res = client.get("/api/auth/me")
    assert me_res.status_code == 200
    assert me_res.get_json()["authenticated"] is True


def test_login_incorrect_password(client):
    """Wrong password returns 401 Unauthorized without leaking password details."""
    client.post(
        "/api/auth/register",
        json={"username": "safe_user", "password": "CorrectPassword123!"},
    )
    client.post("/api/auth/logout")

    res = client.post(
        "/api/auth/login",
        json={"username": "safe_user", "password": "WrongPassword999!"},
    )
    assert res.status_code == 401
    assert "Invalid username or password" in res.get_json()["error"]

    # Session should not be active
    me_res = client.get("/api/auth/me")
    assert me_res.get_json()["authenticated"] is False


def test_login_nonexistent_user(client):
    """Non-existent user returns 401 Unauthorized identically to wrong password."""
    res = client.post(
        "/api/auth/login",
        json={"username": "does_not_exist", "password": "RandomPassword123!"},
    )
    assert res.status_code == 401
    assert "Invalid username or password" in res.get_json()["error"]


def test_logout(client):
    """POST /api/auth/logout terminates the server-managed session."""
    client.post(
        "/api/auth/register",
        json={"username": "session_user", "password": "Password123!"},
    )
    # Verify currently authenticated
    assert client.get("/api/auth/me").get_json()["authenticated"] is True

    # Logout
    logout_res = client.post("/api/auth/logout")
    assert logout_res.status_code == 200
    assert logout_res.get_json()["status"] == "ok"

    # Verify now unauthenticated
    assert client.get("/api/auth/me").get_json()["authenticated"] is False


def test_auth_rate_limiting(client):
    """Exceeding 10 login attempts should return HTTP 429."""
    for _ in range(10):
        client.post(
            "/api/auth/login",
            json={"username": "attacker", "password": "bad_password"},
        )
    # 11th request triggers rate limit
    blocked = client.post(
        "/api/auth/login",
        json={"username": "attacker", "password": "bad_password"},
    )
    assert blocked.status_code == 429
    assert "Too many failed login attempts" in blocked.get_json()["error"]

