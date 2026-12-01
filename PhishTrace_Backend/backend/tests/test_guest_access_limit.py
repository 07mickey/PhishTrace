"""Tests for server-enforced two-scan anonymous guest access limit."""
from __future__ import annotations

import datetime
import sqlite3
from concurrent.futures import ThreadPoolExecutor

import pytest

from backend.app import create_app
from backend.extensions import init_db


@pytest.fixture()
def guest_app(tmp_path):
    db_path = tmp_path / "guest_limit.sqlite3"
    app = create_app({
        "TESTING": True,
        "DEBUG": False,
        "DATABASE_PATH": str(db_path),
        "SECRET_KEY": "test-secret-key-for-guest-limit-verification",
        "RATE_LIMIT_ENABLED": False,
        "GUEST_SCAN_LIMIT": 2,
    })
    yield app


@pytest.fixture()
def guest_client(guest_app):
    return guest_app.test_client()


def test_guest_initial_me_issues_cookie_and_quota(guest_client):
    res = guest_client.get("/api/auth/me")
    assert res.status_code == 200
    data = res.get_json()
    assert data["authenticated"] is False
    assert data["guest_usage"] == {
        "used": 0,
        "limit": 2,
        "remaining": 2,
        "exhausted": False,
    }
    set_cookie = res.headers.get("Set-Cookie", "")
    assert "pt_guest=" in set_cookie
    assert "HttpOnly" in set_cookie
    assert "SameSite=Lax" in set_cookie


def test_guest_two_scans_allowed_third_blocked_even_after_refresh_then_unlocked_by_auth(guest_client):
    # 1. First visit
    me1 = guest_client.get("/api/auth/me").get_json()
    assert me1["guest_usage"]["remaining"] == 2

    # 2. Scan URL A -> allowed
    r1 = guest_client.post("/api/scan", json={"url": "https://example.com/one"})
    assert r1.status_code == 200
    d1 = r1.get_json()
    assert d1["guest_usage"] == {"used": 1, "limit": 2, "remaining": 1, "exhausted": False}

    # 3. Invalid URL -> 400, must NOT consume allowance
    r_bad = guest_client.post("/api/scan", json={"url": "javascript:alert(1)"})
    assert r_bad.status_code == 400

    # 4. Scan URL B -> allowed
    r2 = guest_client.post("/api/scan", json={"url": "https://example.com/two"})
    assert r2.status_code == 200
    d2 = r2.get_json()
    assert d2["guest_usage"] == {"used": 2, "limit": 2, "remaining": 0, "exhausted": True}

    # 5. Simulate page refresh via GET /api/auth/me
    me2 = guest_client.get("/api/auth/me").get_json()
    assert me2["guest_usage"] == {"used": 2, "limit": 2, "remaining": 0, "exhausted": True}

    # 6. Scan URL C -> blocked with 403
    r3 = guest_client.post("/api/scan", json={"url": "https://example.com/three"})
    assert r3.status_code == 403
    d3 = r3.get_json()
    assert d3["code"] == "GUEST_LIMIT_REACHED"
    assert d3["auth_required"] is True
    assert d3["guest_usage"]["remaining"] == 0

    # 7. Sign up / authenticate -> restores access
    reg = guest_client.post(
        "/api/auth/register",
        json={"username": "guest_upgraded", "password": "StrongPassword123!"},
    )
    assert reg.status_code == 201

    r4 = guest_client.post("/api/scan", json={"url": "https://example.com/three"})
    assert r4.status_code == 200
    assert "guest_usage" not in r4.get_json()

    # 8. Logout must NOT reset exhausted guest allowance
    guest_client.post("/api/auth/logout")
    r5 = guest_client.post("/api/scan", json={"url": "https://example.com/four"})
    assert r5.status_code == 403
    assert r5.get_json()["code"] == "GUEST_LIMIT_REACHED"


def test_failed_engine_investigation_does_not_consume_guest_scan(tmp_path):
    app = create_app({
        "TESTING": True,
        "DEBUG": False,
        "DATABASE_PATH": str(tmp_path / "failed_engine.sqlite3"),
        "ENGINE_PATH": str(tmp_path / "nonexistent_engine_binary"),
        "RATE_LIMIT_ENABLED": False,
        "GUEST_SCAN_LIMIT": 2,
    })
    c = app.test_client()

    # Unavailable engine yields not_assessed and must NOT count
    for _ in range(3):
        res = c.post("/api/scan", json={"url": "https://example.com/test"})
        assert res.status_code == 200
        body = res.get_json()
        assert body["assessment"]["label"] == "not_assessed"
        assert body["guest_usage"]["used"] == 0
        assert body["guest_usage"]["remaining"] == 2


def test_concurrent_guest_requests_cannot_exceed_allowance(guest_app):
    c = guest_app.test_client()
    # Consume 1 scan first so only 1 slot remains
    r1 = c.post("/api/scan", json={"url": "https://example.com/first"})
    assert r1.status_code == 200

    # Extract the signed pt_guest cookie header from Set-Cookie
    set_cookie = r1.headers.get("Set-Cookie", "")
    cookie_val = set_cookie.split("pt_guest=", 1)[1].split(";", 1)[0]
    cookie_header = f"pt_guest={cookie_val}"

    def fire_scan(idx: int) -> int:
        worker_client = guest_app.test_client()
        worker_client.set_cookie("pt_guest", cookie_val)
        res = worker_client.post(
            "/api/scan",
            json={"url": f"https://example.com/concurrent-{idx}"},
        )
        return res.status_code

    with ThreadPoolExecutor(max_workers=2) as pool:
        statuses = list(pool.map(fire_scan, [1, 2]))

    assert sorted(statuses) == [200, 403]


def test_expired_guest_session_rotates_cleanly(guest_app):
    c = guest_app.test_client()
    assert c.post("/api/scan", json={"url": "https://example.com/a"}).status_code == 200
    assert c.post("/api/scan", json={"url": "https://example.com/b"}).status_code == 200
    assert c.post("/api/scan", json={"url": "https://example.com/c"}).status_code == 403

    # Expire all sessions in SQLite
    past_iso = (datetime.datetime.now(datetime.timezone.utc) - datetime.timedelta(days=1)).isoformat()
    conn = sqlite3.connect(guest_app.config["DATABASE_PATH"])
    conn.execute("UPDATE guest_sessions SET expires_at = ?", (past_iso,))
    conn.commit()
    conn.close()

    # Next request rotates to a new session cleanly
    me = c.get("/api/auth/me")
    assert me.status_code == 200
    assert me.get_json()["guest_usage"]["used"] == 0
    assert me.get_json()["guest_usage"]["remaining"] == 2


def test_init_db_migrates_existing_db_with_guest_sessions(tmp_path):
    legacy_db = tmp_path / "legacy.sqlite3"
    conn = sqlite3.connect(str(legacy_db))
    conn.execute(
        "CREATE TABLE scan_results (id INTEGER PRIMARY KEY, url_sha256 TEXT, created_at TEXT, features_json TEXT, assessment TEXT)"
    )
    conn.commit()
    conn.close()

    init_db(str(legacy_db))

    conn2 = sqlite3.connect(str(legacy_db))
    tables = {r[0] for r in conn2.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()}
    conn2.close()
    assert "guest_sessions" in tables


def test_guest_scan_fails_closed_when_sqlite_unavailable():
    """Anonymous guest scans must fail closed (HTTP 503) when guest DB storage is unavailable."""
    broken_app = create_app({
        "TESTING": True,
        "DEBUG": False,
        "DATABASE_PATH": "/dev/null/unwritable/guest.sqlite3",
        "RATE_LIMIT_ENABLED": False,
        "GUEST_SCAN_LIMIT": 2,
    })
    c = broken_app.test_client()

    res = c.post("/api/scan", json={"url": "https://example.com/a"})
    assert res.status_code == 503
    body = res.get_json()
    assert body["code"] == "GUEST_STORAGE_UNAVAILABLE"
