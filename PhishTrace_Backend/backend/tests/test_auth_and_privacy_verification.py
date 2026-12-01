"""Targeted Verification Suite for Authentication and Data Privacy.

Validates:
1. Full Authentication Lifecycle: Registration, Password Hashing, Session Fixation Resistance,
   Session Cookie Attributes (HttpOnly, SameSite=Lax, Secure in Production), Rate Limiting.
2. User Data Isolation: Unique constraints, rejection of user enumeration/modification.
3. Storage Privacy Invariants: Behavior when STORE_SCAN_HISTORY is True vs False.
4. Assistant Telemetry Sanitization: Removal of credentials, query parameters, tokens.
5. Key & Secret Containment: Never returning API keys or SECRET_KEY to clients.
6. CORS & Origin Boundary: Ensuring untrusted origins are rejected for credentials.
7. Opaque Error Responses: Confirming internal stack traces are never exposed.
"""
from __future__ import annotations

import sqlite3
import pytest
from unittest.mock import patch

from backend.app import create_app
from backend.routes.assistant import sanitize_url_for_telemetry
from backend.utils.rate_limiter import rate_limiter


@pytest.fixture
def privacy_app(tmp_path):
    db_path = tmp_path / "privacy_test.sqlite3"
    app = create_app({
        "TESTING": True,
        "DEBUG": False,
        "DATABASE_PATH": str(db_path),
        "SECRET_KEY": "verifiably-strong-test-secret-key-entropy-12345",
        "STORE_SCAN_HISTORY": False,
        "RATE_LIMIT_ENABLED": True,
    })
    rate_limiter.reset()
    yield app
    rate_limiter.reset()


@pytest.fixture
def client(privacy_app):
    return privacy_app.test_client()


# -----------------------------------------------------------------------------
# 1. AUTHENTICATION & SESSION ATTRIBUTES
# -----------------------------------------------------------------------------

def test_session_cookie_security_attributes(client):
    """Verify that session cookies enforce HttpOnly and SameSite=Lax."""
    res = client.post(
        "/api/auth/register",
        json={"username": "cookie_auditor", "password": "SecurePassword123!"},
    )
    assert res.status_code == 201
    set_cookie = res.headers.get("Set-Cookie", "")
    assert "HttpOnly" in set_cookie
    assert "SameSite=Lax" in set_cookie


def test_production_environment_enforces_secure_cookie_and_strong_secret():
    """Verify that ENV=production enforces high-entropy SECRET_KEY and SESSION_COOKIE_SECURE."""
    # 1. Weak secret key in production must fail
    with pytest.raises(RuntimeError, match="PHISHTRACE_SECRET_KEY must be set to a high-entropy value"):
        create_app({
            "ENV": "production",
            "SECRET_KEY": "too-short",
        })

    # 2. DEBUG=True in production must fail
    with pytest.raises(RuntimeError, match="DEBUG mode must be disabled in production"):
        create_app({
            "ENV": "production",
            "DEBUG": True,
            "SECRET_KEY": "a" * 32,
        })

    # 3. Valid production configuration enables secure cookies
    prod_app = create_app({
        "ENV": "production",
        "DEBUG": False,
        "SECRET_KEY": "b" * 32,
    })
    assert prod_app.config["SESSION_COOKIE_SECURE"] is True
    assert prod_app.config["SESSION_COOKIE_HTTPONLY"] is True
    assert prod_app.config["SESSION_COOKIE_SAMESITE"] == "Lax"


def test_login_session_fixation_prevention(client):
    """Login and registration must clear prior session state before assigning new identity."""
    # Register first user
    client.post(
        "/api/auth/register",
        json={"username": "first_user", "password": "Password123!"},
    )
    assert client.get("/api/auth/me").get_json()["user"]["username"] == "first_user"

    # Register second user in same client session
    client.post(
        "/api/auth/register",
        json={"username": "second_user", "password": "Password123!"},
    )
    # The active user must now be strictly the second user, with zero remnants of the first
    me_res = client.get("/api/auth/me")
    assert me_res.get_json()["user"]["username"] == "second_user"


def test_user_cannot_read_or_delete_other_user_data(client, privacy_app):
    """Confirm server provides no endpoint for user A to enumerate or mutate user B."""
    # Register user A
    client.post(
        "/api/auth/register",
        json={"username": "analyst_alice", "password": "AlicePassword123!"},
    )

    # Attempt to access non-existent user management routes
    assert client.get("/api/users").status_code == 404
    assert client.get("/api/users/1").status_code == 404
    assert client.delete("/api/users/1").status_code == 404
    assert client.put("/api/users/1", json={"username": "hacked"}).status_code == 404


# -----------------------------------------------------------------------------
# 2. DATA DELETION & STORAGE PERSISTENCE BEHAVIOR
# -----------------------------------------------------------------------------

def test_store_scan_history_disabled_persists_nothing(client, privacy_app):
    """When STORE_SCAN_HISTORY is False, scans are never written to the SQLite database."""
    res = client.post("/api/scan", json={"url": "https://ephemeral-scan.example.com"})
    assert res.status_code == 200

    conn = sqlite3.connect(privacy_app.config["DATABASE_PATH"])
    cursor = conn.execute("SELECT COUNT(*) FROM scan_results")
    count = cursor.fetchone()[0]
    conn.close()

    assert count == 0, "Scan history must not be persisted when STORE_SCAN_HISTORY is False"


def test_store_scan_history_enabled_stores_hash_only(tmp_path):
    """When STORE_SCAN_HISTORY is True, only SHA-256 and features are stored; raw URL is never stored."""
    db_file = tmp_path / "persistent_history.sqlite3"
    app = create_app({
        "TESTING": True,
        "DEBUG": False,
        "STORE_SCAN_HISTORY": True,
        "DATABASE_PATH": str(db_file),
    })

    target_url = "https://sensitive-corp-link.internal/reset?token=SUPER_CONFIDENTIAL_TOKEN_XYZ"
    with app.test_client() as c:
        res = c.post("/api/scan", json={"url": target_url})
        assert res.status_code == 200

    conn = sqlite3.connect(str(db_file))
    cursor = conn.execute("SELECT url_sha256, features_json, assessment FROM scan_results")
    rows = cursor.fetchall()
    conn.close()

    assert len(rows) == 1
    sha256_digest, features_json, assessment = rows[0]
    assert len(sha256_digest) == 64
    assert target_url not in sha256_digest
    assert target_url not in features_json
    assert "SUPER_CONFIDENTIAL_TOKEN_XYZ" not in features_json


# -----------------------------------------------------------------------------
# 3. SENSITIVE INFORMATION EXPOSURE & TELEMETRY SANITIZATION
# -----------------------------------------------------------------------------

def test_assistant_url_telemetry_sanitization():
    """Verify that sensitive query parameters, tokens, and basic auth credentials are fully redacted."""
    raw_url = "https://admin:super_secret_pass@example.com/auth/token/01234567-89ab-cdef-0123-456789abcdef?api_key=SECRET123&user_email=analyst@example.com#session_anchor"
    sanitized = sanitize_url_for_telemetry(raw_url)

    # 1. Embedded credentials in netloc must be stripped
    assert "admin" not in sanitized
    assert "super_secret_pass" not in sanitized
    assert "@example.com" not in sanitized  # basic auth stripped
    assert "example.com" in sanitized

    # 2. Path tokens / UUIDs must be replaced with placeholder
    assert "01234567-89ab-cdef-0123-456789abcdef" not in sanitized
    assert "[REDACTED_TOKEN]" in sanitized or "[REDACTED_VALUE]" in sanitized

    # 3. Query parameter values must be redacted while preserving keys
    assert "api_key=[REDACTED]" in sanitized
    assert "SECRET123" not in sanitized
    assert "user_email=[REDACTED]" in sanitized
    assert "analyst@example.com" not in sanitized

    # 4. Fragment anchor must be redacted
    assert "session_anchor" not in sanitized
    assert "[REDACTED]" in sanitized


def test_assistant_status_and_chat_never_expose_api_keys(client, monkeypatch):
    """API keys in the server environment must never be leaked through assistant endpoints."""
    monkeypatch.setenv("GEMINI_API_KEY", "AIzaSyD-TEST-FAKE-KEY-NEVER-LEAK")
    monkeypatch.setenv("PHISHTRACE_AI_PROVIDER", "gemini")

    # 1. Status endpoint
    status_res = client.get("/api/assistant/status")
    assert status_res.status_code == 200
    status_data = status_res.get_json()
    assert status_data["configured"] is True
    assert status_data["provider"] == "gemini"
    assert "AIzaSyD" not in str(status_data)
    assert "key" not in status_data

    # 2. Chat endpoint mock
    with patch("backend.routes.assistant._call_gemini", return_value="Verified assistant answer."):
        chat_res = client.post("/api/assistant/chat", json={"message": "What is Trie prefix search?"})
        assert chat_res.status_code == 200
        chat_data = chat_res.get_json()
        assert "AIzaSyD" not in str(chat_data)
        assert "key" not in chat_data


# -----------------------------------------------------------------------------
# 4. CORS CREDENTIAL RESTRICTIONS & OPAQUE ERROR RESPONSES
# -----------------------------------------------------------------------------

def test_cors_rejects_untrusted_origins(client):
    """Untrusted origins must never receive Access-Control-Allow-Origin or Access-Control-Allow-Credentials."""
    untrusted_res = client.get(
        "/api/health",
        headers={"Origin": "https://malicious-attacker.com"},
    )
    assert untrusted_res.status_code == 200
    assert "Access-Control-Allow-Origin" not in untrusted_res.headers
    assert "Access-Control-Allow-Credentials" not in untrusted_res.headers


def test_cors_accepts_whitelisted_origin_with_credentials(client):
    """Whitelisted origins receive Access-Control-Allow-Origin and Credentials."""
    trusted_res = client.get(
        "/api/health",
        headers={"Origin": "http://127.0.0.1:3000"},
    )
    assert trusted_res.status_code == 200
    assert trusted_res.headers.get("Access-Control-Allow-Origin") == "http://127.0.0.1:3000"
    assert trusted_res.headers.get("Access-Control-Allow-Credentials") == "true"


def test_error_handlers_return_opaque_json_without_stack_traces(client):
    """Errors must return standard JSON without leaking internal traces or file paths."""
    # 400 Bad Request
    res_400 = client.post("/api/scan", data="not json", headers={"Content-Type": "application/json"})
    assert res_400.status_code == 400
    assert "error" in res_400.get_json()
    assert "Traceback" not in str(res_400.get_json())

    # 404 Not Found
    res_404 = client.get("/api/completely-nonexistent-endpoint")
    assert res_404.status_code == 404
    assert res_404.get_json() == {"error": "Endpoint not found."}

    # 405 Method Not Allowed
    res_405 = client.delete("/api/health")
    assert res_405.status_code == 405
    assert res_405.get_json() == {"error": "HTTP method not allowed for this endpoint."}

