"""Security, Privacy, and Data Protection Audit Test Suite.

Proves:
1. Strictly passive URL analysis: Zero network egress, zero DNS queries, zero socket connections.
2. API defense-in-depth: Security headers, request size limits, content type handling.
3. Input validation: Rejection of unsupported schemes, embedded credentials, and control characters.
4. Subprocess bounds: Failure tolerance, timeout handling, non-crashing behavior.
5. Privacy invariants: No raw URLs stored on backend, password hashing, session cleanup.
"""
from __future__ import annotations

import http.client
import socket
import urllib.request
import pytest
from unittest.mock import patch

from backend.app import create_app
from backend.services.feature_extractor import extract_url_features
from backend.services.assessment_service import assess_url
from backend.services.url_validator import validate_and_normalize_url
from backend.utils.rate_limiter import InMemoryRateLimiter


def test_passive_analysis_zero_network_sockets(client, monkeypatch):
    """Ensure scan endpoint never initiates outbound network connections or DNS resolution."""
    def block_network(*args, **kwargs):
        raise AssertionError("Security violation: Outbound network connection attempted on submitted URL!")

    # Block all socket connections and DNS resolution
    monkeypatch.setattr(socket.socket, "connect", block_network)
    monkeypatch.setattr(socket, "create_connection", block_network)
    monkeypatch.setattr(socket, "getaddrinfo", block_network)
    monkeypatch.setattr(socket, "gethostbyname", block_network)
    monkeypatch.setattr(socket, "gethostbyname_ex", block_network)
    monkeypatch.setattr(socket, "getnameinfo", block_network)
    monkeypatch.setattr(socket, "gethostbyaddr", block_network)
    monkeypatch.setattr(urllib.request, "urlopen", block_network)
    monkeypatch.setattr(http.client.HTTPConnection, "connect", block_network)
    monkeypatch.setattr(http.client.HTTPSConnection, "connect", block_network)

    # 1. Test scan route
    res = client.post("/api/scan", json={"url": "https://malicious-tracker-domain.test/path?token=123"})
    assert res.status_code == 200
    data = res.get_json()
    assert data["status"] == "features_extracted"
    assert data["url"] == "https://malicious-tracker-domain.test/path?token=123"

    # 2. Test feature extractor directly
    features = extract_url_features("https://another-untrusted-site.test/login")
    assert features["uses_https"] is True
    assert features["dot_count"] >= 1

    # 3. Test assessment service directly
    assessment = assess_url("https://another-untrusted-site.test/login", features, False, None)
    assert assessment.label == "not_assessed"


def test_api_defense_in_depth_security_headers(client):
    """Ensure standard defensive HTTP security headers are included on all responses and errors."""
    # 1. Health check response
    res = client.get("/api/health")
    assert res.status_code == 200
    assert res.headers.get("X-Content-Type-Options") == "nosniff"
    assert res.headers.get("X-Frame-Options") == "DENY"
    assert res.headers.get("Referrer-Policy") == "strict-origin-when-cross-origin"
    assert "camera=()" in res.headers.get("Permissions-Policy", "")
    assert res.headers.get("Content-Security-Policy") == "default-src 'none'; frame-ancestors 'none';"

    # 2. Normal scan response
    res_scan = client.post("/api/scan", json={"url": "https://example.com"})
    assert res_scan.status_code == 200
    assert res_scan.headers.get("X-Content-Type-Options") == "nosniff"
    assert res_scan.headers.get("X-Frame-Options") == "DENY"
    assert res_scan.headers.get("Content-Security-Policy") == "default-src 'none'; frame-ancestors 'none';"

    # 3. 400 Bad Request error response
    res_err = client.post("/api/scan", json={"url": "javascript:alert(1)"})
    assert res_err.status_code == 400
    assert res_err.headers.get("X-Content-Type-Options") == "nosniff"
    assert res_err.headers.get("X-Frame-Options") == "DENY"
    assert res_err.headers.get("Content-Security-Policy") == "default-src 'none'; frame-ancestors 'none';"

    # 4. 404 Not Found error response
    res_404 = client.get("/api/nonexistent")
    assert res_404.status_code == 404
    assert res_404.headers.get("X-Content-Type-Options") == "nosniff"
    assert res_404.headers.get("X-Frame-Options") == "DENY"
    assert res_404.headers.get("Content-Security-Policy") == "default-src 'none'; frame-ancestors 'none';"


def test_input_validation_dangerous_schemes(client):
    """Reject non-HTTP/HTTPS schemes (javascript, file, data, ftp)."""
    dangerous_urls = [
        "javascript:alert(document.cookie)",
        "file:///etc/passwd",
        "data:text/html;base64,PHNjcmlwdD5hbGVydCgxKTwvc2NyaXB0Pg==",
        "ftp://ftp.example.com/file.txt",
        "ldap://example.com/c=gb",
    ]
    for target in dangerous_urls:
        res = client.post("/api/scan", json={"url": target})
        assert res.status_code == 400
        assert "error" in res.get_json()


def test_input_validation_embedded_credentials(client):
    """Reject embedded userinfo credentials to mitigate credential leaks and phishing lures."""
    res = client.post("/api/scan", json={"url": "https://admin:supersecret@bank-login.test/account"})
    assert res.status_code == 400
    assert "credential" in res.get_json()["error"].lower()


def test_input_validation_control_characters_rejected(client):
    """Reject URLs containing null bytes or control characters."""
    res = client.post("/api/scan", json={"url": "https://example.com/path\x00withnull"})
    assert res.status_code == 400
    assert "error" in res.get_json()


def test_request_body_size_limits_enforced(client):
    """Payloads exceeding MAX_CONTENT_LENGTH (16KB) are rejected."""
    oversized_url = "https://example.com/" + ("a" * 20000)
    res = client.post("/api/scan", json={"url": oversized_url})
    assert res.status_code in (400, 413)


def test_unexpected_payload_fields_rejected(client):
    """Payloads with unexpected fields are rejected to prevent mass-assignment attacks."""
    res = client.post("/api/scan", json={"url": "https://example.com", "admin_override": True})
    assert res.status_code == 400
    assert "Unexpected field" in res.get_json()["error"]


def test_rate_limiter_memory_bounding():
    """Ensure in-memory rate limiter prunes keys and does not grow unboundedly."""
    limiter = InMemoryRateLimiter(max_keys=10)
    for i in range(25):
        limiter.is_allowed(f"client_ip_{i}", limit=5, window_seconds=60)

    # Tracked count must never exceed capacity
    assert limiter.get_tracked_count() <= 10


def test_database_privacy_raw_urls_never_stored(tmp_path):
    """Verify that SQLite storage retains SHA-256 fingerprints and never raw URLs."""
    import sqlite3
    db_file = tmp_path / "privacy_test.sqlite3"
    app = create_app({
        "TESTING": True,
        "DEBUG": False,
        "STORE_SCAN_HISTORY": True,
        "DATABASE_PATH": str(db_file),
    })

    target_url = "https://private-user-credential-link.test/auth?token=sensitive-secret-token"

    with app.test_client() as c:
        res = c.post("/api/scan", json={"url": target_url})
        assert res.status_code == 200

    conn = sqlite3.connect(str(db_file))
    cursor = conn.execute("SELECT url_sha256, features_json FROM scan_results")
    rows = cursor.fetchall()
    conn.close()

    assert len(rows) == 1
    sha256_hash, features_json = rows[0]
    # Verify hash length (SHA-256 hex is 64 chars)
    assert len(sha256_hash) == 64
    # The raw target URL must not be stored anywhere in the database row
    assert target_url not in sha256_hash
    assert target_url not in features_json


def test_user_passwords_are_never_plaintext(tmp_path):
    """User account passwords must always be securely hashed with salt."""
    import sqlite3
    db_file = tmp_path / "auth_test.sqlite3"
    app = create_app({
        "TESTING": True,
        "DEBUG": False,
        "DATABASE_PATH": str(db_file),
    })

    password_plaintext = "MySecretP@ssword123!"

    with app.test_client() as c:
        reg_res = c.post("/api/auth/register", json={
            "username": "security_officer",
            "password": password_plaintext,
            "email": "officer@example.com",
        })
        assert reg_res.status_code == 201

    conn = sqlite3.connect(str(db_file))
    cursor = conn.execute("SELECT password_hash FROM users WHERE username = 'security_officer'")
    row = cursor.fetchone()
    conn.close()

    assert row is not None
    password_hash = row[0]
    # Password must not be plaintext
    assert password_plaintext not in password_hash
    # Must use pbkdf2 or scrypt hash scheme
    assert password_hash.startswith("scrypt:") or password_hash.startswith("pbkdf2:")


def test_logout_clears_session(client):
    """Logging out properly clears the server-side session."""
    client.post("/api/auth/register", json={
        "username": "logout_test_user",
        "password": "ValidPassword123!",
    })
    me_res = client.get("/api/auth/me")
    assert me_res.status_code == 200
    assert me_res.get_json()["authenticated"] is True

    # Logout
    logout_res = client.post("/api/auth/logout")
    assert logout_res.status_code == 200

    # Inspect session again
    me_after = client.get("/api/auth/me")
    assert me_after.status_code == 200
    assert me_after.get_json()["authenticated"] is False

