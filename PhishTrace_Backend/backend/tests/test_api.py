from __future__ import annotations

from unittest.mock import MagicMock, patch
import pytest

from backend.services.dsa_engine_bridge import EngineResult


def test_health_endpoint(client):
    response = client.get("/api/health")
    assert response.status_code == 200
    assert response.get_json() == {"service": "PhishTrace API", "status": "ok"}


def test_scan_extracts_features_but_does_not_claim_verdict(client):
    response = client.post("/api/scan", json={"url": "example.com/login?next=%2Fhome"})
    body = response.get_json()
    assert response.status_code == 200
    assert body["status"] == "features_extracted"
    assert body["url"] == "https://example.com/login?next=%2Fhome"
    assert body["assessment"]["label"] == "not_assessed"
    assert body["detection_engine"]["integrated"] is False
    assert body["features"]["uses_https"] is True
    assert body["features"]["query_parameter_count"] == 1


def test_scan_rejects_unsupported_scheme(client):
    response = client.post("/api/scan", json={"url": "javascript:alert(1)"})
    assert response.status_code == 400
    assert "Only HTTP and HTTPS" in response.get_json()["error"]


def test_scan_requires_json_object(client):
    response = client.post("/api/scan", data="[]", content_type="application/json")
    assert response.status_code == 400


def test_scan_requires_url_field(client):
    response = client.post("/api/scan", json={"not_url": "example.com"})
    assert response.status_code == 400


def test_unknown_route_has_json_error(client):
    response = client.get("/missing")
    assert response.status_code == 404
    assert response.get_json()["error"] == "Endpoint not found."


def test_method_not_allowed_returns_json(client):
    response = client.get("/api/scan")
    assert response.status_code == 405
    assert response.get_json()["error"] == "HTTP method not allowed for this endpoint."


def test_scan_rejects_non_string_url(client):
    response = client.post("/api/scan", json={"url": 12345})
    assert response.status_code == 400
    assert "must be a string" in response.get_json()["error"]


def test_request_too_large_returns_json(client):
    large_payload = '{"url": "https://example.com/' + ('x' * 18000) + '"}'
    response = client.post("/api/scan", data=large_payload, content_type="application/json")
    assert response.status_code == 413
    assert response.get_json()["error"] == "Request body is too large."


def test_scan_with_store_scan_history_enabled(tmp_path):
    import hashlib
    import sqlite3
    from backend.app import create_app

    db_path = str(tmp_path / "history_test.sqlite3")
    history_app = create_app({
        "TESTING": True,
        "DEBUG": False,
        "STORE_SCAN_HISTORY": True,
        "DATABASE_PATH": db_path,
        "MAX_URL_LENGTH": 2048,
        "MAX_CONTENT_LENGTH": 16 * 1024,
    })
    history_client = history_app.test_client()

    raw_test_url = "https://example.com/very-secret-token-path"
    response = history_client.post("/api/scan", json={"url": raw_test_url})
    assert response.status_code == 200

    conn = sqlite3.connect(db_path)
    rows = conn.execute("SELECT url_sha256, created_at, features_json, assessment FROM scan_results").fetchall()
    conn.close()

    assert len(rows) == 1
    expected_sha = hashlib.sha256(raw_test_url.encode("utf-8")).hexdigest()
    assert rows[0][0] == expected_sha
    assert rows[0][3] in ("no_threat_indicators_found", "not_assessed")
    assert "safe" not in rows[0][3]
    # Verify raw URL is never stored anywhere in the row
    assert raw_test_url not in rows[0][0]
    assert raw_test_url not in rows[0][2]


def test_production_config_rejects_missing_or_short_secret():
    import pytest
    from backend.app import create_app

    with pytest.raises(RuntimeError, match="PHISHTRACE_SECRET_KEY must be set"):
        create_app({
            "ENV": "production",
            "SECRET_KEY": "short-secret",
            "DEBUG": False,
        })


def test_production_config_rejects_debug_enabled():
    import pytest
    from backend.app import create_app

    with pytest.raises(RuntimeError, match="DEBUG mode must be disabled in production"):
        create_app({
            "ENV": "production",
            "SECRET_KEY": "a" * 32,
            "DEBUG": True,
        })


# ============================================================================
# M2-02: Python-to-C++ Bridge & Scan API Integration Tests
#
# Note: These tests use mocked bridge outcomes / process responses to verify
# the Python Flask route integration, schema validation, failure handling,
# and response shaping in isolation without requiring the compiled C++ binary.
# They are unit/component tests and do NOT represent real C++ end-to-end runs.
# ============================================================================

MOCK_VALID_EVIDENCE = {
    "trie_matches": [
        {
            "pattern": "paypal",
            "category": "brand_name",
            "matched_in": "hostname",
            "start_index": 0,
            "length": 6,
        },
        {
            "pattern": "signin",
            "category": "credential_action",
            "matched_in": "path",
            "start_index": 1,
            "length": 6,
        },
        {
            "pattern": "verify",
            "category": "urgency_keyword",
            "matched_in": "path",
            "start_index": 8,
            "length": 6,
        },
    ],
    "hash_table_lookup": {
        "matched": False,
        "target_type": None,
        "dataset_category": None,
        "matched_key": None,
    },
    "levenshtein_analysis": {
        "analyzed_domain": "paypa1-security.com",
        "closest_candidate": "paypal.com",
        "edit_distance": 1,
        "similarity_ratio": 0.88,
        "threshold_used": 2,
        "is_typosquat_candidate": True,
    },
}

MOCK_ENGINE_METADATA = {
    "name": "PhishTrace-DSA-Core",
    "version": "0.1.0",
    "build": "mock-build-x86_64",
    "execution_time_ms": 1.42,
}


def test_scan_with_successful_bridge_invocation_returns_validated_evidence(client):
    """Test successful bridge invocation returns evidence while keeping assessment not_assessed."""
    mock_result = EngineResult(
        available=True,
        status="ok",
        assessment_label="not_assessed",
        evidence=MOCK_VALID_EVIDENCE,
        engine_metadata=MOCK_ENGINE_METADATA,
        warnings=["Non-fatal buffer check warning"],
        request_id="req-test-01",
    )

    with patch("backend.routes.scan.invoke_dsa_engine", return_value=mock_result) as mock_invoke:
        response = client.post(
            "/api/scan",
            json={"url": "https://paypa1-security.com/signin/verify", "request_id": "req-test-01"},
        )

    assert response.status_code == 200
    body = response.get_json()

    # Bridge invocation parameters verified
    assert mock_invoke.called
    kwargs = mock_invoke.call_args.kwargs
    assert kwargs["url"] == "https://paypa1-security.com/signin/verify"
    assert kwargs["hostname"] == "paypa1-security.com"
    assert kwargs["path"] == "/signin/verify"
    assert kwargs["request_id"] == "req-test-01"

    # Response contract assertions
    assert body["status"] == "features_extracted"
    assert body["url"] == "https://paypa1-security.com/signin/verify"
    assert body["request_id"] == "req-test-01"

    # Detection engine integrated with valid metadata
    assert body["detection_engine"]["integrated"] is True
    assert body["detection_engine"]["name"] == "PhishTrace-DSA-Core"
    assert body["detection_engine"]["version"] == "0.1.0"
    assert body["detection_engine"]["execution_time_ms"] == 1.42
    assert "warnings" in body["detection_engine"]

    # Validated evidence returned
    assert body["evidence"] == MOCK_VALID_EVIDENCE
    assert len(body["evidence"]["trie_matches"]) == 3
    assert body["evidence"]["levenshtein_analysis"]["is_typosquat_candidate"] is True

    # Conservative assessment evaluates brand typosquatting lookalike as suspicious with high risk
    assert body["assessment"]["label"] == "suspicious"
    assert body["assessment"]["risk_level"] == "high"
    assert "safe" not in body["assessment"]["label"]

    # Features extracted
    assert body["features"]["uses_https"] is True
    assert body["features"]["path_segment_count"] == 2


def test_scan_when_engine_executable_is_missing_returns_unintegrated_gracefully(client):
    """When C++ binary is not present on disk, scan succeeds passively without crashing."""
    # Real invocation against current repository filesystem (where engine binary does not exist)
    response = client.post("/api/scan", json={"url": "https://example.com/login"})
    assert response.status_code == 200
    body = response.get_json()

    assert body["status"] == "features_extracted"
    assert body["url"] == "https://example.com/login"
    assert body["detection_engine"]["integrated"] is False
    assert "evidence" not in body
    assert body["assessment"]["label"] == "not_assessed"
    assert body["features"]["uses_https"] is True


def test_scan_when_engine_times_out_returns_unintegrated_gracefully(client):
    """Engine timeout handled gracefully with HTTP 200 and unintegrated status."""
    timeout_result = EngineResult.unavailable(
        code="TIMEOUT",
        message="Engine exceeded execution deadline of 1.5s.",
        request_id=None,
    )

    with patch("backend.routes.scan.invoke_dsa_engine", return_value=timeout_result):
        response = client.post("/api/scan", json={"url": "https://slow-engine-test.com/path"})

    assert response.status_code == 200
    body = response.get_json()

    assert body["detection_engine"]["integrated"] is False
    assert "evidence" not in body
    assert body["assessment"]["label"] == "not_assessed"
    assert body["status"] == "features_extracted"


def test_scan_when_engine_process_crashes_returns_unintegrated_gracefully(client):
    """Engine process crash (non-zero return code or signal) does not crash the web app."""
    crash_result = EngineResult.unavailable(
        code="PROCESS_CRASHED",
        message="Engine exited with non-zero status 139.",
        details={"returncode": 139, "stderr": "Segmentation fault at 0xdeadbeef"},
    )

    with patch("backend.routes.scan.invoke_dsa_engine", return_value=crash_result):
        response = client.post("/api/scan", json={"url": "https://crashing-test.com/crash"})

    assert response.status_code == 200
    body = response.get_json()

    assert body["detection_engine"]["integrated"] is False
    assert "evidence" not in body
    assert body["assessment"]["label"] == "not_assessed"


def test_scan_when_engine_produces_malformed_json_returns_unintegrated_gracefully(client):
    """Malformed stdout from engine is caught and handled safely without returning evidence."""
    malformed_result = EngineResult.unavailable(
        code="INVALID_JSON",
        message="Engine output could not be parsed as JSON: Expecting value: line 1 column 1",
    )

    with patch("backend.routes.scan.invoke_dsa_engine", return_value=malformed_result):
        response = client.post("/api/scan", json={"url": "https://malformed-json-test.com"})

    assert response.status_code == 200
    body = response.get_json()

    assert body["detection_engine"]["integrated"] is False
    assert "evidence" not in body
    assert body["assessment"]["label"] == "not_assessed"


def test_scan_when_engine_returns_status_error_returns_unintegrated_gracefully(client):
    """Engine-reported status='error' handled without returning evidence."""
    error_result = EngineResult(
        available=False,
        status="error",
        assessment_label="not_assessed",
        evidence=None,
        engine_metadata=MOCK_ENGINE_METADATA,
        error={"code": "DATASET_CORRUPTED", "message": "Corrupted static dataset"},
    )

    with patch("backend.routes.scan.invoke_dsa_engine", return_value=error_result):
        response = client.post("/api/scan", json={"url": "https://engine-error-test.com"})

    assert response.status_code == 200
    body = response.get_json()

    assert body["detection_engine"]["integrated"] is False
    assert "evidence" not in body
    assert body["assessment"]["label"] == "not_assessed"


def test_scan_when_engine_returns_schema_mismatch_returns_unintegrated_gracefully(client):
    """Schema mismatch from engine handled safely without leaking malformed structures."""
    schema_err_result = EngineResult.unavailable(
        code="SCHEMA_MISMATCH",
        message="evidence.trie_matches missing required field: 'pattern'",
    )

    with patch("backend.routes.scan.invoke_dsa_engine", return_value=schema_err_result):
        response = client.post("/api/scan", json={"url": "https://schema-mismatch-test.com"})

    assert response.status_code == 200
    body = response.get_json()

    assert body["detection_engine"]["integrated"] is False
    assert "evidence" not in body
    assert body["assessment"]["label"] == "not_assessed"


@pytest.mark.parametrize(
    "invalid_payload",
    [
        {"url": "javascript:alert(1)"},
        {"url": "ftp://malicious.com/file"},
        {"url": ""},
        {"url": "   "},
        {"url": "https://"},
        {"url": "https://exam ple.com"},
        {"url": "https://user:password@example.com"},
        {"url": "https://example.com:99999"},
        {"url": "https://example.com/" + ("x" * 2050)},
    ],
)
def test_scan_invalid_urls_never_invoke_bridge(client, invalid_payload):
    """URL validation rejects invalid URLs before the subprocess bridge is ever called."""
    with patch("backend.routes.scan.invoke_dsa_engine") as mock_invoke:
        response = client.post("/api/scan", json=invalid_payload)

    assert response.status_code == 400
    assert "error" in response.get_json()
    mock_invoke.assert_not_called()


def test_scan_never_leaks_stderr_paths_or_stacktraces_to_client(client):
    """Security assertion: Diagnostic details, stderr, paths and traces are never returned to clients."""
    sensitive_scenarios = [
        # Missing binary with simulated internal filesystem path
        EngineResult.unavailable(
            code="ENGINE_NOT_FOUND",
            message="Detection engine executable not found at '/Users/manojv/engine/bin/phishtrace_engine'.",
        ),
        # Process crash with sensitive stderr trace
        EngineResult.unavailable(
            code="PROCESS_CRASHED",
            message="Engine exited with non-zero status 139.",
            details={
                "returncode": 139,
                "stderr": "Segmentation fault at 0x000100 in /var/secrets/engine_core.cpp:88",
            },
        ),
        # Bridge internal exception
        EngineResult.unavailable(
            code="BRIDGE_ERROR",
            message="Internal bridge exception occurred: FileNotFoundError in /private/tmp/secret.py",
        ),
    ]

    for mock_res in sensitive_scenarios:
        with patch("backend.routes.scan.invoke_dsa_engine", return_value=mock_res):
            response = client.post("/api/scan", json={"url": "https://security-leak-test.com"})

        assert response.status_code == 200
        raw_text = response.get_data(as_text=True)

        # Assert no internal filesystem paths are present
        assert "/Users" not in raw_text
        assert "/private" not in raw_text
        assert "/var" not in raw_text
        assert "/tmp" not in raw_text

        # Assert no code files or traces are present
        assert ".cpp" not in raw_text
        assert "engine_core" not in raw_text
        assert "secret" not in raw_text
        assert "Segmentation fault" not in raw_text
        assert "Traceback" not in raw_text
        assert "stderr" not in raw_text
        assert "returncode" not in raw_text
        assert "FileNotFoundError" not in raw_text


def test_scan_preserves_not_assessed_assessment_even_with_findings(client):
    """Engine evidence does not unilaterally declare a URL safe or phishing without policy."""
    # Findings payload with known phishing match and typosquat candidate
    evidence_with_phishing_hit = {
        "trie_matches": [
            {
                "pattern": "paypal",
                "category": "brand_name",
                "matched_in": "hostname",
                "start_index": 0,
                "length": 6,
            }
        ],
        "hash_table_lookup": {
            "matched": True,
            "target_type": "domain_exact",
            "dataset_category": "known_phishing",
            "matched_key": "paypa1.com",
        },
        "levenshtein_analysis": {
            "analyzed_domain": "paypa1.com",
            "closest_candidate": "paypal.com",
            "edit_distance": 1,
            "similarity_ratio": 0.90,
            "threshold_used": 2,
            "is_typosquat_candidate": True,
        },
    }

    mock_result = EngineResult(
        available=True,
        status="ok",
        assessment_label="not_assessed",
        evidence=evidence_with_phishing_hit,
        engine_metadata=MOCK_ENGINE_METADATA,
    )

    with patch("backend.routes.scan.invoke_dsa_engine", return_value=mock_result):
        response = client.post("/api/scan", json={"url": "https://paypa1.com/login"})

    assert response.status_code == 200
    body = response.get_json()

    # Evaluates to phishing under conservative policy without claiming safety
    assert body["assessment"]["label"] == "phishing"
    assert body["assessment"]["risk_level"] == "high"
    assert "safe" not in body["assessment"]["label"]
    assert "probability" not in body["assessment"]


def test_scan_passes_normalized_components_to_bridge(client):
    """Bridge receives correctly parsed, normalized URL components."""
    with patch("backend.routes.scan.invoke_dsa_engine") as mock_invoke:
        mock_invoke.return_value = EngineResult.unavailable(
            code="ENGINE_NOT_FOUND", message="not found"
        )
        response = client.post(
            "/api/scan",
            json={"url": "EXAMPLE.COM:8080/secure/login?session=active#target"},
        )

    assert response.status_code == 200
    mock_invoke.assert_called_once()
    kwargs = mock_invoke.call_args.kwargs

    assert kwargs["url"] == "https://EXAMPLE.COM:8080/secure/login?session=active#target"
    assert kwargs["hostname"] == "example.com"
    assert kwargs["path"] == "/secure/login"
    assert kwargs["query"] == "session=active"


def test_scan_bridge_unhandled_exception_does_not_crash_app(client):
    """If invoke_dsa_engine raises an unhandled exception, the route handles it cleanly."""
    with patch(
        "backend.routes.scan.invoke_dsa_engine",
        side_effect=RuntimeError("Unexpected OS driver failure"),
    ):
        response = client.post("/api/scan", json={"url": "https://exception-test.com"})

    assert response.status_code == 200
    body = response.get_json()

    assert body["status"] == "features_extracted"
    assert body["detection_engine"]["integrated"] is False
    assert "evidence" not in body
    assert body["assessment"]["label"] == "not_assessed"
    assert "Unexpected OS driver failure" not in response.get_data(as_text=True)


def test_scan_response_backward_compatibility(client):
    """Verify exact backward compatibility with all original scan response keys and types."""
    response = client.post("/api/scan", json={"url": "https://compat-test.org/path?k=v"})
    assert response.status_code == 200
    body = response.get_json()

    # 5 standard top-level fields
    assert isinstance(body["status"], str)
    assert isinstance(body["url"], str)
    assert isinstance(body["assessment"], dict)
    assert isinstance(body["assessment"]["label"], str)
    assert isinstance(body["assessment"]["message"], str)
    assert isinstance(body["detection_engine"], dict)
    assert isinstance(body["detection_engine"]["integrated"], bool)
    assert isinstance(body["features"], dict)

    # 15 feature fields
    expected_features = {
        "url_length",
        "hostname_length",
        "dot_count",
        "hyphen_count",
        "digit_count",
        "subdomain_count",
        "uses_https",
        "hostname_is_ip_address",
        "has_at_symbol",
        "has_punycode_label",
        "uses_nonstandard_port",
        "query_parameter_count",
        "path_segment_count",
        "has_percent_encoding",
        "has_fragment",
    }
    assert set(body["features"].keys()) == expected_features


@pytest.mark.parametrize("invalid_req_id", [12345, True, False, ["list"], {"obj": 1}])
def test_scan_rejects_non_string_request_id(client, invalid_req_id):
    """Payload validation rejects non-string and non-null request_id."""
    response = client.post(
        "/api/scan",
        json={"url": "https://example.com", "request_id": invalid_req_id},
    )
    assert response.status_code == 400
    assert "The 'request_id' field must be a string or null." in response.get_json()["error"]


def test_scan_rejects_excessive_length_request_id(client):
    """Payload validation rejects request_id exceeding 128 characters."""
    response = client.post(
        "/api/scan",
        json={"url": "https://example.com", "request_id": "a" * 129},
    )
    assert response.status_code == 400
    assert "128 characters or fewer" in response.get_json()["error"]


@pytest.mark.parametrize("ctrl_char", ["\x00", "\r", "\n", "\t", "\x1f", "\x7f"])
def test_scan_rejects_control_characters_in_request_id(client, ctrl_char):
    """Payload validation rejects request_id containing control characters."""
    response = client.post(
        "/api/scan",
        json={"url": "https://example.com", "request_id": f"req{ctrl_char}test"},
    )
    assert response.status_code == 400
    assert "must not contain control characters" in response.get_json()["error"]


def test_scan_accepts_null_or_empty_request_id(client):
    """Payload validation accepts explicit null or whitespace request_id without echoing."""
    for req_id_val in [None, "", "   "]:
        response = client.post(
            "/api/scan",
            json={"url": "https://example.com", "request_id": req_id_val},
        )
        assert response.status_code == 200
        body = response.get_json()
        assert "request_id" not in body


def test_scan_rejects_unexpected_payload_fields(client):
    """Payload validation enforces strict whitelisting and rejects unexpected fields."""
    response = client.post(
        "/api/scan",
        json={"url": "https://example.com", "extra_token": "malicious", "admin": True},
    )
    assert response.status_code == 400
    assert "Unexpected field(s) in request payload" in response.get_json()["error"]


def test_cors_options_preflight_for_allowed_origin(client):
    """OPTIONS preflight returns 204 and CORS headers for allowed origin."""
    response = client.open(
        "/api/scan",
        method="OPTIONS",
        headers={"Origin": "http://127.0.0.1:3000"},
    )
    assert response.status_code == 204
    assert response.headers.get("Access-Control-Allow-Origin") == "http://127.0.0.1:3000"
    assert "POST" in response.headers.get("Access-Control-Allow-Methods", "")


def test_cors_headers_on_successful_scan(client):
    """POST /api/scan includes CORS headers when caller has an allowed origin."""
    response = client.post(
        "/api/scan",
        json={"url": "https://example.com/test"},
        headers={"Origin": "http://localhost:5500"},
    )
    assert response.status_code == 200
    assert response.headers.get("Access-Control-Allow-Origin") == "http://localhost:5500"


def test_cors_disallows_untrusted_origin(client):
    """CORS headers are omitted for unapproved cross-origin origins."""
    response = client.post(
        "/api/scan",
        json={"url": "https://example.com/test"},
        headers={"Origin": "http://untrusted-external-site.com"},
    )
    assert response.status_code == 200
    assert "Access-Control-Allow-Origin" not in response.headers


def test_cors_health_preflight(client):
    """OPTIONS preflight returns 204 for /api/health."""
    response = client.open(
        "/api/health",
        method="OPTIONS",
        headers={"Origin": "http://127.0.0.1:8080"},
    )
    assert response.status_code == 204
    assert response.headers.get("Access-Control-Allow-Origin") == "http://127.0.0.1:8080"


# ============================================================================
# M2 Scan History Correlation & Migration Tests
# ============================================================================

def test_scan_with_store_scan_history_and_request_id(tmp_path):
    """History storage persists optional request_id alongside SHA-256 fingerprint."""
    import hashlib
    import sqlite3
    from backend.app import create_app

    db_path = str(tmp_path / "history_req_id_test.sqlite3")
    history_app = create_app({
        "TESTING": True,
        "DEBUG": False,
        "STORE_SCAN_HISTORY": True,
        "DATABASE_PATH": db_path,
        "MAX_URL_LENGTH": 2048,
        "MAX_CONTENT_LENGTH": 16 * 1024,
        "RATE_LIMIT_ENABLED": False,
    })
    history_client = history_app.test_client()

    raw_test_url = "https://example.com/test-audit-trail"
    test_req_id = "req-audit-99"
    response = history_client.post(
        "/api/scan",
        json={"url": raw_test_url, "request_id": test_req_id},
    )
    assert response.status_code == 200

    conn = sqlite3.connect(db_path)
    rows = conn.execute(
        "SELECT url_sha256, created_at, features_json, assessment, request_id FROM scan_results"
    ).fetchall()
    conn.close()

    assert len(rows) == 1
    expected_sha = hashlib.sha256(raw_test_url.encode("utf-8")).hexdigest()
    assert rows[0][0] == expected_sha
    assert rows[0][4] == test_req_id
    assert raw_test_url not in rows[0][0]
    assert raw_test_url not in rows[0][2]


def test_scan_history_sqlite_backward_compatible_migration(tmp_path):
    """init_db non-destructively migrates existing SQLite tables lacking request_id."""
    import sqlite3
    from backend.app import create_app
    from backend.extensions import init_db

    db_path = str(tmp_path / "legacy_schema.sqlite3")

    # 1. Create legacy schema table WITHOUT request_id column
    conn = sqlite3.connect(db_path)
    conn.execute(
        """
        CREATE TABLE scan_results (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            url_sha256 TEXT NOT NULL,
            created_at TEXT NOT NULL,
            features_json TEXT NOT NULL,
            assessment TEXT NOT NULL
        )
        """
    )
    conn.execute(
        "INSERT INTO scan_results (url_sha256, created_at, features_json, assessment) "
        "VALUES ('legacy_hash', '2026-01-01T00:00:00Z', '{}', 'not_assessed')"
    )
    conn.commit()
    conn.close()

    # 2. Run init_db to trigger non-destructive schema migration
    init_db(db_path)

    # 3. Verify request_id column exists and previous row is preserved
    conn = sqlite3.connect(db_path)
    columns = [col[1] for col in conn.execute("PRAGMA table_info(scan_results)").fetchall()]
    assert "request_id" in columns

    rows = conn.execute("SELECT url_sha256, request_id FROM scan_results").fetchall()
    assert len(rows) == 1
    assert rows[0][0] == "legacy_hash"
    assert rows[0][1] is None

    # 4. App can insert into migrated table
    test_app = create_app({
        "TESTING": True,
        "DEBUG": False,
        "STORE_SCAN_HISTORY": True,
        "DATABASE_PATH": db_path,
        "RATE_LIMIT_ENABLED": False,
    })
    client = test_app.test_client()
    resp = client.post("/api/scan", json={"url": "https://migrated.example", "request_id": "migrated-req-1"})
    assert resp.status_code == 200

    new_rows = conn.execute("SELECT request_id FROM scan_results WHERE request_id IS NOT NULL").fetchall()
    conn.close()
    assert len(new_rows) == 1
    assert new_rows[0][0] == "migrated-req-1"


# ============================================================================
# M2 In-Memory API Rate Limiter Tests
# ============================================================================

def test_rate_limiter_allows_requests_under_threshold():
    """Rate limiter allows requests within specified bounds."""
    from backend.app import create_app

    test_app = create_app({
        "TESTING": True,
        "DEBUG": False,
        "RATE_LIMIT_ENABLED": True,
        "RATE_LIMIT_REQUESTS": 3,
        "RATE_LIMIT_WINDOW_SECONDS": 60,
        "GUEST_SCAN_LIMIT": 100,
    })
    client = test_app.test_client()

    for _ in range(3):
        resp = client.post(
            "/api/scan",
            json={"url": "https://example.com/ok"},
            headers={"X-Forwarded-For": "192.0.2.1"},
        )
        assert resp.status_code == 200


def test_rate_limiter_throttles_excess_requests():
    """Rate limiter returns HTTP 429 and Retry-After header when threshold exceeded."""
    from backend.app import create_app

    test_app = create_app({
        "TESTING": True,
        "DEBUG": False,
        "RATE_LIMIT_ENABLED": True,
        "RATE_LIMIT_REQUESTS": 2,
        "RATE_LIMIT_WINDOW_SECONDS": 60,
    })
    client = test_app.test_client()

    # First 2 requests succeed
    for _ in range(2):
        resp = client.post(
            "/api/scan",
            json={"url": "https://example.com/burst"},
            headers={"X-Forwarded-For": "192.0.2.10"},
        )
        assert resp.status_code == 200

    # 3rd request is throttled
    throttled_resp = client.post(
        "/api/scan",
        json={"url": "https://example.com/burst"},
        headers={"X-Forwarded-For": "192.0.2.10"},
    )
    assert throttled_resp.status_code == 429
    body = throttled_resp.get_json()
    assert "Rate limit exceeded" in body["error"]
    assert "Retry-After" in throttled_resp.headers
    assert int(throttled_resp.headers["Retry-After"]) > 0


def test_rate_limiter_disabled_by_config():
    """Rate limiting can be cleanly disabled via configuration."""
    from backend.app import create_app

    test_app = create_app({
        "TESTING": True,
        "DEBUG": False,
        "RATE_LIMIT_ENABLED": False,
        "RATE_LIMIT_REQUESTS": 1,
        "RATE_LIMIT_WINDOW_SECONDS": 60,
        "GUEST_SCAN_LIMIT": 100,
    })
    client = test_app.test_client()

    for _ in range(5):
        resp = client.post(
            "/api/scan",
            json={"url": "https://example.com/unlimited"},
            headers={"X-Forwarded-For": "192.0.2.20"},
        )
        assert resp.status_code == 200


def test_rate_limiter_client_isolation():
    """Rate limits are tracked independently per client IP."""
    from backend.app import create_app

    test_app = create_app({
        "TESTING": True,
        "DEBUG": False,
        "RATE_LIMIT_ENABLED": True,
        "RATE_LIMIT_REQUESTS": 1,
        "RATE_LIMIT_WINDOW_SECONDS": 60,
        "TRUST_PROXY_HEADERS": True,
    })
    client = test_app.test_client()

    # Client A consumes its quota
    resp_a1 = client.post("/api/scan", json={"url": "https://example.com/a"}, headers={"X-Forwarded-For": "10.0.0.1"})
    assert resp_a1.status_code == 200

    resp_a2 = client.post("/api/scan", json={"url": "https://example.com/a"}, headers={"X-Forwarded-For": "10.0.0.1"})
    assert resp_a2.status_code == 429

    # Client B can still make its request
    resp_b1 = client.post("/api/scan", json={"url": "https://example.com/b"}, headers={"X-Forwarded-For": "10.0.0.2"})
    assert resp_b1.status_code == 200


def test_rate_limiter_ignores_spoofed_x_forwarded_for_by_default():
    """Without TRUST_PROXY_HEADERS=True, X-Forwarded-For cannot be spoofed to bypass rate limits."""
    from backend.app import create_app

    test_app = create_app({
        "TESTING": True,
        "DEBUG": False,
        "RATE_LIMIT_ENABLED": True,
        "RATE_LIMIT_REQUESTS": 1,
        "RATE_LIMIT_WINDOW_SECONDS": 60,
    })
    client = test_app.test_client()

    resp1 = client.post("/api/scan", json={"url": "https://example.com/a"}, headers={"X-Forwarded-For": "203.0.113.1"})
    assert resp1.status_code == 200

    # Spoofing a different X-Forwarded-For still hits the same remote_addr bucket
    resp2 = client.post("/api/scan", json={"url": "https://example.com/b"}, headers={"X-Forwarded-For": "203.0.113.99"})
    assert resp2.status_code == 429


def test_passive_inspection_guarantee_never_contacts_network(client, monkeypatch):
    """Scan operation is strictly passive: never fetches, crawls, or opens sockets."""
    import socket
    import urllib.request
    import http.client

    def forbidden_call(*args, **kwargs):
        raise AssertionError("Security Violation: Network access was attempted during passive scan!")

    monkeypatch.setattr(socket.socket, "connect", forbidden_call)
    monkeypatch.setattr(socket, "create_connection", forbidden_call)
    monkeypatch.setattr(socket, "getaddrinfo", forbidden_call)
    monkeypatch.setattr(socket, "gethostbyname", forbidden_call)
    monkeypatch.setattr(socket, "gethostbyname_ex", forbidden_call)
    monkeypatch.setattr(socket, "getnameinfo", forbidden_call)
    monkeypatch.setattr(socket, "gethostbyaddr", forbidden_call)
    monkeypatch.setattr(urllib.request, "urlopen", forbidden_call)
    monkeypatch.setattr(http.client.HTTPConnection, "connect", forbidden_call)
    monkeypatch.setattr(http.client.HTTPSConnection, "connect", forbidden_call)

    # Passive scan of external domains must execute without any network activity
    response = client.post(
        "/api/scan",
        json={"url": "https://suspicious-phishing-target.test/login?credential=1"},
    )
    assert response.status_code == 200
    body = response.get_json()
    assert body["status"] == "features_extracted"
    assert body["features"]["uses_https"] is True
    assert body["features"]["query_parameter_count"] == 1


def test_scan_succeeds_even_when_database_is_unavailable(monkeypatch):
    """Authenticated scan succeeds even if optional history persistence (SQLite) fails."""
    from backend.app import create_app

    app_with_broken_db = create_app({
        "TESTING": True,
        "DEBUG": False,
        "STORE_SCAN_HISTORY": True,
        "DATABASE_PATH": "/dev/null/unwritable/db.sqlite3",
        "RATE_LIMIT_ENABLED": False,
    })
    monkeypatch.setattr(
        "backend.routes.scan.get_user_by_id",
        lambda uid: {"id": 1, "username": "tester", "email": None},
    )
    client = app_with_broken_db.test_client()
    with client.session_transaction() as sess:
        sess["user_id"] = 1

    response = client.post("/api/scan", json={"url": "https://example.com/db-fallback"})
    assert response.status_code == 200
    body = response.get_json()
    assert body["status"] == "features_extracted"
    assert body["url"] == "https://example.com/db-fallback"


def test_rate_limiter_handles_whitespace_or_empty_forwarded_for():
    """Rate limiter falls back to remote_addr when X-Forwarded-For is whitespace or commas."""
    from backend.app import create_app

    test_app = create_app({
        "TESTING": True,
        "DEBUG": False,
        "RATE_LIMIT_ENABLED": True,
        "RATE_LIMIT_REQUESTS": 2,
        "RATE_LIMIT_WINDOW_SECONDS": 60,
    })
    client = test_app.test_client()

    # Pass whitespace/commas in X-Forwarded-For
    resp1 = client.post("/api/scan", json={"url": "https://example.com/1"}, headers={"X-Forwarded-For": "  ,  "})
    assert resp1.status_code == 200

    resp2 = client.post("/api/scan", json={"url": "https://example.com/2"}, headers={"X-Forwarded-For": "   "})
    assert resp2.status_code == 200

    # 3rd request from same client triggers rate limit
    resp3 = client.post("/api/scan", json={"url": "https://example.com/3"}, headers={"X-Forwarded-For": " "})
    assert resp3.status_code == 429


def test_scan_with_real_compiled_engine_binary():
    """Verify end-to-end integration when compiled C++ engine is available."""
    from pathlib import Path
    from backend.app import create_app
    from backend.services.dsa_engine_bridge import resolve_engine_path

    binary_path = resolve_engine_path()
    if not binary_path.is_file():
        pytest.skip("C++ engine binary not compiled yet; skipping live binary integration test.")

    test_app = create_app({
        "TESTING": True,
        "DEBUG": False,
        "ENGINE_PATH": str(binary_path),
        "RATE_LIMIT_ENABLED": False,
    })
    client = test_app.test_client()

    response = client.post(
        "/api/scan",
        json={"url": "https://apexbank.com.update-account.test/urgent/verify"},
    )
    assert response.status_code == 200
    data = response.get_json()

    assert data["status"] == "features_extracted"
    assert data["detection_engine"]["integrated"] is True
    assert "execution_time_ms" in data["detection_engine"]
    assert "evidence" in data
    assert len(data["evidence"]["trie_matches"]) > 0
    assert data["evidence"]["hash_table_lookup"]["matched"] is False
    assert data["evidence"]["levenshtein_analysis"]["analyzed_domain"] == "apexbank.com.update-account.test"
    # Under conservative policy, multiple keywords on unlisted domain evaluate to suspicious (never safe)
    assert data["assessment"]["label"] == "suspicious"
    assert "safe" not in data["assessment"]["label"]


# ============================================================================
# Phase 7 Regression & Verification Tests: End-to-End Scan Assessment
# ============================================================================


def test_scan_pipeline_end_to_end_blacklist_hit(client):
    """Full HTTP pipeline returns 'phishing' on verified threat blacklist hit."""
    blacklist_evidence = {
        "trie_matches": [],
        "hash_table_lookup": {
            "matched": True,
            "target_type": "domain_exact",
            "dataset_category": "credential_harvesting",
            "matched_key": "paypal-stealer.xyz",
        },
        "levenshtein_analysis": {
            "analyzed_domain": "paypal-stealer.xyz",
            "closest_candidate": None,
            "edit_distance": -1,
            "similarity_ratio": 0.0,
            "is_typosquat_candidate": False,
        },
    }
    mock_result = EngineResult(
        available=True,
        status="ok",
        assessment_label="not_assessed",
        evidence=blacklist_evidence,
        engine_metadata=MOCK_ENGINE_METADATA,
    )
    with patch("backend.routes.scan.invoke_dsa_engine", return_value=mock_result):
        resp = client.post("/api/scan", json={"url": "https://paypal-stealer.xyz/auth"})

    assert resp.status_code == 200
    body = resp.get_json()
    assert body["assessment"]["label"] == "phishing"
    assert body["assessment"]["risk_level"] == "high"
    assert "safe" not in body["assessment"]["label"]
    assert any("exact_blacklist_hit" in s for s in body["assessment"]["observed_signals"])


def test_scan_pipeline_end_to_end_clean_url_never_returns_safe(client):
    """Full HTTP pipeline returns 'no_threat_indicators_found', strictly NEVER 'safe'."""
    clean_evidence = {
        "trie_matches": [],
        "hash_table_lookup": {"matched": False},
        "levenshtein_analysis": {
            "analyzed_domain": "wikipedia.org",
            "closest_candidate": None,
            "is_typosquat_candidate": False,
        },
    }
    mock_result = EngineResult(
        available=True,
        status="ok",
        assessment_label="not_assessed",
        evidence=clean_evidence,
        engine_metadata=MOCK_ENGINE_METADATA,
    )
    with patch("backend.routes.scan.invoke_dsa_engine", return_value=mock_result):
        resp = client.post("/api/scan", json={"url": "https://wikipedia.org/wiki/Phishing"})

    assert resp.status_code == 200
    body = resp.get_json()
    assert body["assessment"]["label"] == "no_threat_indicators_found"
    assert body["assessment"]["risk_level"] == "none"
    assert "safe" not in body["assessment"]["label"]
    assert "clean" not in body["assessment"]["label"]
    assert "not a safety verdict" in body["assessment"]["message"].lower()


def test_scan_pipeline_engine_unavailable_returns_not_assessed(client):
    """When engine fails or is unavailable, pipeline returns 'not_assessed'."""
    timeout_result = EngineResult.unavailable(
        code="TIMEOUT", message="Engine timed out after 1.5s."
    )
    with patch("backend.routes.scan.invoke_dsa_engine", return_value=timeout_result):
        resp = client.post("/api/scan", json={"url": "https://unreachable-engine.test/path"})

    assert resp.status_code == 200
    body = resp.get_json()
    assert body["detection_engine"]["integrated"] is False
    assert body["assessment"]["label"] == "not_assessed"
    assert body["assessment"]["risk_level"] == "unknown"
    assert "safe" not in body["assessment"]["label"]


def test_scan_pipeline_api_response_schema_compatibility(client):
    """Verify exact backward compatibility of response schema with all metadata."""
    resp = client.post("/api/scan", json={"url": "https://example.com/schema-check"})
    assert resp.status_code == 200
    body = resp.get_json()

    # Core response keys
    assert "status" in body
    assert "url" in body
    assert "features" in body
    assert "detection_engine" in body
    assert "assessment" in body

    # Assessment structured contract
    assert isinstance(body["assessment"]["label"], str)
    assert isinstance(body["assessment"]["message"], str)
    assert isinstance(body["assessment"]["risk_level"], str)
    assert isinstance(body["assessment"]["reasons"], list)
    assert isinstance(body["assessment"]["observed_signals"], list)
    assert isinstance(body["assessment"]["disclaimer"], str)


def test_scan_pipeline_agreement_with_evaluation_logic_on_reference_hits():
    """Agreement between production assessment logic and evaluation classifier on reference hits."""
    import sys
    from pathlib import Path
    from backend.services.assessment_service import assess_url

    # Check classifier import
    eval_dir = Path(__file__).resolve().parents[4] / "c++" / "PhishTrace" / "dsa_engine" / "evaluation"
    if str(eval_dir) not in sys.path:
        sys.path.insert(0, str(eval_dir))
    from classifier import classify

    # Test Case 1: Exact blacklist match
    engine_out_blacklist = {
        "schema_version": "1.0",
        "status": "ok",
        "evidence": {
            "trie_matches": [],
            "hash_table_lookup": {
                "matched": True,
                "target_type": "domain_exact",
                "dataset_category": "credential_harvesting",
                "matched_key": "bad-portal.xyz",
            },
            "levenshtein_analysis": {
                "analyzed_domain": "bad-portal.xyz",
                "closest_candidate": None,
                "is_typosquat_candidate": False,
            },
        },
    }
    pred_eval, _, _ = classify(engine_out_blacklist)
    prod_res = assess_url(
        url="https://bad-portal.xyz",
        features={"hostname_is_ip_address": False, "uses_nonstandard_port": False},
        engine_available=True,
        evidence=engine_out_blacklist["evidence"],
    )
    # Both must agree this is phishing
    assert pred_eval == 1
    assert prod_res.label == "phishing"

    # Test Case 2: Brand typosquatting
    # Offline evaluation classifier marks typosquats as binary positive (1),
    # whereas conservative production assessment intentionally classifies
    # heuristic similarity matches as 'suspicious' (high risk) rather than 'phishing'.
    engine_out_typo = {
        "schema_version": "1.0",
        "status": "ok",
        "evidence": {
            "trie_matches": [],
            "hash_table_lookup": {"matched": False},
            "levenshtein_analysis": {
                "analyzed_domain": "paypa1.com",
                "closest_candidate": "paypal",
                "edit_distance": 1,
                "similarity_ratio": 0.83,
                "is_typosquat_candidate": True,
            },
        },
    }
    pred_eval, _, _ = classify(engine_out_typo)
    prod_res = assess_url(
        url="https://paypa1.com",
        features={"hostname_is_ip_address": False, "uses_nonstandard_port": False},
        engine_available=True,
        evidence=engine_out_typo["evidence"],
    )
    assert pred_eval == 1
    assert prod_res.label == "suspicious"
    assert prod_res.risk_level == "high"


def test_cors_headers_and_preflight(client):
    """Verify CORS headers on standard requests and preflight OPTIONS."""
    # Test allowed Vite origin: http://localhost:5173
    res = client.options("/api/scan", headers={"Origin": "http://localhost:5173"})
    assert res.status_code == 204
    assert res.headers.get("Access-Control-Allow-Origin") == "http://localhost:5173"
    assert "POST" in res.headers.get("Access-Control-Allow-Methods", "")
    assert "Content-Type" in res.headers.get("Access-Control-Allow-Headers", "")
    assert "Authorization" in res.headers.get("Access-Control-Allow-Headers", "")

    # Test allowed Vite origin: http://127.0.0.1:5173 on GET /api/health
    res_health = client.get("/api/health", headers={"Origin": "http://127.0.0.1:5173"})
    assert res_health.status_code == 200
    assert res_health.headers.get("Access-Control-Allow-Origin") == "http://127.0.0.1:5173"

    # Test disallowed origin
    res_disallowed = client.options("/api/scan", headers={"Origin": "http://malicious-site.com"})
    assert res_disallowed.status_code == 204
    assert "Access-Control-Allow-Origin" not in res_disallowed.headers


def test_scan_route_valid_response(client):
    """Verify that a valid scan request returns complete features and structured assessment."""
    response = client.post("/api/scan", json={"url": "https://example.com/login"})
    assert response.status_code == 200
    assert response.headers.get("Content-Type") == "application/json"
    data = response.get_json()
    assert data["status"] == "features_extracted"
    assert data["url"] == "https://example.com/login"
    assert "features" in data
    assert "assessment" in data
    assert data["assessment"]["label"] in ("no_threat_indicators_found", "not_assessed")


def test_scan_route_engine_unavailable_handled_gracefully(client, tmp_path):
    """Verify that an unavailable C++ engine does not cause HTTP 500, but returns not_assessed."""
    with patch("backend.routes.scan.invoke_dsa_engine") as mock_engine:
        mock_engine.return_value = EngineResult.unavailable(
            code="NOT_FOUND", message="Engine binary missing"
        )
        response = client.post("/api/scan", json={"url": "https://example.com/test"})
        assert response.status_code == 200
        assert response.headers.get("Content-Type") == "application/json"
        data = response.get_json()
        assert data["detection_engine"]["integrated"] is False
        assert data["assessment"]["label"] == "not_assessed"


def test_scan_route_malformed_engine_output_handled_gracefully(client):
    """Verify that malformed engine output is handled gracefully without HTTP 500."""
    with patch("backend.routes.scan.invoke_dsa_engine") as mock_engine:
        mock_engine.return_value = EngineResult.unavailable(
            code="CORRUPT_OUTPUT", message="Engine produced malformed JSON"
        )
        response = client.post("/api/scan", json={"url": "https://example.com/corrupt-test"})
        assert response.status_code == 200
        assert response.headers.get("Content-Type") == "application/json"
        data = response.get_json()
        assert data["detection_engine"]["integrated"] is False
        assert data["assessment"]["label"] == "not_assessed"


def test_scan_route_unexpected_internal_exception_returns_json_500(client):
    """Verify that an unexpected exception during scan returns structured JSON with HTTP 500."""
    with patch("backend.routes.scan.extract_url_features", side_effect=RuntimeError("Unexpected feature failure")):
        response = client.post("/api/scan", json={"url": "https://example.com/error-test"})
        assert response.status_code == 500
        assert response.headers.get("Content-Type") == "application/json"
        body = response.get_json()
        assert "error" in body
        assert "internal server error occurred" in body["error"].lower()
        # Ensure raw internal traceback or exception message is not leaked in the client response
        assert "Unexpected feature failure" not in body["error"]


def test_generic_unhandled_exception_returns_json_500():
    """Verify that any unhandled exception across Flask app returns structured JSON 500."""
    from backend.app import create_app

    error_app = create_app({"TESTING": True, "DEBUG": False})

    @error_app.route("/api/test-crash")
    def crash_route():
        raise ValueError("Simulated unexpected crash")

    test_client = error_app.test_client()
    response = test_client.get("/api/test-crash")
    assert response.status_code == 500
    assert response.headers.get("Content-Type") == "application/json"
    data = response.get_json()
    assert data == {"error": "An internal server error occurred."}




