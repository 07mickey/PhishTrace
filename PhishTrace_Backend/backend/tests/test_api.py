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
    assert rows[0][3] == "not_assessed"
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

    # Assessment must remain not_assessed until a validated policy is defined
    assert body["assessment"]["label"] == "not_assessed"
    assert "not a safety verdict" in body["assessment"]["message"].lower()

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

    # Must remain not_assessed because assessment policy has not been activated in Python
    assert body["assessment"]["label"] == "not_assessed"
    assert "safe" not in body["assessment"]["label"]
    assert "confidence" not in body["assessment"]
    assert "score" not in body["assessment"]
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
