"""Automated unit tests for the Python-to-C++ DSA engine subprocess bridge.

All subprocess calls in this module are mocked to verify bridge behavior,
schema validation, failure handling, and request-id correlation independently
without requiring the compiled C++ engine executable.
"""
from __future__ import annotations

import copy
import json
import math
import os
from pathlib import Path
import subprocess
import sys
import time
from unittest.mock import MagicMock, patch

import pytest

from backend.services.dsa_engine_bridge import (
    DSAEngineSchemaError,
    EngineResult,
    MAX_STDERR_BYTES,
    MAX_STDOUT_BYTES,
    _run_engine_subprocess,
    build_engine_request,
    invoke_dsa_engine,
    resolve_engine_path,
    validate_engine_response,
)


def _make_mock_process(
    returncode: int = 0,
    stdout: str | bytes = "",
    stderr: str | bytes = "",
) -> subprocess.CompletedProcess:
    stdout_bytes = stdout.encode("utf-8") if isinstance(stdout, str) else stdout
    stderr_bytes = stderr.encode("utf-8") if isinstance(stderr, str) else stderr
    return subprocess.CompletedProcess(
        args=["phishtrace_engine"],
        returncode=returncode,
        stdout=stdout_bytes,
        stderr=stderr_bytes,
    )


SAMPLE_FINDINGS_RESPONSE = {
    "schema_version": "1.0",
    "request_id": "req-findings-01",
    "status": "ok",
    "engine_metadata": {
        "name": "PhishTrace-DSA-Core",
        "version": "0.1.0",
        "build": "mock-build",
        "execution_time_ms": 1.45,
    },
    "evidence": {
        "trie_matches": [
            {
                "pattern": "paypal",
                "category": "brand_name",
                "matched_in": "hostname",
                "start_index": 0,
                "length": 6,
            },
            {
                "pattern": "login",
                "category": "credential_action",
                "matched_in": "path",
                "start_index": 1,
                "length": 5,
            },
        ],
        "hash_table_lookup": {
            "matched": False,
            "target_type": None,
            "dataset_category": None,
            "matched_key": None,
        },
        "levenshtein_analysis": {
            "analyzed_domain": "paypa1.com",
            "closest_candidate": "paypal.com",
            "edit_distance": 1,
            "similarity_ratio": 0.90,
            "threshold_used": 2,
            "is_typosquat_candidate": True,
        },
    },
    "warnings": [],
    "error": None,
}

SAMPLE_CLEAN_RESPONSE = {
    "schema_version": "1.0",
    "request_id": None,
    "status": "ok",
    "engine_metadata": {
        "name": "PhishTrace-DSA-Core",
        "version": "0.1.0",
        "build": "mock-build",
        "execution_time_ms": 0.52,
    },
    "evidence": {
        "trie_matches": [],
        "hash_table_lookup": {
            "matched": False,
            "target_type": None,
            "dataset_category": None,
            "matched_key": None,
        },
        "levenshtein_analysis": {
            "analyzed_domain": "example.com",
            "closest_candidate": None,
            "edit_distance": None,
            "similarity_ratio": None,
            "threshold_used": 2,
            "is_typosquat_candidate": False,
        },
    },
    "warnings": [],
    "error": None,
}


# ============================================================================
# 1. Successful Response with Findings
# ============================================================================

def test_bridge_successful_response_with_findings(tmp_path):
    fake_exe = tmp_path / "phishtrace_engine"
    fake_exe.touch()

    with patch("subprocess.run") as mock_run:
        mock_run.return_value = _make_mock_process(
            returncode=0,
            stdout=json.dumps(SAMPLE_FINDINGS_RESPONSE),
        )

        result = invoke_dsa_engine(
            url="https://paypa1.com/login",
            engine_path=fake_exe,
            request_id="req-findings-01",
        )

    assert result.available is True
    assert result.status == "ok"
    assert result.assessment_label == "not_assessed"
    assert result.request_id == "req-findings-01"
    assert result.evidence is not None
    assert len(result.evidence["trie_matches"]) == 2
    assert result.evidence["levenshtein_analysis"]["is_typosquat_candidate"] is True
    assert result.evidence["levenshtein_analysis"]["closest_candidate"] == "paypal.com"
    assert result.error is None

    # Verify subprocess was called with shell=False and argument list
    mock_run.assert_called_once()
    call_kwargs = mock_run.call_args[1]
    assert call_kwargs.get("shell") is False
    assert mock_run.call_args[0][0] == [str(fake_exe)]


# ============================================================================
# 2. Successful Response with No Findings (Clean Scan)
# ============================================================================

def test_bridge_successful_response_with_no_findings(tmp_path):
    fake_exe = tmp_path / "phishtrace_engine"
    fake_exe.touch()

    with patch("subprocess.run") as mock_run:
        mock_run.return_value = _make_mock_process(
            returncode=0,
            stdout=json.dumps(SAMPLE_CLEAN_RESPONSE),
        )

        result = invoke_dsa_engine(
            url="https://example.com/about",
            engine_path=fake_exe,
        )

    assert result.available is True
    assert result.status == "ok"
    assert result.evidence is not None
    assert result.evidence["trie_matches"] == []
    assert result.evidence["hash_table_lookup"]["matched"] is False
    assert result.evidence["levenshtein_analysis"]["is_typosquat_candidate"] is False
    assert result.error is None


# ============================================================================
# 3. Request ID Correlation
# ============================================================================

def test_bridge_request_id_correlation(tmp_path):
    fake_exe = tmp_path / "phishtrace_engine"
    fake_exe.touch()

    req_id = "corr-unique-987"
    response_copy = dict(SAMPLE_FINDINGS_RESPONSE)
    response_copy["request_id"] = req_id

    with patch("subprocess.run") as mock_run:
        mock_run.return_value = _make_mock_process(
            returncode=0,
            stdout=json.dumps(response_copy),
        )

        result = invoke_dsa_engine(
            url="https://paypa1.com/login",
            engine_path=fake_exe,
            request_id=req_id,
        )

    assert result.request_id == req_id

    # Verify the JSON passed on stdin had the matching request_id
    stdin_payload = json.loads(mock_run.call_args[1]["input"].decode("utf-8"))
    assert stdin_payload["request_id"] == req_id
    assert stdin_payload["schema_version"] == "1.0"
    assert stdin_payload["hostname"] == "paypa1.com"


# ============================================================================
# 4. Timeout Handling
# ============================================================================

def test_bridge_timeout_handling(tmp_path):
    fake_exe = tmp_path / "phishtrace_engine"
    fake_exe.touch()

    with patch("subprocess.run") as mock_run:
        mock_run.side_effect = subprocess.TimeoutExpired(
            cmd=[str(fake_exe)],
            timeout=1.5,
        )

        result = invoke_dsa_engine(
            url="https://slow-engine.example.com",
            engine_path=fake_exe,
            timeout_seconds=1.5,
            request_id="timeout-req-1",
        )

    assert result.available is False
    assert result.status == "unavailable"
    assert result.assessment_label == "not_assessed"
    assert result.evidence is None
    assert result.error is not None
    assert result.error["code"] == "TIMEOUT"
    assert "exceeded execution deadline" in result.error["message"]
    assert result.request_id == "timeout-req-1"


# ============================================================================
# 5. Executable Missing or Unable to Start
# ============================================================================

def test_bridge_executable_missing(tmp_path):
    missing_exe = tmp_path / "nonexistent" / "phishtrace_engine"

    result = invoke_dsa_engine(
        url="https://example.com",
        engine_path=missing_exe,
    )

    assert result.available is False
    assert result.status == "unavailable"
    assert result.assessment_label == "not_assessed"
    assert result.error is not None
    assert result.error["code"] == "ENGINE_NOT_FOUND"


def test_bridge_permission_error(tmp_path):
    fake_exe = tmp_path / "phishtrace_engine"
    fake_exe.touch()

    with patch("subprocess.run") as mock_run:
        mock_run.side_effect = PermissionError("Permission denied: cannot execute")

        result = invoke_dsa_engine(
            url="https://example.com",
            engine_path=fake_exe,
        )

    assert result.available is False
    assert result.status == "unavailable"
    assert result.assessment_label == "not_assessed"
    assert result.error is not None
    assert result.error["code"] == "PERMISSION_DENIED"


# ============================================================================
# 6. Non-Zero Process Exit
# ============================================================================

def test_bridge_nonzero_process_exit(tmp_path):
    fake_exe = tmp_path / "phishtrace_engine"
    fake_exe.touch()

    with patch("subprocess.run") as mock_run:
        mock_run.return_value = _make_mock_process(
            returncode=139,  # SIGSEGV
            stderr="Segmentation fault: core dumped at 0xdeadbeef",
        )

        result = invoke_dsa_engine(
            url="https://crash-test.example.com",
            engine_path=fake_exe,
        )

    assert result.available is False
    assert result.status == "unavailable"
    assert result.assessment_label == "not_assessed"
    assert result.error is not None
    assert result.error["code"] == "PROCESS_CRASHED"
    assert result.error["details"]["returncode"] == 139
    assert "Segmentation fault" in result.error["details"]["stderr"]


# ============================================================================
# 7. Invalid JSON Output
# ============================================================================

def test_bridge_invalid_json_output(tmp_path):
    fake_exe = tmp_path / "phishtrace_engine"
    fake_exe.touch()

    with patch("subprocess.run") as mock_run:
        mock_run.return_value = _make_mock_process(
            returncode=0,
            stdout="Starting engine... [CRITICAL ERROR] corrupted heap\n",
        )

        result = invoke_dsa_engine(
            url="https://example.com",
            engine_path=fake_exe,
        )

    assert result.available is False
    assert result.status == "unavailable"
    assert result.assessment_label == "not_assessed"
    assert result.error is not None
    assert result.error["code"] == "INVALID_JSON"


# ============================================================================
# 8. Invalid Response Schema
# ============================================================================

def test_bridge_invalid_response_schema_missing_evidence(tmp_path):
    fake_exe = tmp_path / "phishtrace_engine"
    fake_exe.touch()

    malformed = {
        "schema_version": "1.0",
        "status": "ok",
        "engine_metadata": {
            "name": "PhishTrace",
            "version": "1.0",
            "build": "mock-build",
            "execution_time_ms": 1.0,
        },
        # Missing 'evidence' key entirely
    }

    with patch("subprocess.run") as mock_run:
        mock_run.return_value = _make_mock_process(
            returncode=0,
            stdout=json.dumps(malformed),
        )

        result = invoke_dsa_engine(
            url="https://example.com",
            engine_path=fake_exe,
        )

    assert result.available is False
    assert result.status == "unavailable"
    assert result.error is not None
    assert result.error["code"] == "SCHEMA_MISMATCH"
    assert "evidence" in result.error["message"]


def test_bridge_unsupported_schema_version(tmp_path):
    fake_exe = tmp_path / "phishtrace_engine"
    fake_exe.touch()

    future_schema = dict(SAMPLE_CLEAN_RESPONSE)
    future_schema["schema_version"] = "2.0"

    with patch("subprocess.run") as mock_run:
        mock_run.return_value = _make_mock_process(
            returncode=0,
            stdout=json.dumps(future_schema),
        )

        result = invoke_dsa_engine(
            url="https://example.com",
            engine_path=fake_exe,
        )

    assert result.available is False
    assert result.status == "unavailable"
    assert result.error is not None
    assert result.error["code"] == "SCHEMA_MISMATCH"
    assert "2.0" in result.error["message"]


# ============================================================================
# 9. Response Request ID Mismatch
# ============================================================================

def test_bridge_request_id_mismatch(tmp_path):
    fake_exe = tmp_path / "phishtrace_engine"
    fake_exe.touch()

    mismatched = dict(SAMPLE_FINDINGS_RESPONSE)
    mismatched["request_id"] = "different-id-xyz"

    with patch("subprocess.run") as mock_run:
        mock_run.return_value = _make_mock_process(
            returncode=0,
            stdout=json.dumps(mismatched),
        )

        result = invoke_dsa_engine(
            url="https://example.com",
            engine_path=fake_exe,
            request_id="expected-id-abc",
        )

    assert result.available is False
    assert result.status == "unavailable"
    assert result.error is not None
    assert result.error["code"] == "SCHEMA_MISMATCH"
    assert "Correlation error" in result.error["message"]


# ============================================================================
# 10. Engine-Reported Error
# ============================================================================

def test_bridge_engine_reported_error(tmp_path):
    fake_exe = tmp_path / "phishtrace_engine"
    fake_exe.touch()

    error_response = {
        "schema_version": "1.0",
        "request_id": "req-err-01",
        "status": "error",
        "engine_metadata": {
            "name": "PhishTrace-DSA-Core",
            "version": "0.1.0",
            "build": "mock-build",
            "execution_time_ms": 0.05,
        },
        "evidence": None,
        "warnings": [],
        "error": {
            "code": "CORRUPTED_CANDIDATE_DATASET",
            "message": "Candidate domains dataset could not be opened or parsed.",
        },
    }

    with patch("subprocess.run") as mock_run:
        mock_run.return_value = _make_mock_process(
            returncode=0,
            stdout=json.dumps(error_response),
        )

        result = invoke_dsa_engine(
            url="https://example.com",
            engine_path=fake_exe,
            request_id="req-err-01",
        )

    assert result.available is False
    assert result.status == "error"
    assert result.assessment_label == "not_assessed"
    assert result.evidence is None
    assert result.error == {
        "code": "CORRUPTED_CANDIDATE_DATASET",
        "message": "Candidate domains dataset could not be opened or parsed.",
    }
    assert result.request_id == "req-err-01"


# ============================================================================
# 11. Request Builder and Response Validator Unit Tests
# ============================================================================

def test_build_engine_request_validates_inputs():
    with pytest.raises(DSAEngineSchemaError, match="non-empty string"):
        build_engine_request("")

    with pytest.raises(DSAEngineSchemaError, match="valid hostname"):
        build_engine_request("https://")

    req = build_engine_request(
        "https://sub.evil-bank.com:8080/path/test?q=1#frag",
        request_id="req-build-1",
        timeout_seconds=2.0,
    )
    assert req["schema_version"] == "1.0"
    assert req["hostname"] == "sub.evil-bank.com"
    assert req["path"] == "/path/test"
    assert req["query"] == "q=1"
    assert req["timeout_ms"] == 2000
    assert req["request_id"] == "req-build-1"


def test_validate_engine_response_rejects_non_dict():
    with pytest.raises(DSAEngineSchemaError, match="JSON object"):
        validate_engine_response("not a dict")


# ============================================================================
# 12. Engine Metadata Validation Tests
# ============================================================================

@pytest.mark.parametrize("missing_key", ["name", "version", "build", "execution_time_ms"])
def test_metadata_rejects_missing_required_fields(missing_key):
    resp = copy.deepcopy(SAMPLE_FINDINGS_RESPONSE)
    del resp["engine_metadata"][missing_key]
    with pytest.raises(DSAEngineSchemaError, match=f"engine_metadata missing required field: {missing_key!r}"):
        validate_engine_response(resp)


def test_metadata_rejects_non_dict():
    resp = copy.deepcopy(SAMPLE_FINDINGS_RESPONSE)
    resp["engine_metadata"] = "PhishTrace-0.1"
    with pytest.raises(DSAEngineSchemaError, match="must include 'engine_metadata' object"):
        validate_engine_response(resp)


@pytest.mark.parametrize("field_name", ["name", "version", "build"])
def test_metadata_rejects_non_string_fields(field_name):
    resp = copy.deepcopy(SAMPLE_FINDINGS_RESPONSE)
    resp["engine_metadata"][field_name] = 12345
    with pytest.raises(DSAEngineSchemaError, match=f"engine_metadata.{field_name} must be a string"):
        validate_engine_response(resp)


@pytest.mark.parametrize("invalid_exec_time", [
    True,
    False,
    "fast",
    -0.1,
    -10,
    float("inf"),
    float("-inf"),
    float("nan"),
])
def test_metadata_rejects_malformed_execution_time(invalid_exec_time):
    resp = copy.deepcopy(SAMPLE_FINDINGS_RESPONSE)
    resp["engine_metadata"]["execution_time_ms"] = invalid_exec_time
    with pytest.raises(DSAEngineSchemaError, match="execution_time_ms must be a non-negative finite number"):
        validate_engine_response(resp)


# ============================================================================
# 13. Trie Matches Validation Tests
# ============================================================================

def test_trie_matches_rejects_non_list():
    resp = copy.deepcopy(SAMPLE_FINDINGS_RESPONSE)
    resp["evidence"]["trie_matches"] = {"pattern": "paypal"}
    with pytest.raises(DSAEngineSchemaError, match="'evidence.trie_matches' must be an array"):
        validate_engine_response(resp)


def test_trie_matches_rejects_non_dict_item():
    resp = copy.deepcopy(SAMPLE_FINDINGS_RESPONSE)
    resp["evidence"]["trie_matches"] = ["paypal"]
    with pytest.raises(DSAEngineSchemaError, match="Each item in 'trie_matches' must be an object"):
        validate_engine_response(resp)


@pytest.mark.parametrize("req_field", ["pattern", "category", "matched_in", "start_index", "length"])
def test_trie_matches_rejects_missing_item_fields(req_field):
    resp = copy.deepcopy(SAMPLE_FINDINGS_RESPONSE)
    del resp["evidence"]["trie_matches"][0][req_field]
    with pytest.raises(DSAEngineSchemaError, match=f"Item in 'trie_matches' missing field: {req_field!r}"):
        validate_engine_response(resp)


def test_trie_matches_rejects_non_string_pattern():
    resp = copy.deepcopy(SAMPLE_FINDINGS_RESPONSE)
    resp["evidence"]["trie_matches"][0]["pattern"] = 999
    with pytest.raises(DSAEngineSchemaError, match="pattern must be a string"):
        validate_engine_response(resp)


@pytest.mark.parametrize("invalid_category", ["phish", "brand", "action", "token", "urgent", 123, None])
def test_trie_matches_rejects_invalid_category(invalid_category):
    resp = copy.deepcopy(SAMPLE_FINDINGS_RESPONSE)
    resp["evidence"]["trie_matches"][0]["category"] = invalid_category
    with pytest.raises(DSAEngineSchemaError, match="Invalid 'category' in 'trie_matches'"):
        validate_engine_response(resp)


@pytest.mark.parametrize("invalid_matched_in", ["header", "fragment", "body", "domain", 123, None])
def test_trie_matches_rejects_invalid_matched_in(invalid_matched_in):
    resp = copy.deepcopy(SAMPLE_FINDINGS_RESPONSE)
    resp["evidence"]["trie_matches"][0]["matched_in"] = invalid_matched_in
    with pytest.raises(DSAEngineSchemaError, match="Invalid 'matched_in' target"):
        validate_engine_response(resp)


@pytest.mark.parametrize("invalid_start_index", [True, False, -1, -100, 1.5, "0", None])
def test_trie_matches_rejects_invalid_start_index(invalid_start_index):
    resp = copy.deepcopy(SAMPLE_FINDINGS_RESPONSE)
    resp["evidence"]["trie_matches"][0]["start_index"] = invalid_start_index
    with pytest.raises(DSAEngineSchemaError, match="start_index must be a non-negative integer"):
        validate_engine_response(resp)


@pytest.mark.parametrize("invalid_length", [True, False, 0, -1, -5, 2.5, "6", None])
def test_trie_matches_rejects_invalid_length(invalid_length):
    resp = copy.deepcopy(SAMPLE_FINDINGS_RESPONSE)
    resp["evidence"]["trie_matches"][0]["length"] = invalid_length
    with pytest.raises(DSAEngineSchemaError, match="length must be a positive integer"):
        validate_engine_response(resp)


# ============================================================================
# 14. Hash Table Lookup Validation Tests
# ============================================================================

def test_hash_lookup_rejects_non_dict():
    resp = copy.deepcopy(SAMPLE_FINDINGS_RESPONSE)
    resp["evidence"]["hash_table_lookup"] = False
    with pytest.raises(DSAEngineSchemaError, match="'evidence.hash_table_lookup' must be an object"):
        validate_engine_response(resp)


@pytest.mark.parametrize("req_field", ["matched", "target_type", "dataset_category"])
def test_hash_lookup_rejects_missing_field(req_field):
    resp = copy.deepcopy(SAMPLE_FINDINGS_RESPONSE)
    del resp["evidence"]["hash_table_lookup"][req_field]
    with pytest.raises(DSAEngineSchemaError, match=f"'hash_table_lookup' missing field: {req_field!r}"):
        validate_engine_response(resp)


@pytest.mark.parametrize("invalid_matched", [1, 0, "true", "false", None, []])
def test_hash_lookup_rejects_non_boolean_matched(invalid_matched):
    resp = copy.deepcopy(SAMPLE_FINDINGS_RESPONSE)
    resp["evidence"]["hash_table_lookup"]["matched"] = invalid_matched
    with pytest.raises(DSAEngineSchemaError, match="'hash_table_lookup.matched' must be a boolean"):
        validate_engine_response(resp)


@pytest.mark.parametrize("invalid_target_type", ["ip_exact", "subdomain_exact", "exact", 123])
def test_hash_lookup_rejects_invalid_target_type(invalid_target_type):
    resp = copy.deepcopy(SAMPLE_FINDINGS_RESPONSE)
    resp["evidence"]["hash_table_lookup"]["target_type"] = invalid_target_type
    with pytest.raises(DSAEngineSchemaError, match="Invalid 'target_type' in 'hash_table_lookup'"):
        validate_engine_response(resp)


@pytest.mark.parametrize("invalid_category", ["suspicious", "malicious", "allowlist", 123])
def test_hash_lookup_rejects_invalid_dataset_category(invalid_category):
    resp = copy.deepcopy(SAMPLE_FINDINGS_RESPONSE)
    resp["evidence"]["hash_table_lookup"]["dataset_category"] = invalid_category
    with pytest.raises(DSAEngineSchemaError, match="Invalid 'dataset_category' in 'hash_table_lookup'"):
        validate_engine_response(resp)


def test_hash_lookup_rejects_non_string_matched_key():
    resp = copy.deepcopy(SAMPLE_FINDINGS_RESPONSE)
    resp["evidence"]["hash_table_lookup"]["matched_key"] = 12345
    with pytest.raises(DSAEngineSchemaError, match="'hash_table_lookup.matched_key' must be a string or null"):
        validate_engine_response(resp)


def test_hash_lookup_rejects_non_null_fields_when_matched_is_false():
    resp = copy.deepcopy(SAMPLE_CLEAN_RESPONSE)
    resp["evidence"]["hash_table_lookup"] = {
        "matched": False,
        "target_type": "url_exact",
        "dataset_category": None,
        "matched_key": None,
    }
    with pytest.raises(DSAEngineSchemaError, match="target_type must be null when matched is false"):
        validate_engine_response(resp)

    resp["evidence"]["hash_table_lookup"]["target_type"] = None
    resp["evidence"]["hash_table_lookup"]["dataset_category"] = "known_phishing"
    with pytest.raises(DSAEngineSchemaError, match="dataset_category must be null when matched is false"):
        validate_engine_response(resp)

    resp["evidence"]["hash_table_lookup"]["dataset_category"] = None
    resp["evidence"]["hash_table_lookup"]["matched_key"] = "some-key"
    with pytest.raises(DSAEngineSchemaError, match="matched_key must be null when matched is false"):
        validate_engine_response(resp)


def test_hash_lookup_rejects_null_target_or_category_when_matched_is_true():
    resp = copy.deepcopy(SAMPLE_CLEAN_RESPONSE)
    resp["evidence"]["hash_table_lookup"] = {
        "matched": True,
        "target_type": None,
        "dataset_category": "known_phishing",
        "matched_key": "evil.com",
    }
    with pytest.raises(DSAEngineSchemaError, match="target_type cannot be null when matched is true"):
        validate_engine_response(resp)

    resp["evidence"]["hash_table_lookup"]["target_type"] = "domain_exact"
    resp["evidence"]["hash_table_lookup"]["dataset_category"] = None
    with pytest.raises(DSAEngineSchemaError, match="dataset_category cannot be null when matched is true"):
        validate_engine_response(resp)


def test_hash_lookup_accepts_valid_match():
    resp = copy.deepcopy(SAMPLE_CLEAN_RESPONSE)
    resp["evidence"]["hash_table_lookup"] = {
        "matched": True,
        "target_type": "domain_exact",
        "dataset_category": "known_phishing",
        "matched_key": "malicious-update-portal.net",
    }
    validated = validate_engine_response(resp)
    assert validated["evidence"]["hash_table_lookup"]["matched"] is True


# ============================================================================
# 15. Levenshtein Analysis Validation Tests
# ============================================================================

def test_levenshtein_rejects_non_dict():
    resp = copy.deepcopy(SAMPLE_FINDINGS_RESPONSE)
    resp["evidence"]["levenshtein_analysis"] = "none"
    with pytest.raises(DSAEngineSchemaError, match="'evidence.levenshtein_analysis' must be an object"):
        validate_engine_response(resp)


@pytest.mark.parametrize("req_field", [
    "analyzed_domain",
    "closest_candidate",
    "edit_distance",
    "similarity_ratio",
    "threshold_used",
    "is_typosquat_candidate",
])
def test_levenshtein_rejects_missing_field(req_field):
    resp = copy.deepcopy(SAMPLE_FINDINGS_RESPONSE)
    del resp["evidence"]["levenshtein_analysis"][req_field]
    with pytest.raises(DSAEngineSchemaError, match=f"'levenshtein_analysis' missing field: {req_field!r}"):
        validate_engine_response(resp)


def test_levenshtein_rejects_non_string_analyzed_domain():
    resp = copy.deepcopy(SAMPLE_FINDINGS_RESPONSE)
    resp["evidence"]["levenshtein_analysis"]["analyzed_domain"] = 123
    with pytest.raises(DSAEngineSchemaError, match="'levenshtein_analysis.analyzed_domain' must be a string"):
        validate_engine_response(resp)


def test_levenshtein_rejects_non_string_closest_candidate():
    resp = copy.deepcopy(SAMPLE_FINDINGS_RESPONSE)
    resp["evidence"]["levenshtein_analysis"]["closest_candidate"] = 123
    with pytest.raises(DSAEngineSchemaError, match="'levenshtein_analysis.closest_candidate' must be a string or null"):
        validate_engine_response(resp)


@pytest.mark.parametrize("invalid_threshold", [True, False, 0, -1, 1.5, "2", None])
def test_levenshtein_rejects_invalid_threshold(invalid_threshold):
    resp = copy.deepcopy(SAMPLE_FINDINGS_RESPONSE)
    resp["evidence"]["levenshtein_analysis"]["threshold_used"] = invalid_threshold
    with pytest.raises(DSAEngineSchemaError, match="'levenshtein_analysis.threshold_used' must be an integer >= 1"):
        validate_engine_response(resp)


@pytest.mark.parametrize("invalid_typosquat", [1, 0, "true", "false", None, []])
def test_levenshtein_rejects_non_boolean_typosquat(invalid_typosquat):
    resp = copy.deepcopy(SAMPLE_FINDINGS_RESPONSE)
    resp["evidence"]["levenshtein_analysis"]["is_typosquat_candidate"] = invalid_typosquat
    with pytest.raises(DSAEngineSchemaError, match="'levenshtein_analysis.is_typosquat_candidate' must be a boolean"):
        validate_engine_response(resp)


def test_levenshtein_rejects_non_null_fields_when_candidate_is_null():
    resp = copy.deepcopy(SAMPLE_CLEAN_RESPONSE)
    resp["evidence"]["levenshtein_analysis"]["edit_distance"] = 0
    with pytest.raises(DSAEngineSchemaError, match="edit_distance.*must be null when closest_candidate is null"):
        validate_engine_response(resp)

    resp["evidence"]["levenshtein_analysis"]["edit_distance"] = None
    resp["evidence"]["levenshtein_analysis"]["similarity_ratio"] = 0.5
    with pytest.raises(DSAEngineSchemaError, match="similarity_ratio.*must be null when closest_candidate is null"):
        validate_engine_response(resp)

    resp["evidence"]["levenshtein_analysis"]["similarity_ratio"] = None
    resp["evidence"]["levenshtein_analysis"]["is_typosquat_candidate"] = True
    with pytest.raises(DSAEngineSchemaError, match="is_typosquat_candidate.*must be false when closest_candidate is null"):
        validate_engine_response(resp)


@pytest.mark.parametrize("invalid_distance", [True, False, -1, -5, 1.5, "1"])
def test_levenshtein_rejects_invalid_edit_distance_when_candidate_present(invalid_distance):
    resp = copy.deepcopy(SAMPLE_FINDINGS_RESPONSE)
    resp["evidence"]["levenshtein_analysis"]["edit_distance"] = invalid_distance
    with pytest.raises(DSAEngineSchemaError, match="edit_distance.*must be a non-negative integer"):
        validate_engine_response(resp)


@pytest.mark.parametrize("invalid_ratio", [
    True,
    False,
    -0.1,
    1.1,
    float("inf"),
    float("-inf"),
    float("nan"),
    "0.9",
])
def test_levenshtein_rejects_invalid_similarity_ratio_when_candidate_present(invalid_ratio):
    resp = copy.deepcopy(SAMPLE_FINDINGS_RESPONSE)
    resp["evidence"]["levenshtein_analysis"]["similarity_ratio"] = invalid_ratio
    with pytest.raises(DSAEngineSchemaError, match="similarity_ratio.*must be a finite number between 0.0 and 1.0"):
        validate_engine_response(resp)


def test_levenshtein_rejects_inconsistent_typosquat_flag():
    resp = copy.deepcopy(SAMPLE_FINDINGS_RESPONSE)
    resp["evidence"]["levenshtein_analysis"]["edit_distance"] = 0
    resp["evidence"]["levenshtein_analysis"]["is_typosquat_candidate"] = True
    with pytest.raises(DSAEngineSchemaError, match="Inconsistent 'is_typosquat_candidate'=true with edit_distance=0"):
        validate_engine_response(resp)

    resp["evidence"]["levenshtein_analysis"]["edit_distance"] = 3
    resp["evidence"]["levenshtein_analysis"]["threshold_used"] = 2
    resp["evidence"]["levenshtein_analysis"]["is_typosquat_candidate"] = True
    with pytest.raises(DSAEngineSchemaError, match="Inconsistent 'is_typosquat_candidate'=true with edit_distance=3 > threshold=2"):
        validate_engine_response(resp)


# ============================================================================
# 16. Response Structure, Warnings, Errors, and Bridge Integration Tests
# ============================================================================

def test_response_rejects_non_string_request_id():
    resp = copy.deepcopy(SAMPLE_CLEAN_RESPONSE)
    resp["request_id"] = 12345
    with pytest.raises(DSAEngineSchemaError, match="'request_id' must be a string or null"):
        validate_engine_response(resp)


def test_response_rejects_invalid_warnings():
    resp = copy.deepcopy(SAMPLE_CLEAN_RESPONSE)
    resp["warnings"] = "single warning"
    with pytest.raises(DSAEngineSchemaError, match="'warnings' must be an array of strings"):
        validate_engine_response(resp)

    resp["warnings"] = ["valid warning", 123]
    with pytest.raises(DSAEngineSchemaError, match="'warnings' must be an array of strings"):
        validate_engine_response(resp)


def test_response_rejects_error_field_when_status_is_ok():
    resp = copy.deepcopy(SAMPLE_CLEAN_RESPONSE)
    resp["error"] = {"code": "ERR", "message": "something happened"}
    with pytest.raises(DSAEngineSchemaError, match="error=null when status is 'ok'"):
        validate_engine_response(resp)


@pytest.mark.parametrize("invalid_err_obj", [None, "error message", 123, []])
def test_response_rejects_invalid_error_on_status_error(invalid_err_obj):
    resp = copy.deepcopy(SAMPLE_CLEAN_RESPONSE)
    resp["status"] = "error"
    resp["error"] = invalid_err_obj
    with pytest.raises(DSAEngineSchemaError, match="valid 'error' object containing 'message'"):
        validate_engine_response(resp)


def test_response_rejects_error_with_missing_or_non_string_message():
    resp = copy.deepcopy(SAMPLE_CLEAN_RESPONSE)
    resp["status"] = "error"
    resp["error"] = {"code": "FAIL"}  # missing message
    with pytest.raises(DSAEngineSchemaError, match="valid 'error' object containing 'message'"):
        validate_engine_response(resp)

    resp["error"] = {"message": 500}
    with pytest.raises(DSAEngineSchemaError, match="valid 'error' object containing 'message'"):
        validate_engine_response(resp)


def test_response_rejects_error_with_non_string_code():
    resp = copy.deepcopy(SAMPLE_CLEAN_RESPONSE)
    resp["status"] = "error"
    resp["error"] = {"message": "failed", "code": 500}
    with pytest.raises(DSAEngineSchemaError, match="'code' must be a string or null"):
        validate_engine_response(resp)


@pytest.mark.parametrize("missing_evidence_obj", ["trie_matches", "hash_table_lookup", "levenshtein_analysis"])
def test_response_rejects_missing_evidence_sub_objects(missing_evidence_obj):
    resp = copy.deepcopy(SAMPLE_FINDINGS_RESPONSE)
    del resp["evidence"][missing_evidence_obj]
    with pytest.raises(DSAEngineSchemaError, match=f"evidence missing required object: {missing_evidence_obj!r}"):
        validate_engine_response(resp)


def test_bridge_subprocess_rejects_malformed_evidence_types(tmp_path):
    fake_exe = tmp_path / "phishtrace_engine"
    fake_exe.touch()

    malformed_response = copy.deepcopy(SAMPLE_FINDINGS_RESPONSE)
    # inject boolean start_index into trie_matches
    malformed_response["evidence"]["trie_matches"][0]["start_index"] = True

    with patch("subprocess.run") as mock_run:
        mock_run.return_value = _make_mock_process(
            returncode=0,
            stdout=json.dumps(malformed_response),
        )

        result = invoke_dsa_engine(
            url="https://paypa1.com/login",
            engine_path=fake_exe,
        )

    assert result.available is False
    assert result.status == "unavailable"
    assert result.assessment_label == "not_assessed"
    assert result.error is not None
    assert result.error["code"] == "SCHEMA_MISMATCH"
    assert "start_index" in result.error["message"]


@pytest.mark.parametrize("invalid_req_id", [12345, True, False, ["list"], {"obj": 1}])
def test_build_engine_request_rejects_non_string_request_id(invalid_req_id):
    with pytest.raises(DSAEngineSchemaError, match="request_id must be a string or null"):
        build_engine_request("https://example.com", request_id=invalid_req_id)


@pytest.mark.parametrize("invalid_timeout", [0, -1, -5.5, float("inf"), float("-inf"), float("nan"), True, False, "1.5"])
def test_build_engine_request_rejects_invalid_timeout(invalid_timeout):
    with pytest.raises(DSAEngineSchemaError, match="timeout_seconds must be a positive finite number"):
        build_engine_request("https://example.com", timeout_seconds=invalid_timeout)


def test_build_engine_request_defaults_none_timeout():
    req = build_engine_request("https://example.com", timeout_seconds=None)
    assert req["timeout_ms"] == 1500


def test_resolve_engine_path_ignores_whitespace_env(monkeypatch):
    monkeypatch.setenv("PHISHTRACE_ENGINE_PATH", "   ")
    resolved = resolve_engine_path()
    assert resolved.name == "phishtrace_engine"
    assert str(resolved).endswith("phishtrace_engine")


def test_invoke_dsa_engine_output_too_large(monkeypatch):
    """Engine stdout exceeding 1MB limit is safely rejected."""
    monkeypatch.setattr(Path, "is_file", lambda self: True)
    huge_stdout = " " * (1024 * 1024 + 100)
    monkeypatch.setattr(
        subprocess,
        "run",
        lambda *args, **kwargs: _make_mock_process(stdout=huge_stdout),
    )
    result = invoke_dsa_engine("https://example.com")
    assert result.available is False
    assert result.status == "unavailable"
    assert result.error is not None
    assert result.error["code"] == "OUTPUT_TOO_LARGE"


def test_invoke_dsa_engine_empty_stdout(monkeypatch):
    """Engine stdout producing only whitespace is rejected with EMPTY_OUTPUT."""
    monkeypatch.setattr(Path, "is_file", lambda self: True)
    monkeypatch.setattr(
        subprocess,
        "run",
        lambda *args, **kwargs: _make_mock_process(stdout="   \n"),
    )
    result = invoke_dsa_engine("https://example.com")
    assert result.available is False
    assert result.status == "unavailable"
    assert result.error is not None
    assert result.error["code"] == "EMPTY_OUTPUT"


# ==============================================================================
# PHASE 3.2 REGRESSION TESTS: SUBPROCESS SAFETY & ENGINE PATH HARDENING
# ==============================================================================


def _make_test_script(tmp_path: Path, python_body: str, filename: str = "fake_engine") -> Path:
    """Create an executable POSIX shell wrapper running Python code.

    Writing python code to a separate file and executing it preserves standard
    input for the engine JSON request pipe while avoiding kernel shebang
    splitting on virtualenv paths containing spaces.
    """
    py_path = tmp_path / f"{filename}.py"
    py_path.write_text(python_body)
    sh_path = tmp_path / f"{filename}.sh"
    sh_content = f'#!/bin/sh\nexec "{sys.executable}" "{py_path}" "$@"\n'
    sh_path.write_text(sh_content)
    sh_path.chmod(0o755)
    return sh_path


def test_subprocess_stdout_within_limit(tmp_path):
    """Subprocess with valid bounded output completes cleanly and produces EngineResult."""
    body = """
import sys, json
data = json.load(sys.stdin)
resp = {
    "schema_version": "1.0",
    "status": "ok",
    "request_id": data.get("request_id"),
    "evidence": {
        "trie_matches": [],
        "hash_table_lookup": {"matched": False, "target_type": None, "dataset_category": None, "matched_key": None},
        "levenshtein_analysis": {"analyzed_domain": "example.com", "closest_candidate": None, "edit_distance": None, "similarity_ratio": None, "threshold_used": 2, "is_typosquat_candidate": False}
    },
    "engine_metadata": {"name": "TestEngine", "version": "1.0.0", "build": "test-build", "execution_time_ms": 0.5}
}
sys.stdout.write(json.dumps(resp))
sys.stdout.flush()
"""
    script = _make_test_script(tmp_path, body)
    result = invoke_dsa_engine(
        "https://example.com",
        engine_path=script,
        request_id="req-clean-1",
        timeout_seconds=5.0,
    )
    assert result.available is True
    assert result.status == "ok"
    assert result.request_id == "req-clean-1"
    assert result.engine_metadata["name"] == "TestEngine"


def test_subprocess_streaming_stdout_overflow_terminates_child(tmp_path):
    """Child streaming stdout exceeding 1MB is terminated promptly during streaming and reaped."""
    body = """
import sys, time
# Stream 3 MB of data
chunk = "A" * 8192
for _ in range(3 * 1024 * 1024 // 8192):
    sys.stdout.write(chunk)
    sys.stdout.flush()
# If kill failed, sleep to prove kill happened promptly
time.sleep(10)
"""
    script = _make_test_script(tmp_path, body)
    start_t = time.monotonic()
    result = invoke_dsa_engine("https://example.com", engine_path=script, timeout_seconds=4.0)
    elapsed = time.monotonic() - start_t
    assert result.available is False
    assert result.status == "unavailable"
    assert result.error is not None
    assert result.error["code"] == "OUTPUT_TOO_LARGE"
    # Child must be killed promptly on overflow without waiting for timeout (elapsed << 4.0s)
    assert elapsed < 2.0


def test_run_engine_subprocess_direct_overflow_reaps_child(tmp_path):
    """_run_engine_subprocess directly terminates child, closes pipes, and reaps child."""
    body = """
import sys, time
for _ in range(100):
    sys.stdout.write("B" * 4096)
    sys.stdout.flush()
time.sleep(5)
"""
    script = _make_test_script(tmp_path, body)
    returncode, stdout_bytes, stderr_bytes, timed_out, too_large = _run_engine_subprocess(
        executable=script,
        request_bytes=b"{}",
        timeout_seconds=3.0,
        max_stdout=1024,
        max_stderr=1024,
    )
    assert too_large is True
    assert timed_out is False
    assert returncode != 0
    # Process must have been killed and reaped, and memory buffer strictly bounded
    assert len(stdout_bytes) <= 1024 + 8192


def test_subprocess_bounded_stderr_drain_without_deadlock(tmp_path):
    """Subprocess filling stderr with 200KB does not deadlock, and retained stderr is capped."""
    body = """
import sys, json
# Write 200 KB to stderr (well above default 64KB OS pipe buffer)
sys.stderr.write("E" * 200000)
sys.stderr.flush()

resp = {
    "schema_version": "1.0",
    "status": "ok",
    "evidence": {
        "trie_matches": [],
        "hash_table_lookup": {"matched": False, "target_type": None, "dataset_category": None, "matched_key": None},
        "levenshtein_analysis": {"analyzed_domain": "example.com", "closest_candidate": None, "edit_distance": None, "similarity_ratio": None, "threshold_used": 2, "is_typosquat_candidate": False}
    },
    "engine_metadata": {"name": "StderrEngine", "version": "1.0", "build": "test", "execution_time_ms": 0.1}
}
sys.stdout.write(json.dumps(resp))
sys.stdout.flush()
"""
    script = _make_test_script(tmp_path, body)
    returncode, stdout_bytes, stderr_bytes, timed_out, too_large = _run_engine_subprocess(
        executable=script,
        request_bytes=b"{}",
        timeout_seconds=3.0,
        max_stdout=MAX_STDOUT_BYTES,
        max_stderr=MAX_STDERR_BYTES,
    )
    assert returncode == 0
    assert timed_out is False
    assert too_large is False
    # Pipe did not deadlock, and retained stderr does not exceed MAX_STDERR_BYTES (64 KB)
    assert len(stderr_bytes) == MAX_STDERR_BYTES

    # Also verify invoke_dsa_engine succeeds
    res = invoke_dsa_engine("https://example.com", engine_path=script)
    assert res.available is True
    assert res.status == "ok"


def test_subprocess_timeout_reaps_child(tmp_path):
    """Subprocess exceeding timeout deadline is terminated and reaped."""
    body = """
import time
time.sleep(10)
"""
    script = _make_test_script(tmp_path, body)
    start_t = time.monotonic()
    result = invoke_dsa_engine("https://example.com", engine_path=script, timeout_seconds=0.2)
    elapsed = time.monotonic() - start_t
    assert result.available is False
    assert result.status == "unavailable"
    assert result.error is not None
    assert result.error["code"] == "TIMEOUT"
    assert elapsed < 1.5


def test_subprocess_nonzero_exit_status(tmp_path):
    """Subprocess exiting with non-zero status returns structured PROCESS_CRASHED."""
    body = """
import sys
sys.stderr.write("Fatal crash during engine initialization\\n")
sys.exit(42)
"""
    script = _make_test_script(tmp_path, body)
    result = invoke_dsa_engine("https://example.com", engine_path=script)
    assert result.available is False
    assert result.status == "unavailable"
    assert result.error["code"] == "PROCESS_CRASHED"
    assert result.error["details"]["returncode"] == 42
    assert "Fatal crash" in result.error["details"]["stderr"]


def test_subprocess_empty_stdout_returns_error(tmp_path):
    """Subprocess exiting cleanly with empty stdout returns EMPTY_OUTPUT."""
    body = """
import sys
sys.exit(0)
"""
    script = _make_test_script(tmp_path, body)
    result = invoke_dsa_engine("https://example.com", engine_path=script)
    assert result.available is False
    assert result.status == "unavailable"
    assert result.error["code"] == "EMPTY_OUTPUT"


def test_subprocess_malformed_json_returns_error(tmp_path):
    """Subprocess outputting non-JSON text returns INVALID_JSON."""
    body = """
import sys
sys.stdout.write("NOT_VALID_JSON{")
sys.stdout.flush()
"""
    script = _make_test_script(tmp_path, body)
    result = invoke_dsa_engine("https://example.com", engine_path=script)
    assert result.available is False
    assert result.status == "unavailable"
    assert result.error["code"] == "INVALID_JSON"


def test_subprocess_missing_executable_returns_error(tmp_path):
    """Passing non-existent executable path returns ENGINE_NOT_FOUND."""
    fake_path = tmp_path / "nonexistent_binary"
    result = invoke_dsa_engine("https://example.com", engine_path=fake_path)
    assert result.available is False
    assert result.status == "unavailable"
    assert result.error["code"] == "ENGINE_NOT_FOUND"


def test_subprocess_valid_response_with_request_id(tmp_path):
    """Valid engine response echoing request_id is correctly verified and returned."""
    body = """
import sys, json
data = json.load(sys.stdin)
resp = {
    "schema_version": "1.0",
    "status": "ok",
    "request_id": data.get("request_id"),
    "evidence": {
        "trie_matches": [
            {
                "pattern": "paypal",
                "category": "brand_name",
                "matched_in": "hostname",
                "start_index": 0,
                "length": 6
            }
        ],
        "hash_table_lookup": {"matched": False, "target_type": None, "dataset_category": None, "matched_key": None},
        "levenshtein_analysis": {"analyzed_domain": "paypal.com", "closest_candidate": None, "edit_distance": None, "similarity_ratio": None, "threshold_used": 2, "is_typosquat_candidate": False}
    },
    "engine_metadata": {"name": "TestEngine", "version": "1.0.0", "build": "test-build", "execution_time_ms": 0.2}
}
sys.stdout.write(json.dumps(resp))
sys.stdout.flush()
"""
    script = _make_test_script(tmp_path, body)
    result = invoke_dsa_engine("https://paypal.com", engine_path=script, request_id="req-echo-99")
    assert result.available is True
    assert result.request_id == "req-echo-99"
    assert len(result.evidence["trie_matches"]) == 1


# ------------------------------------------------------------------------------
# Engine Path Resolution Tests
# ------------------------------------------------------------------------------


def test_resolve_engine_path_precedence_explicit(tmp_path, monkeypatch):
    """Configured path has absolute first priority over environment and candidates."""
    explicit_file = tmp_path / "explicit_engine"
    explicit_file.write_text("bin")
    explicit_file.chmod(0o755)

    env_file = tmp_path / "env_engine"
    env_file.write_text("bin")
    env_file.chmod(0o755)

    monkeypatch.setenv("PHISHTRACE_ENGINE_PATH", str(env_file))

    resolved = resolve_engine_path(configured_path=explicit_file)
    assert resolved == explicit_file.resolve()


def test_resolve_engine_path_precedence_env(tmp_path, monkeypatch):
    """PHISHTRACE_ENGINE_PATH has priority over repository candidates when configured_path is None."""
    env_file = tmp_path / "env_engine"
    env_file.write_text("bin")
    env_file.chmod(0o755)

    monkeypatch.setenv("PHISHTRACE_ENGINE_PATH", str(env_file))

    resolved = resolve_engine_path(configured_path=None)
    assert resolved == env_file.resolve()


def test_resolve_engine_path_prefers_build_over_bin(monkeypatch):
    """When both build and bin candidates exist, engine/build/ is selected before engine/bin/."""
    checked_paths: list[str] = []

    def mock_is_file(path_obj: Path) -> bool:
        str_p = str(path_obj)
        checked_paths.append(str_p)
        if "engine/build/phishtrace_engine" in str_p or "engine/bin/phishtrace_engine" in str_p:
            return True
        return False

    monkeypatch.delenv("PHISHTRACE_ENGINE_PATH", raising=False)
    monkeypatch.setattr(Path, "is_file", mock_is_file)
    monkeypatch.setattr(Path, "resolve", lambda self: self)

    resolved = resolve_engine_path()
    assert "engine/build/phishtrace_engine" in str(resolved)
    # Because engine/build/ was found first, candidate evaluation short-circuits before bin
    assert any("engine/build" in p for p in checked_paths)
    assert not any("engine/bin" in p for p in checked_paths)


def test_resolve_engine_path_falls_back_to_bin_if_build_missing(monkeypatch):
    """When engine/build/ does not exist, resolution cleanly falls back to engine/bin/."""
    checked_paths: list[str] = []

    def mock_is_file(path_obj: Path) -> bool:
        str_p = str(path_obj)
        checked_paths.append(str_p)
        if "engine/build" in str_p:
            return False  # build missing
        if "engine/bin/phishtrace_engine" in str_p:
            return True  # bin present
        return False

    monkeypatch.delenv("PHISHTRACE_ENGINE_PATH", raising=False)
    monkeypatch.setattr(Path, "is_file", mock_is_file)
    monkeypatch.setattr(Path, "resolve", lambda self: self)

    resolved = resolve_engine_path()
    assert "engine/bin/phishtrace_engine" in str(resolved)
    # Both were checked, build before bin
    build_idx = next(i for i, p in enumerate(checked_paths) if "engine/build" in p)
    bin_idx = next(i for i, p in enumerate(checked_paths) if "engine/bin" in p)
    assert build_idx < bin_idx


def test_resolve_engine_path_symlink_resolution(tmp_path):
    """Valid symlink to engine binary is successfully resolved to target."""
    target_bin = tmp_path / "real_engine"
    target_bin.write_text("binary")
    target_bin.chmod(0o755)

    symlink_bin = tmp_path / "symlink_engine"
    symlink_bin.symlink_to(target_bin)

    resolved = resolve_engine_path(configured_path=symlink_bin)
    assert resolved == target_bin.resolve()


def test_resolve_engine_path_ignores_whitespace_configured_path(monkeypatch):
    """Whitespace-only configured_path is ignored and falls back to candidate discovery."""
    monkeypatch.delenv("PHISHTRACE_ENGINE_PATH", raising=False)
    resolved = resolve_engine_path(configured_path="   \t\n")
    assert resolved.name == "phishtrace_engine"
    assert "build" in str(resolved)


def test_resolve_engine_path_no_unintended_cwd_selection(tmp_path, monkeypatch):
    """An unrelated executable in cwd is not selected over repository build artifact."""
    unrelated_exec = tmp_path / "phishtrace_engine"
    unrelated_exec.write_text("unrelated")
    unrelated_exec.chmod(0o755)

    monkeypatch.chdir(tmp_path)
    monkeypatch.delenv("PHISHTRACE_ENGINE_PATH", raising=False)

    resolved = resolve_engine_path()
    # The resolved binary must not be the unrelated binary in tmp_path
    assert resolved != unrelated_exec.resolve()


def test_resolve_engine_path_missing_executable_behavior(monkeypatch):
    """When no engine binary exists at all, returns default candidate for deterministic error."""
    monkeypatch.delenv("PHISHTRACE_ENGINE_PATH", raising=False)
    monkeypatch.setattr(Path, "is_file", lambda self: False)

    resolved = resolve_engine_path()
    assert resolved.name == "phishtrace_engine"
    assert "engine/build/phishtrace_engine" in str(resolved)


