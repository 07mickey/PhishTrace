"""Unit and Regression Tests for C++ Engine Reference Data Selection.

Validates Phase 7.4 Requirements:
1. The default backend path resolves correctly from the repository layout.
2. PHISHTRACE_DATA_DIR overrides the default.
3. Explicit --data-dir selection takes precedence.
4. Missing or malformed required files produce clear errors.
5. Synthetic fixtures do not unexpectedly override configured reference data.
6. A missing dataset cannot lead to a benign assessment.
"""
from __future__ import annotations

import os
from pathlib import Path
import pytest

from backend.app import create_app
from backend.config import Config
from backend.services.dsa_engine_bridge import (
    invoke_dsa_engine,
    resolve_engine_data_dir,
    resolve_engine_path,
)


@pytest.fixture
def repo_root() -> Path:
    module_dir = Path(__file__).resolve().parent
    return module_dir.parent.parent.parent


@pytest.fixture
def real_engine_path() -> Path:
    engine_exe = resolve_engine_path()
    if not engine_exe.is_file():
        pytest.skip(f"Compiled C++ engine binary not found at {engine_exe}")
    return engine_exe


def test_default_backend_path_resolves_correctly_from_repo_layout(monkeypatch):
    """Requirement 1: Default ENGINE_DATA_DIR resolves to existing reference dataset directory."""
    monkeypatch.delenv("PHISHTRACE_DATA_DIR", raising=False)
    app = create_app()
    data_dir_str = app.config.get("ENGINE_DATA_DIR")
    assert data_dir_str is not None, "ENGINE_DATA_DIR must not be None by default"
    data_dir = Path(data_dir_str)
    assert data_dir.is_dir(), f"Resolved data_dir does not exist: {data_dir}"
    assert (data_dir / "known_malicious.txt").is_file()
    assert (data_dir / "reference_brands.txt").is_file()
    assert (data_dir / "suspicious_patterns.txt").is_file()


def test_env_var_overrides_default_backend_path(tmp_path, monkeypatch):
    """Requirement 2: PHISHTRACE_DATA_DIR overrides default in Config and create_app."""
    custom_dir = tmp_path / "custom_reference_data"
    custom_dir.mkdir()
    (custom_dir / "known_malicious.txt").write_text("test.example,phishing,Test\n")
    (custom_dir / "reference_brands.txt").write_text("custombrand\n")
    (custom_dir / "suspicious_patterns.txt").write_text("token,security_token\n")

    monkeypatch.setenv("PHISHTRACE_DATA_DIR", str(custom_dir))
    app = create_app()
    assert app.config.get("ENGINE_DATA_DIR") == str(custom_dir.resolve())


def test_explicit_data_dir_argument_takes_highest_precedence(tmp_path, monkeypatch):
    """Requirement 3: Explicit argument to resolve_engine_data_dir overrides env and default."""
    explicit_dir = tmp_path / "explicit_dir"
    explicit_dir.mkdir()
    env_dir = tmp_path / "env_dir"
    env_dir.mkdir()

    monkeypatch.setenv("PHISHTRACE_DATA_DIR", str(env_dir))

    resolved = resolve_engine_data_dir(str(explicit_dir))
    assert resolved == explicit_dir.resolve()


def test_missing_data_directory_returns_dataset_not_found(real_engine_path):
    """Requirement 4a: Non-existent data directory returns structured DATASET_NOT_FOUND error."""
    nonexistent = Path("/nonexistent/phish_data_dir_12345")
    result = invoke_dsa_engine(
        "https://example.com",
        engine_path=real_engine_path,
        data_dir=nonexistent,
    )
    assert result.available is False
    assert result.status == "unavailable"
    assert result.error is not None
    assert result.error["code"] == "DATASET_NOT_FOUND"
    assert "not found" in result.error["message"].lower()


def test_malformed_or_empty_data_directory_returns_init_failure(tmp_path, real_engine_path):
    """Requirement 4b: Empty data directory missing required files causes engine INIT_FAILURE."""
    empty_dir = tmp_path / "empty_dataset_dir"
    empty_dir.mkdir()

    result = invoke_dsa_engine(
        "https://example.com",
        engine_path=real_engine_path,
        data_dir=empty_dir,
    )
    assert result.available is False
    assert result.status == "error"
    assert result.error is not None
    assert result.error["code"] == "INIT_FAILURE"
    assert "failed to load" in result.error["message"].lower()


def test_synthetic_fixtures_do_not_override_configured_reference_data(monkeypatch, real_engine_path):
    """Requirement 5: Reference directory accurately loads reference brands and blacklist, not synthetic fixtures."""
    monkeypatch.delenv("PHISHTRACE_DATA_DIR", raising=False)
    app = create_app()
    app.config["GUEST_SCAN_LIMIT"] = 10
    client = app.test_client()

    # 1. Reference blacklist domain must match
    resp_ref = client.post("/api/scan", json={"url": "http://paypal-security-update.com/login"})
    data_ref = resp_ref.get_json()
    assert data_ref["evidence"]["hash_table_lookup"]["matched"] is True
    assert data_ref["evidence"]["hash_table_lookup"]["matched_key"] == "paypal-security-update.com"
    assert data_ref["assessment"]["label"] == "phishing"

    # 2. Reference brand lookalike must match, yielding conservative suspicious label with high risk
    resp_brand = client.post("/api/scan", json={"url": "https://paypa1.com/login"})
    data_brand = resp_brand.get_json()
    assert data_brand["evidence"]["levenshtein_analysis"]["closest_candidate"] == "paypal"
    assert data_brand["evidence"]["levenshtein_analysis"]["edit_distance"] == 1
    assert data_brand["assessment"]["label"] == "suspicious"
    assert data_brand["assessment"]["risk_level"] == "high"

    # 3. Synthetic-only domain must NOT match in reference environment
    resp_synth = client.post("/api/scan", json={"url": "https://apexbnk.test/login"})
    data_synth = resp_synth.get_json()
    # apexbank is only in data/synthetic, so in reference mode it must not match
    assert data_synth["evidence"]["levenshtein_analysis"]["closest_candidate"] != "apexbank"


def test_missing_dataset_cannot_lead_to_benign_assessment(monkeypatch):
    """Requirement 6: Missing dataset causes not_assessed/unknown, NEVER safe or clean."""
    app = create_app({"ENGINE_DATA_DIR": "/nonexistent/data/dir/must_fail"})
    client = app.test_client()

    resp = client.post("/api/scan", json={"url": "https://example.com/about"})
    assert resp.status_code == 200
    data = resp.get_json()

    assert data["detection_engine"]["integrated"] is False
    assert data["assessment"]["label"] == "not_assessed"
    assert data["assessment"]["risk_level"] == "unknown"
    assert "not_assessed" in data["assessment"]["label"]
    assert "safe" not in data["assessment"]["label"]
    assert "clean" not in data["assessment"]["label"]
    assert "no_threat_indicators_found" not in data["assessment"]["label"]


def test_synthetic_fixture_isolation_remains_available(repo_root, real_engine_path):
    """Explicitly passing data/synthetic operates cleanly in isolated fixture mode."""
    synth_dir = repo_root / "data" / "synthetic"
    if not synth_dir.is_dir():
        pytest.skip("Synthetic directory not found")

    result = invoke_dsa_engine(
        "https://apexbnk.test",
        engine_path=real_engine_path,
        data_dir=synth_dir,
    )
    assert result.available is True
    assert result.status == "ok"
    assert result.evidence is not None
    assert result.evidence["levenshtein_analysis"]["closest_candidate"] == "apexbank"
    assert result.evidence["levenshtein_analysis"]["edit_distance"] == 1
