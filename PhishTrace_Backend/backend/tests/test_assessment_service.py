"""Unit and Regression Tests for PhishTrace Conservative Assessment Service.

Validates:
- Every decision-policy branch (blacklist, typosquat, deceptive infra, heuristics, clean, unavailable, malformed).
- Strict non-safety mandate: NEVER emits 'safe' or 'clean'.
- Distinction between observed evidence (signals) and inferred verdicts (label/risk_level).
- Absence of invented confidence/probability floats.
- Determinism for identical inputs.
"""
from __future__ import annotations

import pytest

from backend.services.assessment_service import (
    PASSIVE_SAFETY_DISCLAIMER,
    PERMITTED_LABELS,
    AssessmentResult,
    assess_url,
)

BASE_FEATURES = {
    "url_length": 30,
    "hostname_length": 15,
    "dot_count": 1,
    "hyphen_count": 0,
    "digit_count": 0,
    "subdomain_count": 0,
    "uses_https": True,
    "hostname_is_ip_address": False,
    "has_at_symbol": False,
    "has_punycode_label": False,
    "uses_nonstandard_port": False,
    "query_parameter_count": 0,
    "path_segment_count": 1,
    "has_percent_encoding": False,
    "has_fragment": False,
}

CLEAN_EVIDENCE = {
    "trie_matches": [],
    "hash_table_lookup": {
        "matched": False,
        "target_type": None,
        "dataset_category": None,
        "matched_key": None,
    },
    "levenshtein_analysis": {
        "analyzed_domain": "example.org",
        "closest_candidate": None,
        "edit_distance": -1,
        "similarity_ratio": 0.0,
        "is_typosquat_candidate": False,
    },
}


# =============================================================================
# Branch 1 & 8: Engine Unavailable, Missing Evidence, Malformed Schema
# =============================================================================


def test_assess_url_engine_unavailable_returns_not_assessed():
    """Engine unavailable must yield not_assessed with unknown risk."""
    res = assess_url(
        url="https://example.com/test",
        features=BASE_FEATURES,
        engine_available=False,
        evidence=None,
    )
    assert res.label == "not_assessed"
    assert res.risk_level == "unknown"
    assert "engine_unavailable" in res.observed_signals
    assert "unavailable" in res.message.lower()
    assert res.disclaimer == PASSIVE_SAFETY_DISCLAIMER


def test_assess_url_none_evidence_when_available_returns_not_assessed():
    """Missing evidence dictionary must yield not_assessed."""
    res = assess_url(
        url="https://example.com/test",
        features=BASE_FEATURES,
        engine_available=True,
        evidence=None,
    )
    assert res.label == "not_assessed"
    assert res.risk_level == "unknown"


@pytest.mark.parametrize("bad_evidence", [
    "not_a_dict",
    12345,
    [],
    {"trie_matches": "not_a_list", "hash_table_lookup": {}, "levenshtein_analysis": {}},
    {"trie_matches": [], "hash_table_lookup": "not_a_dict", "levenshtein_analysis": {}},
    {"trie_matches": [], "hash_table_lookup": {}, "levenshtein_analysis": "not_a_dict"},
])
def test_assess_url_malformed_evidence_returns_not_assessed(bad_evidence):
    """Malformed evidence structures return not_assessed without crashing."""
    res = assess_url(
        url="https://example.com/test",
        features=BASE_FEATURES,
        engine_available=True,
        evidence=bad_evidence,
    )
    assert res.label == "not_assessed"
    assert res.risk_level == "unknown"


# =============================================================================
# Branch 2: Confirmed Threat Intelligence Blacklist Match
# =============================================================================


def test_assess_url_exact_blacklist_match_returns_phishing():
    """Exact hash table match against local threat reference list yields phishing."""
    evidence = {
        "trie_matches": [],
        "hash_table_lookup": {
            "matched": True,
            "target_type": "domain_exact",
            "dataset_category": "credential_harvesting",
            "matched_key": "paypal-login-scam.xyz",
        },
        "levenshtein_analysis": {
            "analyzed_domain": "paypal-login-scam.xyz",
            "closest_candidate": None,
            "is_typosquat_candidate": False,
        },
    }
    res = assess_url(
        url="https://paypal-login-scam.xyz/account",
        features=BASE_FEATURES,
        engine_available=True,
        evidence=evidence,
    )
    assert res.label == "phishing"
    assert res.risk_level == "high"
    assert any("reference_list_match" in s for s in res.observed_signals)
    assert any("exact_blacklist_hit" in s for s in res.observed_signals)
    assert "paypal-login-scam.xyz" in res.reasons[0]
    # Wording must be evidence-accurate: local reference list, noting static dataset provenance
    assert "local threat reference list" in res.reasons[0].lower()
    assert "static local dataset" in res.reasons[0].lower()
    assert "do not constitute a live verified threat feed" in res.reasons[0].lower()


def test_assess_url_brand_typosquat_wording_is_heuristic_candidate():
    """Brand lookalikes are accurately described as heuristic candidates, not confirmed proof."""
    evidence = {
        "trie_matches": [],
        "hash_table_lookup": {"matched": False},
        "levenshtein_analysis": {
            "analyzed_domain": "paypa1.com",
            "closest_candidate": "paypal",
            "edit_distance": 1,
            "similarity_ratio": 0.83,
            "is_typosquat_candidate": True,
        },
    }
    res = assess_url(
        url="https://paypa1.com/home",
        features=BASE_FEATURES,
        engine_available=True,
        evidence=evidence,
    )
    assert res.label == "suspicious"
    assert res.risk_level == "high"
    assert any("brand_lookalike" in s for s in res.observed_signals)
    assert "paypal" in res.reasons[0]
    # Wording must clarify it is an algorithmic similarity heuristic, not definitive proof
    assert "heuristic" in res.reasons[0].lower() or "candidate" in res.reasons[0].lower()
    assert "not definitive proof" in res.reasons[0].lower()
    assert "algorithmic similarity" in res.reasons[0].lower()


# =============================================================================
# Branch 3: Brand Typosquatting / Lookalike (Edit Distance <= 2)
# =============================================================================


def test_assess_url_brand_typosquat_returns_suspicious():
    """Heuristic brand lookalike (distance <= 2) alone yields suspicious with high risk, NOT phishing.

    Under conservative policy, algorithmic character similarity is an unverified signal
    warranting elevated caution, not definitive proof of malicious intent.
    """
    evidence = {
        "trie_matches": [],
        "hash_table_lookup": {"matched": False},
        "levenshtein_analysis": {
            "analyzed_domain": "paypa1.com",
            "closest_candidate": "paypal",
            "edit_distance": 1,
            "similarity_ratio": 0.83,
            "is_typosquat_candidate": True,
        },
    }
    res = assess_url(
        url="https://paypa1.com/home",
        features=BASE_FEATURES,
        engine_available=True,
        evidence=evidence,
    )
    assert res.label == "suspicious"
    assert res.label != "phishing"
    assert res.risk_level == "high"
    assert any("brand_lookalike" in s for s in res.observed_signals)
    assert "paypal" in res.reasons[0]
    assert "not definitive proof" in res.message.lower() or "not definitive proof" in res.reasons[0].lower()


# =============================================================================
# Branch 4: Deceptive Infrastructure with Credential Keywords
# =============================================================================


def test_assess_url_raw_ip_with_auth_keyword_returns_suspicious():
    """Direct IP address hosting authentication endpoints yields suspicious (not confirmed phishing).

    Structural anomalies alone do not prove malicious intent, but warrant high risk caution.
    """
    ip_features = dict(BASE_FEATURES, hostname_is_ip_address=True)
    evidence = {
        "trie_matches": [{"pattern": "login", "category": "credential_action"}],
        "hash_table_lookup": {"matched": False},
        "levenshtein_analysis": {"is_typosquat_candidate": False, "closest_candidate": None},
    }
    res = assess_url(
        url="http://192.0.2.1/login",
        features=ip_features,
        engine_available=True,
        evidence=evidence,
    )
    assert res.label == "suspicious"
    assert res.risk_level == "high"
    assert any("deceptive_infrastructure" in s for s in res.observed_signals)
    assert any("raw ip address host" in s for s in res.observed_signals)
    assert "structural anomalies alone do not prove malicious intent" in res.reasons[0].lower()


def test_assess_url_nonstandard_port_with_auth_keyword_returns_suspicious():
    """Non-standard port hosting authentication endpoints yields suspicious (not confirmed phishing)."""
    port_features = dict(BASE_FEATURES, uses_nonstandard_port=True)
    evidence = {
        "trie_matches": [{"pattern": "verify", "category": "urgency_keyword"}],
        "hash_table_lookup": {"matched": False},
        "levenshtein_analysis": {"is_typosquat_candidate": False, "closest_candidate": None},
    }
    res = assess_url(
        url="https://secure-gate.org:8443/verify",
        features=port_features,
        engine_available=True,
        evidence=evidence,
    )
    assert res.label == "suspicious"
    assert res.risk_level == "high"
    assert any("deceptive_infrastructure" in s for s in res.observed_signals)
    assert any("non-standard port" in s for s in res.observed_signals)


# =============================================================================
# Branch 5: Suspicious Heuristics (Conservative: NOT Confirmed Phishing)
# =============================================================================


def test_assess_url_multiple_keywords_on_standard_domain_returns_suspicious():
    """Multiple suspicious keywords alone must yield suspicious, NOT confirmed phishing.

    This directly mitigates the ~40% false-positive rate on legitimate university / govt SSO.
    """
    evidence = {
        "trie_matches": [
            {"pattern": "login", "category": "credential_action"},
            {"pattern": "verify", "category": "urgency_keyword"},
        ],
        "hash_table_lookup": {"matched": False},
        "levenshtein_analysis": {
            "analyzed_domain": "canvas.brown.edu",
            "is_typosquat_candidate": False,
            "closest_candidate": None,
        },
    }
    res = assess_url(
        url="https://canvas.brown.edu/login/verify",
        features=BASE_FEATURES,
        engine_available=True,
        evidence=evidence,
    )
    assert res.label == "suspicious"
    assert res.risk_level == "medium"
    assert "safe" not in res.label
    assert any("multiple_keywords" in s for s in res.observed_signals)


def test_assess_url_raw_ip_without_keywords_returns_suspicious():
    """Bare IP host without auth keywords yields suspicious, not phishing."""
    ip_features = dict(BASE_FEATURES, hostname_is_ip_address=True)
    res = assess_url(
        url="http://192.0.2.1/index.html",
        features=ip_features,
        engine_available=True,
        evidence=CLEAN_EVIDENCE,
    )
    assert res.label == "suspicious"
    assert res.risk_level == "medium"
    assert "raw_ip_host" in res.observed_signals


def test_assess_url_punycode_domain_returns_suspicious():
    """Punycode domain without confirmed brand lookalike yields suspicious."""
    puny_features = dict(BASE_FEATURES, has_punycode_label=True)
    res = assess_url(
        url="https://xn--e1afmkfd.org/page",
        features=puny_features,
        engine_available=True,
        evidence=CLEAN_EVIDENCE,
    )
    assert res.label == "suspicious"
    assert res.risk_level == "medium"
    assert "punycode_domain" in res.observed_signals


def test_assess_url_embedded_at_symbol_returns_suspicious():
    """Embedded @ symbol in URL authority yields suspicious."""
    at_features = dict(BASE_FEATURES, has_at_symbol=True)
    res = assess_url(
        url="https://admin@portal.org/home",
        features=at_features,
        engine_available=True,
        evidence=CLEAN_EVIDENCE,
    )
    assert res.label == "suspicious"
    assert res.risk_level == "medium"
    assert "embedded_at_symbol" in res.observed_signals


# =============================================================================
# Branch 6: Isolated Benign Keyword on Standard Domain
# =============================================================================


def test_assess_url_single_benign_keyword_returns_no_threat_indicators():
    """Single standard auth keyword on registered domain yields no_threat_indicators_found."""
    evidence = {
        "trie_matches": [{"pattern": "login", "category": "credential_action"}],
        "hash_table_lookup": {"matched": False},
        "levenshtein_analysis": {
            "analyzed_domain": "brown.edu",
            "is_typosquat_candidate": False,
            "closest_candidate": None,
        },
    }
    res = assess_url(
        url="https://brown.edu/login",
        features=BASE_FEATURES,
        engine_available=True,
        evidence=evidence,
    )
    assert res.label == "no_threat_indicators_found"
    assert res.risk_level == "low"
    assert "safe" not in res.label
    assert any("isolated_auth_keyword" in s for s in res.observed_signals)


# =============================================================================
# Branch 7: Clean / No Threat Indicators Found
# =============================================================================


def test_assess_url_clean_url_returns_no_threat_indicators():
    """Clean URL yields no_threat_indicators_found, NEVER safe or clean."""
    res = assess_url(
        url="https://example.org/about",
        features=BASE_FEATURES,
        engine_available=True,
        evidence=CLEAN_EVIDENCE,
    )
    assert res.label == "no_threat_indicators_found"
    assert res.risk_level == "none"
    assert "safe" not in res.label
    assert "clean" not in res.label
    assert "no_passive_threat_markers" in res.observed_signals
    assert "not a safety verdict" in res.message.lower()


# =============================================================================
# Core Security Mandates: Never Safe, Permitted Labels, Determinism
# =============================================================================


@pytest.mark.parametrize("test_case", [
    ("unavailable", False, None, BASE_FEATURES),
    ("clean", True, CLEAN_EVIDENCE, BASE_FEATURES),
    ("typosquat", True, {"trie_matches": [], "hash_table_lookup": {"matched": False}, "levenshtein_analysis": {"is_typosquat_candidate": True, "closest_candidate": "paypal", "edit_distance": 1}}, BASE_FEATURES),
    ("single_kw", True, {"trie_matches": [{"pattern": "login"}], "hash_table_lookup": {"matched": False}, "levenshtein_analysis": {"is_typosquat_candidate": False, "closest_candidate": None}}, BASE_FEATURES),
    ("multi_kw", True, {"trie_matches": [{"pattern": "login"}, {"pattern": "verify"}], "hash_table_lookup": {"matched": False}, "levenshtein_analysis": {"is_typosquat_candidate": False, "closest_candidate": None}}, BASE_FEATURES),
    ("blacklist", True, {"trie_matches": [], "hash_table_lookup": {"matched": True, "target_type": "domain_exact", "matched_key": "bad.xyz"}, "levenshtein_analysis": {"is_typosquat_candidate": False, "closest_candidate": None}}, BASE_FEATURES),
])
def test_assess_url_strict_permitted_labels_and_no_safe_verdicts(test_case):
    """Every branch must return a valid permitted label and never safe/clean."""
    _, avail, ev, feat = test_case
    res = assess_url("https://test.example/path", feat, avail, ev)

    assert res.label in PERMITTED_LABELS
    assert res.label not in ("safe", "clean", "benign", "secure")
    assert "safe" not in res.label
    assert "clean" not in res.label
    # No fake probability numbers
    d = res.to_dict()
    assert "confidence" not in d
    assert "probability" not in d
    assert "score" not in d


def test_assess_url_is_deterministic():
    """Identical inputs must produce identical assessment results."""
    res1 = assess_url("https://example.com/test", BASE_FEATURES, True, CLEAN_EVIDENCE)
    res2 = assess_url("https://example.com/test", BASE_FEATURES, True, CLEAN_EVIDENCE)
    assert res1 == res2
    assert res1.to_dict() == res2.to_dict()

