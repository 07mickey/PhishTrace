#!/usr/bin/env python3
"""
Unit tests for PhishTrace synthetic fixtures validation pipeline.
Member 3 (Dataset Engineering & Quality Assurance)

Covers:
- Verification of actual repository synthetic fixtures.
- Detection of non-reserved domain namespaces (e.g. attempting to use live TLDs).
- Detection of duplicate IDs in reference domains, vocabulary, and test cases.
- Enforcement of valid Trie category enums.
- Referential integrity for typosquatting candidate targets.
- Detection of missing or malformed CSV headers.
- Deterministic cryptographic checksum computation.
"""

import csv
import shutil
import tempfile
import unittest
from pathlib import Path
import sys

# Add scripts/data to sys.path
_SCRIPTS_DATA_DIR = Path(__file__).resolve().parents[1]
if str(_SCRIPTS_DATA_DIR) not in sys.path:
    sys.path.insert(0, str(_SCRIPTS_DATA_DIR))

from validate_synthetic_data import (
    EXPECTED_DETECTOR_CASES_HEADERS,
    EXPECTED_HASH_INDICATORS_HEADERS,
    EXPECTED_REFERENCE_DOMAINS_HEADERS,
    EXPECTED_TRIE_VOCABULARY_HEADERS,
    ValidationResult,
    compute_sha256,
    is_reserved_host,
    validate_detector_cases,
    validate_hash_indicators,
    validate_reference_domains,
    validate_synthetic_dataset,
    validate_trie_vocabulary,
)


class TestValidateSyntheticData(unittest.TestCase):
    """Test suite for synthetic fixture validation logic."""

    def setUp(self):
        self.test_dir = Path(tempfile.mkdtemp(prefix="test_synth_val_"))

    def tearDown(self):
        shutil.rmtree(self.test_dir, ignore_errors=True)

    def _write_csv(self, filename: str, headers: list, rows: list) -> Path:
        filepath = self.test_dir / filename
        with open(filepath, "w", encoding="utf-8", newline="\n") as f:
            writer = csv.writer(f)
            writer.writerow(headers)
            for r in rows:
                writer.writerow(r)
        return filepath

    def test_actual_repository_fixtures(self):
        """Verifies that the actual repository synthetic fixtures pass all validation rules."""
        actual_synth_dir = Path(__file__).resolve().parents[3] / "data" / "synthetic"
        if not actual_synth_dir.exists():
            actual_synth_dir = Path("data/synthetic")
        self.assertTrue(actual_synth_dir.exists(), "data/synthetic must exist")
        res = validate_synthetic_dataset(actual_synth_dir)
        self.assertTrue(res.is_valid, f"Actual synthetic fixtures failed validation: {res.errors}")
        self.assertEqual(len(res.errors), 0)
        self.assertGreaterEqual(res.counts["hash_indicators.csv"], 5)
        self.assertGreaterEqual(res.counts["reference_domains.csv"], 10)
        self.assertGreaterEqual(res.counts["trie_vocabulary.csv"], 35)
        self.assertGreaterEqual(res.counts["detector_cases.csv"], 20)

    def test_reserved_namespace_enforcement(self):
        """Tests that live Internet domains (e.g. .com, .org) trigger validation errors."""
        self.assertTrue(is_reserved_host("apexbank.test"))
        self.assertTrue(is_reserved_host("sub.test.invalid"))
        self.assertTrue(is_reserved_host("system.example"))
        self.assertTrue(is_reserved_host("localhost"))

        self.assertFalse(is_reserved_host("google.com"))
        self.assertFalse(is_reserved_host("paypal.com"))
        self.assertFalse(is_reserved_host("bank.org"))

        # Writing reference domain with non-reserved TLD
        bad_ref = self._write_csv(
            "reference_domains.csv",
            EXPECTED_REFERENCE_DOMAINS_HEADERS,
            [["ref-01", "realbank.com", "realbank", "realbank", "banking", "bad_tld"]],
        )
        res = ValidationResult()
        validate_reference_domains(bad_ref, res)
        self.assertFalse(res.is_valid)
        self.assertTrue(any("reserved testing namespace" in err for err in res.errors))

    def test_duplicate_domain_id_rejection(self):
        """Tests rejection of duplicate domain IDs in reference domains."""
        bad_ref = self._write_csv(
            "reference_domains.csv",
            EXPECTED_REFERENCE_DOMAINS_HEADERS,
            [
                ["ref-01", "brand-a.test", "branda", "branda", "tech", ""],
                ["ref-01", "brand-b.test", "brandb", "brandb", "tech", ""],
            ],
        )
        res = ValidationResult()
        validate_reference_domains(bad_ref, res)
        self.assertFalse(res.is_valid)
        self.assertTrue(any("Duplicate domain_id" in err for err in res.errors))

    def test_duplicate_token_rejection(self):
        """Tests rejection of duplicate tokens in Trie vocabulary."""
        bad_trie = self._write_csv(
            "trie_vocabulary.csv",
            EXPECTED_TRIE_VOCABULARY_HEADERS,
            [
                ["tok-01", "login", "credential_action", "desc", ""],
                ["tok-02", "login", "credential_action", "desc2", ""],
            ],
        )
        res = ValidationResult()
        validate_trie_vocabulary(bad_trie, res)
        self.assertFalse(res.is_valid)
        self.assertTrue(any("Duplicate token" in err for err in res.errors))

    def test_invalid_trie_category_rejection(self):
        """Tests rejection of unapproved Trie category enums."""
        bad_trie = self._write_csv(
            "trie_vocabulary.csv",
            EXPECTED_TRIE_VOCABULARY_HEADERS,
            [["tok-01", "token", "unsupported_cat", "desc", ""]],
        )
        res = ValidationResult()
        validate_trie_vocabulary(bad_trie, res)
        self.assertFalse(res.is_valid)
        self.assertTrue(any("Invalid category" in err for err in res.errors))

    def test_hash_indicators_validation_and_errors(self):
        """Tests validation of hash_indicators.csv including duplicates and reserved namespaces."""
        # Valid fixtures
        valid_hash = self._write_csv(
            "hash_indicators.csv",
            EXPECTED_HASH_INDICATORS_HEADERS,
            [
                ["hash-01", "url_exact", "https://bad.test/login", "known_phishing", "desc1"],
                ["hash-02", "domain_exact", "auth.service.test", "known_benign", "desc2"],
            ],
        )
        res = ValidationResult()
        urls, domains = validate_hash_indicators(valid_hash, res)
        self.assertTrue(res.is_valid)
        self.assertIn("https://bad.test/login", urls)
        self.assertIn("auth.service.test", domains)

        # Duplicate ID
        dup_id = self._write_csv(
            "hash_dup_id.csv",
            EXPECTED_HASH_INDICATORS_HEADERS,
            [
                ["hash-01", "url_exact", "https://bad1.test/login", "known_phishing", ""],
                ["hash-01", "url_exact", "https://bad2.test/login", "known_phishing", ""],
            ],
        )
        res = ValidationResult()
        validate_hash_indicators(dup_id, res)
        self.assertFalse(res.is_valid)
        self.assertTrue(any("Duplicate indicator_id" in err for err in res.errors))

        # Duplicate Value
        dup_val = self._write_csv(
            "hash_dup_val.csv",
            EXPECTED_HASH_INDICATORS_HEADERS,
            [
                ["hash-01", "url_exact", "https://bad1.test/login", "known_phishing", ""],
                ["hash-02", "url_exact", "https://bad1.test/login", "known_phishing", ""],
            ],
        )
        res = ValidationResult()
        validate_hash_indicators(dup_val, res)
        self.assertFalse(res.is_valid)
        self.assertTrue(any("Duplicate indicator_value" in err for err in res.errors))

        # Non-reserved domain
        non_res = self._write_csv(
            "hash_non_res.csv",
            EXPECTED_HASH_INDICATORS_HEADERS,
            [["hash-01", "domain_exact", "malicious-phishing.com", "known_phishing", ""]],
        )
        res = ValidationResult()
        validate_hash_indicators(non_res, res)
        self.assertFalse(res.is_valid)
        self.assertTrue(any("reserved testing namespace" in err for err in res.errors))

        # Invalid category / type
        inv_cat = self._write_csv(
            "hash_inv_cat.csv",
            EXPECTED_HASH_INDICATORS_HEADERS,
            [["hash-01", "invalid_type", "bad.test", "unknown_category", ""]],
        )
        res = ValidationResult()
        validate_hash_indicators(inv_cat, res)
        self.assertFalse(res.is_valid)
        self.assertTrue(any("Invalid indicator_type" in err for err in res.errors))
        self.assertTrue(any("Invalid dataset_category" in err for err in res.errors))

    def test_inconsistent_hash_match_rejection(self):
        """Tests that a case claiming expected_hash_matched: true for an unknown URL is rejected."""
        known_brands = {"apexbank"}
        token_map = {"login": "credential_action"}
        known_urls = {}
        known_domains = {}

        bad_cases = self._write_csv(
            "detector_cases.csv",
            EXPECTED_DETECTOR_CASES_HEADERS,
            [[
                "c-01", "https://unregistered-hash.test/login", "unregistered-hash.test",
                "/login", "", "true", "true", "known_phishing", "url_exact", "false", "none", "none",
                "credential_action", "exact_phishing_url_match", "claims match but missing from fixture"
            ]],
        )
        res = ValidationResult()
        validate_detector_cases(bad_cases, known_brands, token_map, known_urls, known_domains, res)
        self.assertFalse(res.is_valid)
        self.assertTrue(any("not in hash_indicators.csv" in err for err in res.errors))

    def test_conflicting_hash_non_match_rejection(self):
        """Tests that a case claiming expected_hash_matched: false for a known URL is rejected."""
        known_brands = {"apexbank"}
        token_map = {"login": "credential_action"}
        known_urls = {"https://known-bad.test/login": ("known_phishing", "notes")}
        known_domains = {}

        bad_cases = self._write_csv(
            "detector_cases.csv",
            EXPECTED_DETECTOR_CASES_HEADERS,
            [[
                "c-01", "https://known-bad.test/login", "known-bad.test",
                "/login", "", "true", "false", "none", "none", "false", "none", "none",
                "credential_action", "neutral_zero_evidence", "claims non-match but exists in hash fixtures"
            ]],
        )
        res = ValidationResult()
        validate_detector_cases(bad_cases, known_brands, token_map, known_urls, known_domains, res)
        self.assertFalse(res.is_valid)
        self.assertTrue(any("expected_hash_matched is false, but URL" in err for err in res.errors))

    def test_hash_category_mismatch_rejection(self):
        """Tests that an expected hash category mismatch against hash_indicators.csv is rejected."""
        known_brands = {"apexbank"}
        token_map = {"auth": "credential_action"}
        known_urls = {}
        known_domains = {"auth.service.test": ("known_benign", "notes")}

        bad_cases = self._write_csv(
            "detector_cases.csv",
            EXPECTED_DETECTOR_CASES_HEADERS,
            [[
                "c-01", "https://auth.service.test/portal", "auth.service.test",
                "/portal", "", "true", "true", "known_phishing", "domain_exact", "false", "none", "none",
                "none", "exact_match", "expects known_phishing but hash fixture is known_benign"
            ]],
        )
        res = ValidationResult()
        validate_detector_cases(bad_cases, known_brands, token_map, known_urls, known_domains, res)
        self.assertFalse(res.is_valid)
        self.assertTrue(any("Category mismatch for domain" in err for err in res.errors))

    def test_unsupported_trie_category_rejection(self):
        """Tests that claiming an expected Trie category without a matching token in the URL is rejected."""
        known_brands = {"apexbank"}
        token_map = {"login": "credential_action"}  # 'verify' is NOT present

        bad_cases = self._write_csv(
            "detector_cases.csv",
            EXPECTED_DETECTOR_CASES_HEADERS,
            [[
                "c-01", "https://portal.test/login", "portal.test",
                "/login", "", "true", "false", "none", "none", "false", "none", "none",
                "credential_action|urgency_keyword", "trie_keyword_test", "claims urgency_keyword but no urgency token exists"
            ]],
        )
        res = ValidationResult()
        validate_detector_cases(bad_cases, known_brands, token_map, {}, {}, res)
        self.assertFalse(res.is_valid)
        self.assertTrue(any("Expected Trie category 'urgency_keyword' is not supported" in err for err in res.errors))

    def test_unexpected_trie_token_when_none_expected(self):
        """Tests that expecting 'none' Trie category when a matching token is in the URL is rejected."""
        known_brands = {"apexbank"}
        token_map = {"login": "credential_action"}

        bad_cases = self._write_csv(
            "detector_cases.csv",
            EXPECTED_DETECTOR_CASES_HEADERS,
            [[
                "c-01", "https://portal.test/login", "portal.test",
                "/login", "", "true", "false", "none", "none", "false", "none", "none",
                "none", "neutral_test", "claims none but URL contains 'login'"
            ]],
        )
        res = ValidationResult()
        validate_detector_cases(bad_cases, known_brands, token_map, {}, {}, res)
        self.assertFalse(res.is_valid)
        self.assertTrue(any("missing from expected_trie_categories" in err for err in res.errors))

    def test_inconsistent_typosquat_candidate(self):
        """Tests that a typosquat case referencing an unknown brand target is rejected."""
        known_brands = {"apexbank", "nexuscloud"}
        bad_cases = self._write_csv(
            "detector_cases.csv",
            EXPECTED_DETECTOR_CASES_HEADERS,
            [[
                "c-01", "https://unregistered-brand.test/login", "unregistered-brand.test",
                "/login", "", "true", "false", "none", "none", "true", "unknownbrand", "1",
                "credential_action", "lookalike_distance_1", ""
            ]],
        )
        res = ValidationResult()
        validate_detector_cases(bad_cases, known_brands, {"login": "credential_action"}, {}, {}, res)
        self.assertFalse(res.is_valid)
        self.assertTrue(any("closest_candidate 'unknownbrand' not found" in err for err in res.errors))

    def test_inconsistent_osa_distance_rejection(self):
        """Tests that claiming edit distance 1 when actual OSA distance is 2 is rejected."""
        known_brands = {"apexbank"}
        # 'apexbnkk' vs 'apexbank': length diff 0, deletion of a, insertion of kk -> distance 2
        bad_cases = self._write_csv(
            "detector_cases.csv",
            EXPECTED_DETECTOR_CASES_HEADERS,
            [[
                "c-01", "https://apexbnkk.test/login", "apexbnkk.test",
                "/login", "", "true", "false", "none", "none", "true", "apexbank", "1",
                "credential_action", "lookalike_distance_1", "actual distance is 2, claims 1"
            ]],
        )
        res = ValidationResult()
        validate_detector_cases(bad_cases, known_brands, {"login": "credential_action"}, {}, {}, res)
        self.assertFalse(res.is_valid)
        self.assertTrue(any("Computed OSA distance 2 does not match expected_edit_distance 1" in err for err in res.errors))

    def test_zero_distance_marked_as_typosquat_rejection(self):
        """Tests that distance 0 (identical to reference brand) marked as typosquat is rejected."""
        known_brands = {"apexbank"}
        bad_cases = self._write_csv(
            "detector_cases.csv",
            EXPECTED_DETECTOR_CASES_HEADERS,
            [[
                "c-01", "https://apexbank.test/login", "apexbank.test",
                "/login", "", "true", "false", "none", "none", "true", "apexbank", "0",
                "credential_action|brand_name", "reference_brand_distance_0", "claims typosquat true for distance 0"
            ]],
        )
        res = ValidationResult()
        validate_detector_cases(bad_cases, known_brands, {"login": "credential_action", "apexbank": "brand_name"}, {}, {}, res)
        self.assertFalse(res.is_valid)
        self.assertTrue(any("Distance is 0 (reference brand match), so is_typosquat must be false" in err for err in res.errors))

    def test_invalid_edit_distance_rejection(self):
        """Tests that edit distance outside [1, 2] for typosquat is rejected."""
        known_brands = {"apexbank"}
        bad_cases = self._write_csv(
            "detector_cases.csv",
            EXPECTED_DETECTOR_CASES_HEADERS,
            [[
                "c-01", "https://apex-fake.test/login", "apex-fake.test",
                "/login", "", "true", "false", "none", "none", "true", "apexbank", "5",
                "credential_action", "lookalike_distance_1", ""
            ]],
        )
        res = ValidationResult()
        validate_detector_cases(bad_cases, known_brands, {"login": "credential_action"}, {}, {}, res)
        self.assertFalse(res.is_valid)
        self.assertTrue(any("Computed OSA distance" in err or "outside valid range [1, 2]" in err for err in res.errors))

    def test_forbidden_policy_verdicts_rejection(self):
        """Tests that ambiguous policy classification verdicts (e.g. flagged_suspicious) are rejected."""
        known_brands = {"apexbank"}
        bad_cases = self._write_csv(
            "detector_cases.csv",
            EXPECTED_DETECTOR_CASES_HEADERS,
            [[
                "c-01", "https://apexbnk.test/login", "apexbnk.test",
                "/login", "", "true", "false", "none", "none", "true", "apexbank", "1",
                "credential_action", "flagged_suspicious", "ambiguous verdict"
            ]],
        )
        res = ValidationResult()
        validate_detector_cases(bad_cases, known_brands, {"login": "credential_action"}, {}, {}, res)
        self.assertFalse(res.is_valid)
        self.assertTrue(any("Forbidden policy classification verdict" in err for err in res.errors))

    def test_missing_required_headers(self):
        """Tests that corrupted CSV headers trigger validation failure."""
        bad_csv = self._write_csv(
            "reference_domains.csv",
            ["wrong", "headers"],
            [["val1", "val2"]],
        )
        res = ValidationResult()
        validate_reference_domains(bad_csv, res)
        self.assertFalse(res.is_valid)
        self.assertTrue(any("header mismatch" in err for err in res.errors))

    def test_missing_expected_trie_category_rejection(self):
        """Tests that omitting a matched Trie category from expected_trie_categories is rejected."""
        known_brands = {"apexbank"}
        token_map = {"login": "credential_action", "update": "generic"}

        # URL contains both login (credential_action) and update (generic), but case only declares credential_action
        bad_cases = self._write_csv(
            "detector_cases.csv",
            EXPECTED_DETECTOR_CASES_HEADERS,
            [[
                "c-01", "https://portal.test/login/update", "portal.test",
                "/login/update", "", "true", "false", "none", "none", "false", "none", "none",
                "credential_action", "trie_test", "omits generic category which is matched in URL"
            ]],
        )
        res = ValidationResult()
        validate_detector_cases(bad_cases, known_brands, token_map, {}, {}, res)
        self.assertFalse(res.is_valid)
        self.assertTrue(any("missing from expected_trie_categories" in err for err in res.errors))

    def test_invalid_expected_trie_category_enum(self):
        """Tests that an unapproved Trie category enum in expected_trie_categories is rejected."""
        known_brands = {"apexbank"}
        token_map = {"login": "credential_action"}

        bad_cases = self._write_csv(
            "detector_cases.csv",
            EXPECTED_DETECTOR_CASES_HEADERS,
            [[
                "c-01", "https://portal.test/login", "portal.test",
                "/login", "", "true", "false", "none", "none", "false", "none", "none",
                "credential_action|malicious_lure", "trie_test", "contains unapproved category enum"
            ]],
        )
        res = ValidationResult()
        validate_detector_cases(bad_cases, known_brands, token_map, {}, {}, res)
        self.assertFalse(res.is_valid)
        self.assertTrue(any("Unapproved expected Trie category 'malicious_lure'" in err for err in res.errors))

    def test_typosquat_candidate_boolean_mismatch_rejection(self):
        """Tests that setting expected_is_typosquat: false when OSA distance is in [1, 2] is rejected."""
        known_brands = {"apexbank"}
        token_map = {}

        # apexbnk vs apexbank: OSA distance is 1, so expected_is_typosquat MUST be true
        bad_cases = self._write_csv(
            "detector_cases.csv",
            EXPECTED_DETECTOR_CASES_HEADERS,
            [[
                "c-01", "https://apexbnk.test/home", "apexbnk.test",
                "/home", "", "true", "false", "none", "none", "false", "apexbank", "1",
                "none", "lookalike_distance_1", "claims is_typosquat=false despite distance 1"
            ]],
        )
        res = ValidationResult()
        validate_detector_cases(bad_cases, known_brands, token_map, {}, {}, res)
        self.assertFalse(res.is_valid)
        self.assertTrue(any("expected_is_typosquat must be true" in err for err in res.errors))

    def test_hash_non_match_with_stray_category_rejection(self):
        """Tests that expected_hash_matched: false with a non-none expected_hash_category is rejected."""
        known_brands = {"apexbank"}
        bad_cases = self._write_csv(
            "detector_cases.csv",
            EXPECTED_DETECTOR_CASES_HEADERS,
            [[
                "c-01", "https://clean-service.test/home", "clean-service.test",
                "/home", "", "true", "false", "known_phishing", "none", "false", "none", "none",
                "none", "neutral_test", "claims non-match but specifies known_phishing"
            ]],
        )
        res = ValidationResult()
        validate_detector_cases(bad_cases, known_brands, {}, {}, {}, res)
        self.assertFalse(res.is_valid)
        self.assertTrue(any("expected_hash_matched is false, but expected_hash_category is 'known_phishing'" in err for err in res.errors))

    def test_invalid_input_case_with_non_empty_expectations_rejection(self):
        """Tests that an invalid-input case (rejected pre-engine) claiming engine hash match is rejected."""
        known_brands = {"apexbank"}
        bad_cases = self._write_csv(
            "detector_cases.csv",
            EXPECTED_DETECTOR_CASES_HEADERS,
            [[
                "c-01", "", "", "", "", "false", "true", "known_phishing", "url_exact", "false", "none", "none",
                "none", "invalid_empty_url", "claims hash match on invalid input rejected pre-engine"
            ]],
        )
        res = ValidationResult()
        validate_detector_cases(bad_cases, known_brands, {}, {}, {}, res)
        self.assertFalse(res.is_valid)
        self.assertTrue(any("cannot have expected_hash_matched=true (rejected pre-engine)" in err for err in res.errors))

    def test_url_path_component_mismatch_rejection(self):
        """Tests that a mismatch between parsed URL path and path column is rejected."""
        known_brands = {"apexbank"}
        token_map = {"login": "credential_action"}

        # URL path is /login, but path column is set to /different-path
        bad_cases = self._write_csv(
            "detector_cases.csv",
            EXPECTED_DETECTOR_CASES_HEADERS,
            [[
                "c-01", "https://portal.test/login", "portal.test",
                "/different-path", "", "true", "false", "none", "none", "false", "none", "none",
                "credential_action", "neutral_test", "deliberate path column mismatch"
            ]],
        )
        res = ValidationResult()
        validate_detector_cases(bad_cases, known_brands, token_map, {}, {}, res)
        self.assertFalse(res.is_valid)
        self.assertTrue(any("Path column '/different-path' does not match parsed path '/login'" in err for err in res.errors))

    def test_url_hostname_component_mismatch_rejection(self):
        """Tests that a mismatch between parsed URL hostname and hostname column is rejected."""
        known_brands = {"apexbank"}
        token_map = {"login": "credential_action"}

        # URL host is portal.test, but hostname column is different.test
        bad_cases = self._write_csv(
            "detector_cases.csv",
            EXPECTED_DETECTOR_CASES_HEADERS,
            [[
                "c-01", "https://portal.test/login", "different.test",
                "/login", "", "true", "false", "none", "none", "false", "none", "none",
                "credential_action", "neutral_test", "deliberate hostname column mismatch"
            ]],
        )
        res = ValidationResult()
        validate_detector_cases(bad_cases, known_brands, token_map, {}, {}, res)
        self.assertFalse(res.is_valid)
        self.assertTrue(any("Hostname column 'different.test' does not match parsed hostname 'portal.test'" in err for err in res.errors))

    def test_deterministic_checksums(self):
        """Tests that repeated cryptographic checksums are identical."""
        f = self._write_csv("test.csv", ["a", "b"], [["1", "2"]])
        sha1 = compute_sha256(f)
        sha2 = compute_sha256(f)
        self.assertEqual(sha1, sha2)
        self.assertEqual(len(sha1), 64)


if __name__ == "__main__":
    unittest.main()
