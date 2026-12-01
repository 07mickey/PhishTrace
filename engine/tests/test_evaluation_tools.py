"""
Regression and Verification Tests for PhishTrace Evaluation Tools
Tests:
  - Dataset validation tool (validate_dataset.py) including leakage detection
  - Multi-signal classifier (classifier.py) with modern phish_response_v1 schema and legacy schema
"""

import sys
import unittest
from pathlib import Path

# Add evaluation directory to path
eval_dir = Path(__file__).resolve().parents[3] / "c++" / "PhishTrace" / "dsa_engine" / "evaluation"
sys.path.insert(0, str(eval_dir))

from validate_dataset import load_file_lines, load_reference_brands, validate_csv
from classifier import classify


class TestValidateDataset(unittest.TestCase):
    def test_load_file_lines_csv_format(self):
        """Verifies load_file_lines extracts indicator from CSV format (indicator,threat_type,source)."""
        import tempfile
        with tempfile.NamedTemporaryFile("w+", delete=False, suffix=".txt") as f:
            f.write("# Header comment\n")
            f.write("paypal-security-update.com,credential_harvesting,OpenPhish\n")
            f.write("bad-domain.test\n")
            f.write("\n")
            f.write("another-phish.net,phishing,PhishTank\n")
            temp_path = f.name

        try:
            indicators = load_file_lines(temp_path)
            self.assertIn("paypal-security-update.com", indicators)
            self.assertIn("bad-domain.test", indicators)
            self.assertIn("another-phish.net", indicators)
            self.assertEqual(len(indicators), 3)
            # Ensure metadata was not appended to indicator
            self.assertNotIn("paypal-security-update.com,credential_harvesting,openphish", indicators)
        finally:
            Path(temp_path).unlink(missing_ok=True)

    def test_validate_csv_detects_known_malicious_leakage(self):
        """Verifies validate_csv detects contamination between dataset and known_malicious.txt."""
        import tempfile
        with tempfile.NamedTemporaryFile("w+", delete=False, suffix=".txt") as mf:
            mf.write("leaked-domain.com,phishing,PhishTank\n")
            malicious_path = mf.name

        with tempfile.NamedTemporaryFile("w+", delete=False, suffix=".csv") as df:
            df.write("url,hostname,label,label_source,category\n")
            df.write("https://leaked-domain.com/login,leaked-domain.com,1,feed,phish\n")
            df.write("https://clean-site.org/home,clean-site.org,0,clean,legit\n")
            dataset_path = df.name

        try:
            is_valid, report = validate_csv(dataset_path, known_malicious_path=malicious_path)
            self.assertTrue(is_valid)
            self.assertTrue(report["leakage"]["has_leakage"])
            self.assertEqual(report["leakage"]["known_malicious_overlap_count"], 1)
            self.assertIn("leaked-domain.com", report["leakage"]["known_malicious_samples"][0])
        finally:
            Path(malicious_path).unlink(missing_ok=True)
            Path(dataset_path).unlink(missing_ok=True)

    def test_validate_csv_zero_leakage_on_held_out(self):
        """Verifies that held_out_evaluation_dataset.csv has zero leakage against known_malicious.txt."""
        data_dir = eval_dir.parent / "data"
        held_out_csv = data_dir / "held_out_evaluation_dataset.csv"
        known_malicious = data_dir / "known_malicious.txt"

        if held_out_csv.exists() and known_malicious.exists():
            is_valid, report = validate_csv(str(held_out_csv), known_malicious_path=str(known_malicious))
            self.assertTrue(is_valid)
            self.assertEqual(report["leakage"]["known_malicious_overlap_count"], 0)


class TestClassifier(unittest.TestCase):
    def test_classify_modern_hash_blacklist_match(self):
        """Verifies classifier recognizes evidence.hash_table_lookup.matched = True as Phishing."""
        engine_output = {
            "schema_version": "1.0",
            "status": "ok",
            "evidence": {
                "trie_matches": [],
                "hash_table_lookup": {
                    "matched": True,
                    "target_type": "domain_exact",
                    "dataset_category": "known_phishing",
                    "matched_key": "bad-site.test"
                },
                "levenshtein_analysis": {
                    "analyzed_domain": "bad-site.test",
                    "closest_candidate": None,
                    "is_typosquat_candidate": False
                }
            }
        }
        pred, risk, reasons = classify(engine_output)
        self.assertEqual(pred, 1)
        self.assertEqual(risk, 1.0)
        self.assertTrue(any("threat blacklist" in r for r in reasons))

    def test_classify_modern_typosquat_match(self):
        """Verifies classifier recognizes evidence.levenshtein_analysis lookalike candidate."""
        engine_output = {
            "schema_version": "1.0",
            "status": "ok",
            "evidence": {
                "trie_matches": [],
                "hash_table_lookup": {"matched": False},
                "levenshtein_analysis": {
                    "analyzed_domain": "paypa1.com",
                    "closest_candidate": "paypal",
                    "edit_distance": 1,
                    "similarity_ratio": 0.833,
                    "is_typosquat_candidate": True
                }
            }
        }
        pred, risk, reasons = classify(engine_output)
        self.assertEqual(pred, 1)
        self.assertEqual(risk, 0.95)
        self.assertTrue(any("Brand lookalike" in r for r in reasons))

    def test_classify_modern_multi_keyword_attack(self):
        """Verifies classifier detects 2+ Trie keyword matches as Phishing."""
        engine_output = {
            "schema_version": "1.0",
            "status": "ok",
            "evidence": {
                "trie_matches": [
                    {"pattern": "login", "category": "credential_action"},
                    {"pattern": "verify", "category": "urgency_keyword"}
                ],
                "hash_table_lookup": {"matched": False},
                "levenshtein_analysis": {"is_typosquat_candidate": False}
            }
        }
        pred, risk, reasons = classify(engine_output)
        self.assertEqual(pred, 1)
        self.assertEqual(risk, 0.80)

    def test_classify_modern_single_benign_keyword(self):
        """Verifies single keyword on standard domain is classified as Legitimate."""
        engine_output = {
            "schema_version": "1.0",
            "status": "ok",
            "evidence": {
                "trie_matches": [
                    {"pattern": "login", "category": "credential_action"}
                ],
                "hash_table_lookup": {"matched": False},
                "levenshtein_analysis": {
                    "analyzed_domain": "brown.edu",
                    "closest_candidate": None,
                    "is_typosquat_candidate": False
                }
            }
        }
        pred, risk, reasons = classify(engine_output)
        self.assertEqual(pred, 0)
        self.assertEqual(risk, 0.20)

    def test_classify_modern_clean_url(self):
        """Verifies completely clean URL evidence is classified as Legitimate."""
        engine_output = {
            "schema_version": "1.0",
            "status": "ok",
            "evidence": {
                "trie_matches": [],
                "hash_table_lookup": {"matched": False},
                "levenshtein_analysis": {
                    "analyzed_domain": "wikipedia.org",
                    "closest_candidate": None,
                    "is_typosquat_candidate": False
                }
            }
        }
        pred, risk, reasons = classify(engine_output)
        self.assertEqual(pred, 0)
        self.assertEqual(risk, 0.05)

    def test_classify_legacy_format_backward_compatibility(self):
        """Verifies classifier continues to support legacy flat dictionary format."""
        legacy_output = {
            "known_list_match": True,
            "threat_source": "PhishTank",
            "similar_domains": [],
            "trie_matches": []
        }
        pred, risk, reasons = classify(legacy_output)
        self.assertEqual(pred, 1)
        self.assertEqual(risk, 1.0)


if __name__ == "__main__":
    unittest.main()


