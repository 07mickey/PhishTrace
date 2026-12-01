#!/usr/bin/env python3
"""
Unit tests for PhishTrace dataset profiling and quality inspection tool.
Member 3 (Dataset Engineering & Quality Assurance)

Covers:
- Inspection of labeled datasets (class counts, conflicting labels).
- Inspection of unlabeled datasets (graceful handling, skipping label distribution).
- Datasets lacking URL columns (reports basic schema without crashing).
- Detection and error handling for missing files.
- Detection and error handling for empty files (zero-byte and header-only).
- Malformed CSV row detection and reporting.
- URL syntax validation helper tests.
- Markdown report formatting for labeled and unlabeled datasets.
- Verification of actual repository synthetic fixtures.
"""

import csv
import json
import shutil
import tempfile
import unittest
from pathlib import Path
import sys

# Add scripts/data to sys.path
_SCRIPTS_DATA_DIR = Path(__file__).resolve().parents[1]
if str(_SCRIPTS_DATA_DIR) not in sys.path:
    sys.path.insert(0, str(_SCRIPTS_DATA_DIR))

from inspect_dataset import (
    compute_sha256,
    find_column_by_candidates,
    format_markdown_report,
    profile_dataset,
    validate_url_syntax,
)


class TestInspectDataset(unittest.TestCase):
    """Test suite for dataset inspection and profiling functionality."""

    def setUp(self):
        self.test_dir = Path(tempfile.mkdtemp(prefix="test_inspect_dataset_"))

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

    # --- 1. Labeled Dataset Inspection ---

    def test_labeled_dataset_profiling(self):
        """Tests profiling a standard supervised dataset with URL and label columns."""
        filepath = self._write_csv(
            "labeled_sample.csv",
            ["id", "url", "label"],
            [
                ["1", "https://portal.bank.example/login", "0"],
                ["2", "https://legit.service.example/index", "1"],
                ["3", "https://portal.bank.example/login", "0"],  # duplicate
                ["4", "http://insecure.test/page", "1"],
            ],
        )

        profile = profile_dataset(filepath)

        self.assertEqual(profile["file_info"]["filename"], "labeled_sample.csv")
        self.assertEqual(profile["schema_info"]["total_columns"], 3)
        self.assertEqual(profile["schema_info"]["url_column"], "url")
        self.assertEqual(profile["schema_info"]["label_column"], "label")
        self.assertTrue(profile["schema_info"]["has_url_column"])
        self.assertTrue(profile["schema_info"]["has_label_column"])

        self.assertEqual(profile["row_counts"]["total_rows_parsed"], 4)
        self.assertEqual(profile["row_counts"]["malformed_csv_rows"], 0)
        self.assertEqual(profile["row_counts"]["empty_url_rows"], 0)
        self.assertEqual(profile["row_counts"]["empty_label_rows"], 0)

        # Label counts: two "0" (phishing) and two "1" (benign)
        self.assertEqual(profile["labels"]["frequencies"], {"0": 2, "1": 2})
        self.assertEqual(profile["labels"]["status"], "labeled")

        # Cardinality & Duplicates
        self.assertEqual(profile["cardinality_and_duplicates"]["unique_urls"], 3)
        self.assertEqual(profile["cardinality_and_duplicates"]["duplicate_urls_present"], 1)
        self.assertEqual(profile["cardinality_and_duplicates"]["redundant_row_instances"], 1)
        self.assertEqual(profile["cardinality_and_duplicates"]["conflicting_label_urls_count"], 0)

        # Syntax check
        self.assertEqual(profile["syntax_validation"]["valid_syntax_count"], 4)
        self.assertEqual(profile["syntax_validation"]["syntax_failure_count"], 0)

    def test_conflicting_label_detection(self):
        """Tests detection of toxic instances where the identical URL has contradictory labels."""
        filepath = self._write_csv(
            "conflicting_sample.csv",
            ["url", "label"],
            [
                ["https://disputed.example/path", "0"],
                ["https://disputed.example/path", "1"],  # Conflict!
                ["https://consistent.example/path", "1"],
            ],
        )

        profile = profile_dataset(filepath)
        card = profile["cardinality_and_duplicates"]
        self.assertEqual(card["unique_urls"], 2)
        self.assertEqual(card["conflicting_label_urls_count"], 1)
        self.assertIn("https://disputed.example/path", card["sample_conflicting_urls"])
        self.assertEqual(
            set(card["sample_conflicting_urls"]["https://disputed.example/path"]),
            {"0", "1"},
        )

    # --- 2. Unlabeled Dataset Inspection ---

    def test_unlabeled_dataset_profiling(self):
        """Tests that datasets without a classification label column are inspected gracefully."""
        filepath = self._write_csv(
            "unlabeled_indicators.csv",
            ["id", "URL", "source", "date_added"],
            [
                ["ind-1", "https://security.example/feed/1", "internal_intel", "2026-10-01"],
                ["ind-2", "https://phish.example/bad", "threat_feed", "2026-10-02"],
                ["ind-3", "https://phish.example/bad", "manual_audit", "2026-10-03"],  # duplicate
            ],
        )

        profile = profile_dataset(filepath)

        self.assertTrue(profile["schema_info"]["has_url_column"])
        self.assertFalse(profile["schema_info"]["has_label_column"])
        self.assertIsNone(profile["schema_info"]["label_column"])
        self.assertEqual(profile["labels"]["status"], "unlabeled_dataset")
        self.assertEqual(profile["labels"]["frequencies"], {})

        # URL metrics must still be computed accurately
        self.assertEqual(profile["row_counts"]["total_rows_parsed"], 3)
        self.assertEqual(profile["cardinality_and_duplicates"]["unique_urls"], 2)
        self.assertEqual(profile["cardinality_and_duplicates"]["duplicate_urls_present"], 1)
        self.assertEqual(profile["cardinality_and_duplicates"]["conflicting_label_urls_count"], 0)

    def test_non_url_unlabeled_dataset(self):
        """Tests dataset without URL or label columns (e.g. metadata/lookup table)."""
        filepath = self._write_csv(
            "lookup_table.csv",
            ["entry_code", "description", "weight"],
            [
                ["A1", "Financial Services", "1.5"],
                ["B2", "Cloud Hosting Provider", "2.0"],
                ["C3", "Social Media", "1.2"],
            ],
        )

        profile = profile_dataset(filepath)

        self.assertFalse(profile["schema_info"]["has_url_column"])
        self.assertFalse(profile["schema_info"]["has_label_column"])
        self.assertEqual(profile["row_counts"]["total_rows_parsed"], 3)
        self.assertEqual(profile["cardinality_and_duplicates"]["unique_urls"], 0)
        self.assertEqual(profile["syntax_validation"]["valid_syntax_count"], 0)

    # --- 3. Missing and Empty Files ---

    def test_missing_file_raises_not_found(self):
        """Tests that a non-existent file path raises FileNotFoundError."""
        missing_path = self.test_dir / "does_not_exist.csv"
        with self.assertRaises(FileNotFoundError):
            profile_dataset(missing_path)

    def test_empty_zero_byte_file_raises_value_error(self):
        """Tests that an entirely empty (0-byte) file raises ValueError."""
        empty_path = self.test_dir / "zero_bytes.csv"
        empty_path.touch()
        with self.assertRaises(ValueError) as ctx:
            profile_dataset(empty_path)
        self.assertIn("File is empty", str(ctx.exception))

    def test_empty_header_row_file_raises_value_error(self):
        """Tests that a file with only whitespace or empty headers raises ValueError."""
        bad_header_path = self.test_dir / "empty_header.csv"
        with open(bad_header_path, "w", encoding="utf-8") as f:
            f.write("\n\n")
        with self.assertRaises(ValueError):
            profile_dataset(bad_header_path)

    # --- 4. Malformed CSV Rows ---

    def test_malformed_ragged_csv_rows(self):
        """Tests that ragged rows with missing columns are tracked as malformed without crashing."""
        malformed_path = self.test_dir / "malformed.csv"
        with open(malformed_path, "w", encoding="utf-8") as f:
            f.write("url,label,notes\n")
            f.write("https://example.test/page,1,valid_row\n")
            f.write("corrupt_truncated_row\n")  # Only 1 column instead of 3
            f.write("https://another.test/page,0,second_valid_row\n")

        profile = profile_dataset(malformed_path)
        self.assertEqual(profile["row_counts"]["total_rows_parsed"], 3)
        self.assertEqual(profile["row_counts"]["malformed_csv_rows"], 1)
        self.assertEqual(profile["cardinality_and_duplicates"]["unique_urls"], 2)

    # --- 5. URL Syntax Validation Helper ---

    def test_validate_url_syntax_cases(self):
        """Tests URL syntax checks for valid and invalid synthetic URLs."""
        # Valid URLs
        self.assertEqual(validate_url_syntax("https://bank.example/login"), (True, None))
        self.assertEqual(validate_url_syntax("http://portal.example.test:8080/path"), (True, None))

        # Invalid URLs
        self.assertFalse(validate_url_syntax("")[0])
        self.assertFalse(validate_url_syntax("   ")[0])
        self.assertFalse(validate_url_syntax("ftp://files.example/download")[0])
        self.assertFalse(validate_url_syntax("bank.example/login")[0])  # Missing scheme
        self.assertFalse(validate_url_syntax("https://bank..example/login")[0])  # Double dots
        self.assertFalse(validate_url_syntax("https://invalid host.com/")[0])  # Whitespace

    # --- 6. Markdown Report Formatting ---

    def test_markdown_report_generation(self):
        """Tests markdown formatting for both labeled and unlabeled dataset profiles."""
        filepath = self._write_csv(
            "report_test.csv",
            ["url", "label"],
            [
                ["https://secure.example/auth", "1"],
                ["https://phish.example/verify", "0"],
            ],
        )

        profile = profile_dataset(filepath)
        report = format_markdown_report(profile, "2026-10-25")

        self.assertIn("# PhishTrace — Dataset Quality Profile: report_test.csv", report)
        self.assertIn("Date Inspected (UTC):", report)
        self.assertIn("Identified Label Field", report)
        self.assertIn("Label Distribution Analysis", report)
        self.assertIn("Legitimate (Benign)", report)
        self.assertIn("Phishing (Malicious)", report)

    def test_markdown_report_unlabeled_dataset(self):
        """Tests markdown report generation for an unlabeled dataset."""
        filepath = self._write_csv(
            "unlabeled_report_test.csv",
            ["url", "description"],
            [
                ["https://secure.example/auth", "desc1"],
            ],
        )

        profile = profile_dataset(filepath)
        report = format_markdown_report(profile, "2026-10-25")

        self.assertIn("Unlabeled dataset", report)
        self.assertIn("No classification label column detected", report)
        self.assertIn("Conflicting label analysis skipped", report)

    # --- 7. Column Name Discovery Helper ---

    def test_find_column_by_candidates(self):
        """Tests case-insensitive candidate matching for header names."""
        headers = ["record_id", "Target_URL", "Ground_Truth_Class"]
        url_match = find_column_by_candidates(headers, ["url", "target_url"])
        self.assertEqual(url_match, "Target_URL")

        label_match = find_column_by_candidates(headers, ["ground_truth_class", "label"])
        self.assertEqual(label_match, "Ground_Truth_Class")

        nomatch = find_column_by_candidates(headers, ["nonexistent"])
        self.assertEqual(nomatch, "")

    # --- 8. Actual Synthetic Fixture Sanity ---

    def test_actual_fixtures_inspect_cleanly(self):
        """Verifies that all 4 actual synthetic repository fixtures can be profiled without error."""
        fixtures = [
            Path("data/synthetic/detector_cases.csv"),
            Path("data/synthetic/hash_indicators.csv"),
            Path("data/synthetic/reference_domains.csv"),
            Path("data/synthetic/trie_vocabulary.csv"),
        ]

        for fix in fixtures:
            if fix.exists():
                profile = profile_dataset(fix)
                self.assertGreater(profile["file_info"]["size_bytes"], 0)
                self.assertGreater(profile["row_counts"]["total_rows_parsed"], 0)
                self.assertEqual(profile["row_counts"]["malformed_csv_rows"], 0)


if __name__ == "__main__":
    unittest.main()
