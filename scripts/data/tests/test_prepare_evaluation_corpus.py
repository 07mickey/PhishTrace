#!/usr/bin/env python3
"""
Unit tests for PhishTrace evaluation corpus preparation pipeline.
Member 3 (Dataset Engineering & Quality Assurance)

Tests cover:
- UTF-8 BOM handling in CSV headers.
- Label mapping ('0' -> 'phishing', '1' -> 'legitimate').
- Empty URLs and invalid label rejections.
- Invalid URL syntax and overlength (> 2048 chars) handling.
- IPv6 URL normalization with and without explicit ports (preserving bracket notation).
- Explicit port 0 preservation (distinguishing None from actual port 0).
- Unicode domain normalization to ASCII IDNA punycode.
- Duplicate detection after IDNA normalization.
- Preservation of path, query parameter order, and fragment.
- Exact duplicates retention and accounting.
- Duplicates created by conservative normalization (e.g. case folding).
- Conflicting labels handling (both rows excluded).
- Row accounting identity:
    input = rejected + conflicting + duplicates_removed + retained
- Deterministic, reproducible output.
- Output verification_method setting ('source_dataset_label_not_independently_reverified').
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

from prepare_evaluation_corpus import (
    conservative_normalize_url,
    map_source_label,
    process_dataset,
)


class TestPrepareEvaluationCorpus(unittest.TestCase):
    """Synthetic test suite for dataset preparation and cleaning pipeline."""

    def setUp(self):
        self.test_dir = Path(tempfile.mkdtemp(prefix="test_corpus_"))

    def tearDown(self):
        shutil.rmtree(self.test_dir, ignore_errors=True)

    def _write_csv(self, filename: str, rows: list, encoding: str = "utf-8") -> Path:
        filepath = self.test_dir / filename
        with open(filepath, "w", encoding=encoding, newline="\n") as f:
            writer = csv.writer(f)
            for row in rows:
                writer.writerow(row)
        return filepath

    def test_bom_handling(self):
        """Tests that CSV files starting with UTF-8 BOM are parsed cleanly."""
        csv_file = self.test_dir / "bom_test.csv"
        # Write with utf-8-sig to explicitly include BOM
        with open(csv_file, "w", encoding="utf-8-sig", newline="\n") as f:
            writer = csv.writer(f)
            writer.writerow(["FILENAME", "URL", "label"])
            writer.writerow(["doc1.txt", "https://example.com/bom_test", "1"])

        out_dir = self.test_dir / "out_bom"
        accounting, corpus_path, manifest_path = process_dataset(csv_file, out_dir)

        self.assertEqual(accounting.input_rows, 1)
        self.assertEqual(accounting.retained_output_rows, 1)
        self.assertTrue(corpus_path.exists())
        self.assertTrue(manifest_path.exists())

    def test_label_mapping(self):
        """Tests binary label mapping (0 -> phishing, 1 -> legitimate) and invalid label rejection."""
        lbl_0, err_0 = map_source_label("0")
        self.assertEqual(lbl_0, "phishing")
        self.assertIsNone(err_0)

        lbl_1, err_1 = map_source_label("1")
        self.assertEqual(lbl_1, "legitimate")
        self.assertIsNone(err_1)

        # Invalid labels
        lbl_inv, err_inv = map_source_label("2")
        self.assertIsNone(lbl_inv)
        self.assertIn("invalid_label", err_inv)

        lbl_empty, err_empty = map_source_label("")
        self.assertIsNone(lbl_empty)
        self.assertEqual(err_empty, "empty_label")

    def test_empty_urls_and_invalid_labels(self):
        """Tests row-level rejection of empty URLs and invalid labels."""
        rows = [
            ["FILENAME", "URL", "label"],
            ["1.txt", "", "1"],                   # Empty URL
            ["2.txt", "   ", "0"],                # Whitespace URL
            ["3.txt", "https://valid.com", "99"], # Invalid label
            ["4.txt", "https://valid.com", ""],   # Missing label
        ]
        csv_file = self._write_csv("invalid_rows.csv", rows)
        out_dir = self.test_dir / "out_invalid"

        accounting, _, _ = process_dataset(csv_file, out_dir)

        self.assertEqual(accounting.input_rows, 4)
        self.assertEqual(accounting.row_level_rejected_rows, 4)
        self.assertEqual(accounting.retained_output_rows, 0)
        self.assertTrue(accounting.verify_integrity())

    def test_invalid_url_and_overlength_handling(self):
        """Tests rejection of malformed URLs and URLs exceeding 2048 characters."""
        long_url = "https://example.com/" + ("a" * 2050)
        rows = [
            ["FILENAME", "URL", "label"],
            ["1.txt", long_url, "1"],                          # Overlength > 2048
            ["2.txt", "ftp://unsupported-scheme.com/file", "0"],# Unsupported scheme
            ["3.txt", "https://invalid..hostname.com", "0"],    # Consecutive dots in hostname
            ["4.txt", "https://user:pass@example.com", "1"],    # Embedded credentials
        ]
        csv_file = self._write_csv("syntax_failures.csv", rows)
        out_dir = self.test_dir / "out_syntax"

        accounting, _, _ = process_dataset(csv_file, out_dir)

        self.assertEqual(accounting.input_rows, 4)
        self.assertEqual(accounting.row_level_rejected_rows, 4)
        self.assertEqual(accounting.retained_output_rows, 0)
        self.assertTrue(accounting.verify_integrity())

    def test_ipv6_without_port(self):
        """Tests that IPv6 URLs without explicit ports preserve bracket notation."""
        url = "http://[2001:db8::1]/index.html"
        norm, host, err = conservative_normalize_url(url)
        self.assertIsNone(err)
        self.assertEqual(norm, "http://[2001:db8::1]/index.html")
        self.assertEqual(host, "2001:db8::1")

    def test_ipv6_with_explicit_port(self):
        """Tests that IPv6 URLs with explicit ports preserve bracket notation and port."""
        url = "http://[2001:DB8::1]:8080/secure/path"
        norm, host, err = conservative_normalize_url(url)
        self.assertIsNone(err)
        self.assertEqual(norm, "http://[2001:db8::1]:8080/secure/path")
        self.assertEqual(host, "2001:db8::1")

    def test_explicit_port_zero(self):
        """Tests that explicitly supplied port 0 is preserved (distinguished from None)."""
        url_dns = "http://example.com:0/test"
        norm_dns, host_dns, err_dns = conservative_normalize_url(url_dns)
        self.assertIsNone(err_dns)
        self.assertEqual(norm_dns, "http://example.com:0/test")
        self.assertEqual(host_dns, "example.com")

        url_ipv6 = "http://[2001:db8::1]:0/test"
        norm_ipv6, host_ipv6, err_ipv6 = conservative_normalize_url(url_ipv6)
        self.assertIsNone(err_ipv6)
        self.assertEqual(norm_ipv6, "http://[2001:db8::1]:0/test")
        self.assertEqual(host_ipv6, "2001:db8::1")

    def test_unicode_domain_versus_punycode_idna(self):
        """Tests that Unicode domains normalize to their ASCII IDNA punycode equivalent."""
        url_unicode = "http://münchen.de/rathaus"
        url_punycode = "http://xn--mnchen-3ya.de/rathaus"

        norm_u, host_u, err_u = conservative_normalize_url(url_unicode)
        norm_p, host_p, err_p = conservative_normalize_url(url_punycode)

        self.assertIsNone(err_u)
        self.assertIsNone(err_p)
        self.assertEqual(norm_u, "http://xn--mnchen-3ya.de/rathaus")
        self.assertEqual(norm_p, "http://xn--mnchen-3ya.de/rathaus")
        self.assertEqual(norm_u, norm_p)
        self.assertEqual(host_u, "xn--mnchen-3ya.de")
        self.assertEqual(host_p, "xn--mnchen-3ya.de")

    def test_duplicate_detection_after_idna_normalization(self):
        """Tests that Unicode and Punycode variants are recognized as duplicates and deduplicated."""
        rows = [
            ["FILENAME", "URL", "label"],
            ["1.txt", "http://MÜNCHEN.DE/page", "1"],
            ["2.txt", "http://xn--mnchen-3ya.de/page", "1"],
        ]
        csv_file = self._write_csv("idna_dups.csv", rows)
        out_dir = self.test_dir / "out_idna_dups"

        accounting, corpus_path, _ = process_dataset(csv_file, out_dir)

        self.assertEqual(accounting.input_rows, 2)
        self.assertEqual(accounting.retained_output_rows, 1)
        self.assertEqual(accounting.duplicate_rows_removed, 1)
        self.assertTrue(accounting.verify_integrity())

        with open(corpus_path, "r", encoding="utf-8") as f:
            records = list(csv.DictReader(f))
            self.assertEqual(len(records), 1)
            self.assertEqual(records[0]["url"], "http://xn--mnchen-3ya.de/page")
            self.assertEqual(records[0]["hostname"], "xn--mnchen-3ya.de")

    def test_preservation_of_path_query_order_and_fragment(self):
        """Tests that conservative normalization preserves path, query parameter order, and fragment."""
        complex_url = "https://EXAMPLE.COM:8443/deep/path/resource?z=last&a=first&b=mid#section-anchor"
        norm, host, err = conservative_normalize_url(complex_url)
        self.assertIsNone(err)
        # Scheme lowercased, host lowercased, port preserved, path, query order, fragment preserved
        self.assertEqual(
            norm,
            "https://example.com:8443/deep/path/resource?z=last&a=first&b=mid#section-anchor"
        )
        self.assertEqual(host, "example.com")

    def test_exact_duplicates(self):
        """Tests retention of single instance for exact duplicates with consistent label."""
        rows = [
            ["FILENAME", "URL", "label"],
            ["1.txt", "https://example.com/page", "1"],
            ["2.txt", "https://example.com/page", "1"],
            ["3.txt", "https://example.com/page", "1"],
        ]
        csv_file = self._write_csv("exact_dups.csv", rows)
        out_dir = self.test_dir / "out_exact_dups"

        accounting, _, _ = process_dataset(csv_file, out_dir)

        self.assertEqual(accounting.input_rows, 3)
        self.assertEqual(accounting.retained_output_rows, 1)
        self.assertEqual(accounting.duplicate_rows_removed, 2)
        self.assertEqual(accounting.rows_in_conflicting_groups, 0)
        self.assertTrue(accounting.verify_integrity())

    def test_duplicates_caused_by_conservative_normalization(self):
        """Tests that case-variants in hostname normalize to duplicates and are deduplicated."""
        rows = [
            ["FILENAME", "URL", "label"],
            ["1.txt", "HTTP://WWW.EXAMPLE.COM/path", "0"],
            ["2.txt", "http://www.example.com/path", "0"],
        ]
        csv_file = self._write_csv("norm_dups.csv", rows)
        out_dir = self.test_dir / "out_norm_dups"

        accounting, corpus_path, _ = process_dataset(csv_file, out_dir)

        self.assertEqual(accounting.input_rows, 2)
        self.assertEqual(accounting.retained_output_rows, 1)
        self.assertEqual(accounting.duplicate_rows_removed, 1)
        self.assertTrue(accounting.verify_integrity())

        # Verify normalized URL in output
        with open(corpus_path, "r", encoding="utf-8") as f:
            records = list(csv.DictReader(f))
            self.assertEqual(len(records), 1)
            self.assertEqual(records[0]["url"], "http://www.example.com/path")
            self.assertEqual(records[0]["ground_truth_label"], "phishing")

    def test_conflicting_labels_after_normalization(self):
        """Tests that normalized URLs with conflicting labels are entirely excluded."""
        rows = [
            ["FILENAME", "URL", "label"],
            ["1.txt", "https://conflict.com/login", "0"],  # phishing
            ["2.txt", "https://CONFLICT.COM/login", "1"],  # legitimate (conflicting!)
            ["3.txt", "https://clean-site.org/index", "1"],# legitimate
        ]
        csv_file = self._write_csv("conflicting.csv", rows)
        out_dir = self.test_dir / "out_conflicting"

        accounting, corpus_path, _ = process_dataset(csv_file, out_dir)

        self.assertEqual(accounting.input_rows, 3)
        self.assertEqual(accounting.rows_in_conflicting_groups, 2)
        self.assertEqual(accounting.conflicting_groups_count, 1)
        self.assertEqual(accounting.retained_output_rows, 1)
        self.assertTrue(accounting.verify_integrity())

        # Only clean-site.org should remain
        with open(corpus_path, "r", encoding="utf-8") as f:
            records = list(csv.DictReader(f))
            self.assertEqual(len(records), 1)
            self.assertEqual(records[0]["hostname"], "clean-site.org")

    def test_output_verification_method_provenance(self):
        """Tests that verification_method is set to source_dataset_label_not_independently_reverified."""
        rows = [
            ["FILENAME", "URL", "label"],
            ["1.txt", "https://example.com/verify-test", "1"],
        ]
        csv_file = self._write_csv("prov_test.csv", rows)
        out_dir = self.test_dir / "out_prov"

        _, corpus_path, _ = process_dataset(csv_file, out_dir)

        with open(corpus_path, "r", encoding="utf-8") as f:
            records = list(csv.DictReader(f))
            self.assertEqual(len(records), 1)
            self.assertEqual(
                records[0]["verification_method"],
                "source_dataset_label_not_independently_reverified"
            )

    def test_reproducible_output_and_row_accounting(self):
        """Tests repeated runs yield identical checksums and satisfy row accounting identity."""
        rows = [
            ["FILENAME", "URL", "label"],
            ["1.txt", "https://alpha.com/test", "1"],
            ["2.txt", "https://beta.com/login", "0"],
            ["3.txt", "https://alpha.com/test", "1"],        # duplicate
            ["4.txt", "https://gamma.com/clash", "0"],
            ["5.txt", "https://gamma.com/clash", "1"],        # conflict
            ["6.txt", "", "1"],                               # empty URL
            ["7.txt", "https://delta.com/bad", "invalid"],    # invalid label
            ["8.txt", "ftp://epsilon.com/file", "0"],         # invalid scheme
        ]
        csv_file = self._write_csv("reproducible_input.csv", rows)
        out_dir_1 = self.test_dir / "run1"
        out_dir_2 = self.test_dir / "run2"

        acc1, corpus1, manifest1 = process_dataset(csv_file, out_dir_1)
        acc2, corpus2, manifest2 = process_dataset(csv_file, out_dir_2)

        # Verify strict accounting identity
        expected_total = 8
        self.assertEqual(acc1.input_rows, expected_total)
        self.assertEqual(
            acc1.input_rows,
            acc1.row_level_rejected_rows
            + acc1.rows_in_conflicting_groups
            + acc1.duplicate_rows_removed
            + acc1.retained_output_rows,
        )
        self.assertTrue(acc1.verify_integrity())

        # Specific counts:
        # Rejected: 3 (rows 6, 7, 8)
        # Conflicting: 2 (rows 4, 5)
        # Duplicate removed: 1 (row 3)
        # Retained: 2 (rows 1, 2)
        self.assertEqual(acc1.row_level_rejected_rows, 3)
        self.assertEqual(acc1.rows_in_conflicting_groups, 2)
        self.assertEqual(acc1.duplicate_rows_removed, 1)
        self.assertEqual(acc1.retained_output_rows, 2)

        # Check identical content across runs
        self.assertEqual(corpus1.read_bytes(), corpus2.read_bytes())
        self.assertEqual(manifest1.read_bytes(), manifest2.read_bytes())


if __name__ == "__main__":
    unittest.main()
