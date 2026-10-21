#!/usr/bin/env python3
"""
Unit tests for PhishTrace group-aware evaluation splitting pipeline.
Member 3 (Dataset Engineering & Quality Assurance)

Tests cover:
- Grouping subdomains under the same registrable domain (e.g. example.com).
- Multi-label ccTLD suffix handling (e.g. example.co.uk).
- Synthetic private-hosting namespace tenant separation (e.g. alice.userpages.test vs bob.userpages.test).
- Wildcard (*) and exception (!) PSL rule handling.
- Deterministic IDNA punycode normalization of domain names.
- Explicit grouping of IPv4/IPv6 address literals and fallback for unresolved/single-label hosts.
- Complete domain isolation across development, validation, and test splits (zero leakage).
- Total row accounting and label preservation.
- Byte-identical reproducibility across repeated runs.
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

from split_evaluation_corpus import (
    PublicSuffixList,
    split_evaluation_corpus,
)


SYNTHETIC_TEST_PSL = """
// Synthetic PSL fixture rules for offline unit tests
com
org
net
test
de
co.uk
gov.uk
sch.uk
*.sch.uk
com.au
jp
kawasaki.jp
*.kawasaki.jp
!city.kawasaki.jp
// Synthetic private-hosting namespace
userpages.test
// Unicode IDN
рф
xn--p1ai
"""


class TestSplitEvaluationCorpus(unittest.TestCase):
    """Synthetic test suite for group-aware evaluation dataset splitting."""

    @classmethod
    def setUpClass(cls):
        cls.psl_tmp_dir = Path(tempfile.mkdtemp(prefix="test_psl_"))
        cls.psl_path = cls.psl_tmp_dir / "synthetic_public_suffix_list.dat"
        cls.psl_path.write_text(SYNTHETIC_TEST_PSL, encoding="utf-8")
        cls.psl = PublicSuffixList(cls.psl_path)

    @classmethod
    def tearDownClass(cls):
        shutil.rmtree(cls.psl_tmp_dir, ignore_errors=True)

    def setUp(self):
        self.test_dir = Path(tempfile.mkdtemp(prefix="test_splits_"))

    def tearDown(self):
        shutil.rmtree(self.test_dir, ignore_errors=True)

    def _write_synthetic_corpus(self, filename: str, rows: list) -> Path:
        """Helper to write synthetic evaluation corpus for testing."""
        filepath = self.test_dir / filename
        fieldnames = [
            "sample_id",
            "url",
            "hostname",
            "ground_truth_label",
            "source_dataset",
            "source_sample_id",
            "collection_date_utc",
            "verification_method",
            "split_category",
            "notes",
        ]
        with open(filepath, "w", encoding="utf-8", newline="\n") as f:
            writer = csv.DictWriter(f, fieldnames=fieldnames)
            writer.writeheader()
            for r in rows:
                writer.writerow(r)
        return filepath

    # --- 1. Public Suffix List Algorithmic Unit Tests ---

    def test_subdomain_grouping(self):
        """Tests that root domains and their various subdomains resolve to the same registrable domain."""
        self.assertEqual(self.psl.get_registrable_domain("example.com"), "example.com")
        self.assertEqual(self.psl.get_registrable_domain("www.example.com"), "example.com")
        self.assertEqual(self.psl.get_registrable_domain("api.login.example.com"), "example.com")
        self.assertEqual(self.psl.get_registrable_domain("deep.nested.sub.example.com"), "example.com")

    def test_multi_label_suffix_grouping(self):
        """Tests multi-label country code public suffixes (.co.uk, .com.au, .gov.uk)."""
        self.assertEqual(self.psl.get_registrable_domain("example.co.uk"), "example.co.uk")
        self.assertEqual(self.psl.get_registrable_domain("www.example.co.uk"), "example.co.uk")
        self.assertEqual(self.psl.get_registrable_domain("portal.service.example.co.uk"), "example.co.uk")
        self.assertEqual(self.psl.get_registrable_domain("otherbank.co.uk"), "otherbank.co.uk")

        # Must not confuse different second-level domains
        self.assertNotEqual(
            self.psl.get_registrable_domain("example.co.uk"),
            self.psl.get_registrable_domain("otherbank.co.uk"),
        )

    def test_private_suffix_rules_synthetic_hosting(self):
        """Tests that multi-tenant synthetic private namespaces (e.g. userpages.test) treat tenants as separate registrable domains."""
        # Under PSL private rules, userpages.test is a synthetic multi-tenant public suffix
        alice_reg = self.psl.get_registrable_domain("alice.userpages.test")
        alice_sub = self.psl.get_registrable_domain("sub.alice.userpages.test")
        bob_reg = self.psl.get_registrable_domain("bob.userpages.test")

        self.assertEqual(alice_reg, "alice.userpages.test")
        self.assertEqual(alice_sub, "alice.userpages.test")
        self.assertEqual(bob_reg, "bob.userpages.test")

        # Crucial: Alice and Bob must be separate registrable domains, not merged into userpages.test!
        self.assertNotEqual(alice_reg, bob_reg)

    def test_wildcard_and_exception_rules(self):
        """Tests PSL wildcard (*) and exception (!) rule semantics."""
        # Wildcard rule *.kawasaki.jp with exception !city.kawasaki.jp in PSL:
        # 1. city.kawasaki.jp matches the exception rule !city.kawasaki.jp -> suffix is kawasaki.jp
        reg_city = self.psl.get_registrable_domain("city.kawasaki.jp")
        self.assertEqual(reg_city, "city.kawasaki.jp")

        reg_city_sub = self.psl.get_registrable_domain("sub.city.kawasaki.jp")
        self.assertEqual(reg_city_sub, "city.kawasaki.jp")

        # 2. foo.kawasaki.jp matches the wildcard rule *.kawasaki.jp -> suffix is foo.kawasaki.jp
        # Therefore, bar.foo.kawasaki.jp is registrable, and subdomains under it group together
        self.assertEqual(self.psl.get_public_suffix("bar.foo.kawasaki.jp"), "foo.kawasaki.jp")
        reg_bar = self.psl.get_registrable_domain("bar.foo.kawasaki.jp")
        reg_bar_sub = self.psl.get_registrable_domain("sub.bar.foo.kawasaki.jp")
        self.assertEqual(reg_bar, "bar.foo.kawasaki.jp")
        self.assertEqual(reg_bar_sub, "bar.foo.kawasaki.jp")

        # 3. *.sch.uk matches any school label under .sch.uk -> suffix is myschool.sch.uk
        self.assertEqual(self.psl.get_public_suffix("sub.myschool.sch.uk"), "myschool.sch.uk")
        reg_school = self.psl.get_registrable_domain("sub.myschool.sch.uk")
        reg_school_deep = self.psl.get_registrable_domain("deep.sub.myschool.sch.uk")
        self.assertEqual(reg_school, "sub.myschool.sch.uk")
        self.assertEqual(reg_school_deep, "sub.myschool.sch.uk")

    def test_idna_hostnames(self):
        """Tests deterministic IDNA punycode handling for internationalized domain names."""
        reg_unicode = self.psl.get_registrable_domain("münchen.de")
        reg_punycode = self.psl.get_registrable_domain("xn--mnchen-3ya.de")
        reg_sub_unicode = self.psl.get_registrable_domain("rathaus.münchen.de")

        self.assertEqual(reg_unicode, "xn--mnchen-3ya.de")
        self.assertEqual(reg_punycode, "xn--mnchen-3ya.de")
        self.assertEqual(reg_sub_unicode, "xn--mnchen-3ya.de")

    def test_unicode_psl_rules_exact_wildcard_exception(self):
        """
        Tests synthetic PSL parser handling of Unicode exact, wildcard, and exception rules.
        Verifies that rule prefixes ('!', '*.') are processed prior to IDNA/Punycode
        normalization and compare identically against Unicode and Punycode queries.
        """
        synthetic_psl_text = """
        // Synthetic Unicode test rules
        // Exact rule:
        рф
        xn--p1ai
        de
        münchen.de
        公司.cn

        // Wildcard rule:
        *.спб.рф

        // Exception rule:
        !город.спб.рф
        """

        # Verify parsing from text rules
        synthetic_psl = PublicSuffixList(rules_text=synthetic_psl_text)

        # 1. Exact Unicode rule matching: münchen.de and 公司.cn
        self.assertEqual(synthetic_psl.get_public_suffix("portal.münchen.de"), "xn--mnchen-3ya.de")
        self.assertEqual(synthetic_psl.get_registrable_domain("portal.münchen.de"), "portal.xn--mnchen-3ya.de")
        self.assertEqual(synthetic_psl.get_registrable_domain("sub.portal.münchen.de"), "portal.xn--mnchen-3ya.de")

        # Punycode equivalent query produces identical group
        self.assertEqual(synthetic_psl.get_public_suffix("portal.xn--mnchen-3ya.de"), "xn--mnchen-3ya.de")
        self.assertEqual(synthetic_psl.get_registrable_domain("portal.xn--mnchen-3ya.de"), "portal.xn--mnchen-3ya.de")

        # Chinese exact Unicode rule
        self.assertEqual(synthetic_psl.get_public_suffix("shop.公司.cn"), "xn--55qx5d.cn")
        self.assertEqual(synthetic_psl.get_registrable_domain("shop.公司.cn"), "shop.xn--55qx5d.cn")
        self.assertEqual(synthetic_psl.get_registrable_domain("sub.shop.公司.cn"), "shop.xn--55qx5d.cn")

        # 2. Wildcard Unicode rule matching: *.спб.рф
        # Matches wildcard rule: suffix becomes музей.спб.рф
        self.assertEqual(synthetic_psl.get_public_suffix("музей.спб.рф"), "xn--e1adhj9a.xn--90a1af.xn--p1ai")
        self.assertEqual(synthetic_psl.get_registrable_domain("музей.спб.рф"), "unresolved:xn--e1adhj9a.xn--90a1af.xn--p1ai")
        # Subdomains under wildcard public suffix form registrable domain
        self.assertEqual(synthetic_psl.get_registrable_domain("exhibit.музей.спб.рф"), "exhibit.xn--e1adhj9a.xn--90a1af.xn--p1ai")
        self.assertEqual(synthetic_psl.get_registrable_domain("sub.exhibit.музей.спб.рф"), "exhibit.xn--e1adhj9a.xn--90a1af.xn--p1ai")

        # Querying with Punycode produces identical results
        self.assertEqual(
            synthetic_psl.get_registrable_domain("sub.exhibit.xn--e1adhj9a.xn--90a1af.xn--p1ai"),
            "exhibit.xn--e1adhj9a.xn--90a1af.xn--p1ai"
        )

        # 3. Exception Unicode rule matching: !город.спб.рф
        # Exception rule takes precedence over wildcard: suffix is спб.рф
        self.assertEqual(synthetic_psl.get_public_suffix("город.спб.рф"), "xn--90a1af.xn--p1ai")
        self.assertEqual(synthetic_psl.get_registrable_domain("город.спб.рф"), "xn--c1ac3aaj.xn--90a1af.xn--p1ai")
        self.assertEqual(synthetic_psl.get_registrable_domain("sub.город.спб.рф"), "xn--c1ac3aaj.xn--90a1af.xn--p1ai")

        # Querying exception rule with Punycode produces identical results
        self.assertEqual(synthetic_psl.get_public_suffix("xn--c1ac3aaj.xn--90a1af.xn--p1ai"), "xn--90a1af.xn--p1ai")
        self.assertEqual(synthetic_psl.get_registrable_domain("xn--c1ac3aaj.xn--90a1af.xn--p1ai"), "xn--c1ac3aaj.xn--90a1af.xn--p1ai")
        self.assertEqual(synthetic_psl.get_registrable_domain("sub.xn--c1ac3aaj.xn--90a1af.xn--p1ai"), "xn--c1ac3aaj.xn--90a1af.xn--p1ai")

        # 4. Verify loading from synthetic temporary file on disk (UTF-8 encoding)
        temp_psl_file = self.test_dir / "synthetic_unicode_psl.dat"
        temp_psl_file.write_text(synthetic_psl_text, encoding="utf-8")
        file_psl = PublicSuffixList(temp_psl_file)
        self.assertEqual(file_psl.get_registrable_domain("sub.город.спб.рф"), "xn--c1ac3aaj.xn--90a1af.xn--p1ai")
        self.assertEqual(file_psl.get_registrable_domain("sub.exhibit.музей.спб.рф"), "exhibit.xn--e1adhj9a.xn--90a1af.xn--p1ai")

    def test_ip_address_and_localhost_fallback(self):
        """Tests explicit handling of IPv4/IPv6 literals and unresolvable/single-label hostnames."""
        # IPv4
        self.assertEqual(self.psl.get_registrable_domain("192.168.1.1"), "ip:192.168.1.1")
        self.assertEqual(self.psl.get_registrable_domain("10.0.0.1"), "ip:10.0.0.1")

        # IPv6
        self.assertEqual(self.psl.get_registrable_domain("[2001:db8::1]"), "ip:2001:db8::1")
        self.assertEqual(self.psl.get_registrable_domain("2001:db8::1"), "ip:2001:db8::1")

        # Single-label / localhost
        self.assertEqual(self.psl.get_registrable_domain("localhost"), "unresolved:localhost")
        self.assertEqual(self.psl.get_registrable_domain("local"), "unresolved:local")

        # Hostname equal to suffix
        self.assertEqual(self.psl.get_registrable_domain("co.uk"), "unresolved:co.uk")
        self.assertEqual(self.psl.get_registrable_domain("com"), "unresolved:com")

    # --- 2. End-to-End Splitting and Leakage Audit Tests ---

    def test_no_domain_group_crosses_splits(self):
        """Tests that all subdomains belonging to the same domain group are strictly confined to one split."""
        # Create a synthetic dataset with subdomains across several distinct domains
        synthetic_rows = [
            # Group 1: example.com (3 rows: 2 phish, 1 legit)
            {
                "sample_id": "s1", "url": "https://example.com/1", "hostname": "example.com",
                "ground_truth_label": "phishing", "source_dataset": "synthetic_test", "source_sample_id": "r1",
                "collection_date_utc": "", "verification_method": "source_dataset_label_not_independently_reverified",
                "split_category": "unsplit_candidate", "notes": "test_fixture"
            },
            {
                "sample_id": "s2", "url": "https://www.example.com/2", "hostname": "www.example.com",
                "ground_truth_label": "phishing", "source_dataset": "synthetic_test", "source_sample_id": "r2",
                "collection_date_utc": "", "verification_method": "source_dataset_label_not_independently_reverified",
                "split_category": "unsplit_candidate", "notes": "test_fixture"
            },
            {
                "sample_id": "s3", "url": "https://api.example.com/3", "hostname": "api.example.com",
                "ground_truth_label": "legitimate", "source_dataset": "synthetic_test", "source_sample_id": "r3",
                "collection_date_utc": "", "verification_method": "source_dataset_label_not_independently_reverified",
                "split_category": "unsplit_candidate", "notes": "test_fixture"
            },
            # Group 2: bank.co.uk (2 rows: 2 legit)
            {
                "sample_id": "s4", "url": "https://bank.co.uk/login", "hostname": "bank.co.uk",
                "ground_truth_label": "legitimate", "source_dataset": "synthetic_test", "source_sample_id": "r4",
                "collection_date_utc": "", "verification_method": "source_dataset_label_not_independently_reverified",
                "split_category": "unsplit_candidate", "notes": "test_fixture"
            },
            {
                "sample_id": "s5", "url": "https://secure.bank.co.uk/portal", "hostname": "secure.bank.co.uk",
                "ground_truth_label": "legitimate", "source_dataset": "synthetic_test", "source_sample_id": "r5",
                "collection_date_utc": "", "verification_method": "source_dataset_label_not_independently_reverified",
                "split_category": "unsplit_candidate", "notes": "test_fixture"
            },
            # Group 3: alice.userpages.test (1 row: phish)
            {
                "sample_id": "s6", "url": "https://alice.userpages.test/payload", "hostname": "alice.userpages.test",
                "ground_truth_label": "phishing", "source_dataset": "synthetic_test", "source_sample_id": "r6",
                "collection_date_utc": "", "verification_method": "source_dataset_label_not_independently_reverified",
                "split_category": "unsplit_candidate", "notes": "test_fixture"
            },
            # Group 4: 192.168.1.1 (2 rows: 2 phish)
            {
                "sample_id": "s7", "url": "http://192.168.1.1/admin", "hostname": "192.168.1.1",
                "ground_truth_label": "phishing", "source_dataset": "synthetic_test", "source_sample_id": "r7",
                "collection_date_utc": "", "verification_method": "source_dataset_label_not_independently_reverified",
                "split_category": "unsplit_candidate", "notes": "test_fixture"
            },
            {
                "sample_id": "s8", "url": "http://192.168.1.1:8080/setup", "hostname": "192.168.1.1",
                "ground_truth_label": "phishing", "source_dataset": "synthetic_test", "source_sample_id": "r8",
                "collection_date_utc": "", "verification_method": "source_dataset_label_not_independently_reverified",
                "split_category": "unsplit_candidate", "notes": "test_fixture"
            },
            # Group 5: portal.net (1 row: legit)
            {
                "sample_id": "s9", "url": "https://portal.net/home", "hostname": "portal.net",
                "ground_truth_label": "legitimate", "source_dataset": "synthetic_test", "source_sample_id": "r9",
                "collection_date_utc": "", "verification_method": "source_dataset_label_not_independently_reverified",
                "split_category": "unsplit_candidate", "notes": "test_fixture"
            },
            # Group 6: service.org (1 row: phish)
            {
                "sample_id": "s10", "url": "https://service.org/verify", "hostname": "service.org",
                "ground_truth_label": "phishing", "source_dataset": "synthetic_test", "source_sample_id": "r10",
                "collection_date_utc": "", "verification_method": "source_dataset_label_not_independently_reverified",
                "split_category": "unsplit_candidate", "notes": "test_fixture"
            },
        ]

        csv_path = self._write_synthetic_corpus("synthetic_corpus.csv", synthetic_rows)
        out_dir = self.test_dir / "splits_out"

        res = split_evaluation_corpus(csv_path, self.psl_path, out_dir)

        # 1. Leakage audit must pass
        self.assertTrue(res.audit_passed)
        self.assertFalse(res.audit_details["url_leakage_detected"])
        self.assertFalse(res.audit_details["host_leakage_detected"])
        self.assertFalse(res.audit_details["domain_leakage_detected"])

        # 2. Check each split's records
        split_domains = {}
        for s, path in res.output_files.items():
            with open(path, "r", encoding="utf-8") as f:
                reader = csv.DictReader(f)
                for row in reader:
                    dom = self.psl.get_registrable_domain(row["hostname"])
                    if dom in split_domains:
                        self.assertEqual(
                            split_domains[dom], s,
                            f"Domain group {dom} found in both {split_domains[dom]} and {s}!"
                        )
                    else:
                        split_domains[dom] = s

        # 3. Check that example.com's 3 rows all landed in the exact same split
        example_splits = set()
        for s, path in res.output_files.items():
            with open(path, "r", encoding="utf-8") as f:
                for row in csv.DictReader(f):
                    if "example.com" in row["hostname"]:
                        example_splits.add(s)
        self.assertEqual(len(example_splits), 1)

    def test_repeated_runs_byte_identical(self):
        """Tests that running the pipeline repeatedly on identical input yields byte-identical output files."""
        synthetic_rows = [
            {
                "sample_id": f"s{i}",
                "url": f"https://domain{i % 5}.com/path/{i}",
                "hostname": f"domain{i % 5}.com",
                "ground_truth_label": "phishing" if i % 2 == 0 else "legitimate",
                "source_dataset": "synthetic_test",
                "source_sample_id": f"r{i}",
                "collection_date_utc": "",
                "verification_method": "source_dataset_label_not_independently_reverified",
                "split_category": "unsplit_candidate",
                "notes": f"test_fixture_row_{i}",
            }
            for i in range(20)
        ]

        csv_path = self._write_synthetic_corpus("repro_corpus.csv", synthetic_rows)
        out_dir_1 = self.test_dir / "run1"
        out_dir_2 = self.test_dir / "run2"

        res1 = split_evaluation_corpus(csv_path, self.psl_path, out_dir_1)
        res2 = split_evaluation_corpus(csv_path, self.psl_path, out_dir_2)

        for s in ["development", "validation", "test"]:
            file1 = res1.output_files[s]
            file2 = res2.output_files[s]
            self.assertEqual(file1.read_bytes(), file2.read_bytes())
            self.assertEqual(res1.output_checksums[s], res2.output_checksums[s])

        # Manifest checksums
        manifest1 = out_dir_1 / "manifest.json"
        manifest2 = out_dir_2 / "manifest.json"
        self.assertEqual(manifest1.read_bytes(), manifest2.read_bytes())

    def test_row_accounting_and_label_preservation(self):
        """Tests that total rows and label counts are strictly conserved across all splits."""
        synthetic_rows = [
            {
                "sample_id": f"s{i}",
                "url": f"https://sub{i}.bank{i % 4}.org/page",
                "hostname": f"sub{i}.bank{i % 4}.org",
                "ground_truth_label": "phishing" if i < 7 else "legitimate",
                "source_dataset": "synthetic_test",
                "source_sample_id": f"r{i}",
                "collection_date_utc": "",
                "verification_method": "source_dataset_label_not_independently_reverified",
                "split_category": "unsplit_candidate",
                "notes": "test_fixture",
            }
            for i in range(15)
        ]

        csv_path = self._write_synthetic_corpus("accounting_corpus.csv", synthetic_rows)
        out_dir = self.test_dir / "accounting_out"

        res = split_evaluation_corpus(csv_path, self.psl_path, out_dir)

        # 1. Total row count conservation
        total_output_rows = sum(res.actual_counts.values())
        self.assertEqual(total_output_rows, 15)

        # 2. Total phishing and legitimate counts conservation
        total_p = sum(res.label_counts[s]["phishing"] for s in res.actual_counts)
        total_l = sum(res.label_counts[s]["legitimate"] for s in res.actual_counts)

        self.assertEqual(total_p, 7)
        self.assertEqual(total_l, 8)
        self.assertTrue(res.audit_passed)


if __name__ == "__main__":
    unittest.main()
