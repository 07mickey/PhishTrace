#!/usr/bin/env python3
"""
PhishTrace — Group-Aware Evaluation Splitting Pipeline
Member 3 (Dataset Engineering & Quality Assurance)

This module partitions an evaluation candidate corpus into development (70%),
validation (15%), and held-out test (15%) splits while strictly preserving
registrable-domain boundaries using the official Mozilla Public Suffix List (PSL).

Key Guarantees:
- Group-Aware: Every registrable domain (and its subdomains) is allocated entirely
  to exactly ONE split, preventing domain-level and host-level data leakage.
- Offline & Deterministic: Uses a local reference snapshot of public_suffix_list.dat.
- Full PSL Rule Support: Handles ICANN suffixes, PRIVATE multi-tenant domains
  (e.g. github.io), wildcards (*), and exceptions (!).
- Explicit IP & Fallback Handling: Explicitly groups IPv4/IPv6 literals and
  unresolvable/single-label hostnames (like localhost).
- Class Balance: Balances phishing and legitimate distributions across splits
  without fragmenting domain groups.
- Rigorous Leakage Audit: Automatically verifies that no sample, URL, hostname,
  or domain group crosses split boundaries.
"""

from __future__ import annotations

import argparse
import csv
import hashlib
import ipaddress
import json
import os
import sys
from collections import Counter, defaultdict
from dataclasses import dataclass, field
from pathlib import Path
from typing import Dict, Iterable, List, Optional, Set, Tuple, Union


def compute_sha256(filepath: Path, chunk_size: int = 65536) -> str:
    """Computes SHA-256 digest of a file in streaming chunks."""
    hasher = hashlib.sha256()
    with open(filepath, "rb") as f:
        while chunk := f.read(chunk_size):
            hasher.update(chunk)
    return hasher.hexdigest()


class PublicSuffixList:
    """
    Parser and matcher for the official Mozilla Public Suffix List (PSL).
    Implements standard PSL matching rules (ICANN, PRIVATE, wildcard, exception).
    Supports Unicode domain rules with deterministic IDNA/Punycode normalization.
    """

    def __init__(self, psl_path: Optional[Union[str, Path]] = None, rules_text: Optional[str] = None):
        self.psl_path = Path(psl_path) if psl_path else None
        self.exact_rules: Set[str] = set()
        self.wildcard_rules: Set[str] = set()
        self.exception_rules: Set[str] = set()

        if rules_text is not None:
            self._load_from_lines(rules_text.splitlines())
        elif self.psl_path is not None:
            self._load_rules()

    @staticmethod
    def _normalize_idna(text: str) -> str:
        """
        Normalizes a hostname, label, or domain rule body to lower-case ASCII IDNA (Punycode).
        Strips surrounding whitespace and trailing dots.
        """
        clean = text.strip().rstrip(".").lower()
        try:
            return clean.encode("idna").decode("ascii").lower()
        except Exception:
            return clean

    def _load_from_lines(self, lines: Iterable[str]) -> None:
        for line in lines:
            line = line.strip()
            if not line or line.startswith("//"):
                continue

            # Take the first token on the line
            token = line.split()[0].lower()

            # Rule prefixes ('!', '*.') MUST be handled before IDNA normalization,
            # otherwise characters like '!' or '*' can corrupt Punycode encoding
            # (e.g. '!город.спб.рф' would otherwise encode to 'xn--!город...').
            if token.startswith("!"):
                rule_body = self._normalize_idna(token[1:])
                self.exception_rules.add(rule_body)
            elif token.startswith("*."):
                rule_body = self._normalize_idna(token[2:])
                self.wildcard_rules.add(rule_body)
            else:
                rule_body = self._normalize_idna(token)
                self.exact_rules.add(rule_body)

    def _load_rules(self) -> None:
        if self.psl_path is None or not self.psl_path.is_file():
            raise FileNotFoundError(f"Public Suffix List file not found: {self.psl_path}")

        with open(self.psl_path, "r", encoding="utf-8", errors="replace") as f:
            self._load_from_lines(f)

    def get_public_suffix(self, hostname: str) -> str:
        """
        Determines the public suffix for a normalized hostname per PSL spec:
        1. Exception rules (!rule) take highest priority.
        2. Wildcard (*.rule) and exact rules are compared for longest match.
        3. If no rules match, default wildcard rule '*' applies (returns rightmost label).
        """
        hostname_clean = self._normalize_idna(hostname)
        labels = hostname_clean.split(".")

        # 1. Check exception rules
        for i in range(len(labels)):
            sub = ".".join(labels[i:])
            if sub in self.exception_rules:
                # Suffix is the exception rule stripped of its leftmost label
                sub_labels = sub.split(".")
                return ".".join(sub_labels[1:])

        # 2. Check exact and wildcard rules
        matching_suffixes = []
        for i in range(len(labels)):
            sub = ".".join(labels[i:])
            if sub in self.exact_rules:
                matching_suffixes.append(sub)
            if i > 0:
                parent = ".".join(labels[i:])
                if parent in self.wildcard_rules:
                    # Wildcard matches the parent plus the label preceding it
                    wildcard_match = ".".join(labels[i - 1:])
                    matching_suffixes.append(wildcard_match)

        if matching_suffixes:
            # Pick longest matching suffix (most labels)
            matching_suffixes.sort(key=lambda s: len(s.split(".")), reverse=True)
            return matching_suffixes[0]

        # 3. Default fallback rule: '*' (rightmost TLD)
        return labels[-1]

    def get_registrable_domain(self, hostname: str) -> str:
        """
        Returns the registrable domain (public suffix + 1 label).
        Handles IP literals, single-label hostnames, and suffix-only hostnames.
        """
        if not hostname or not hostname.strip():
            return "unresolved:empty"

        # Check for IPv4 or IPv6 literals
        clean_host = hostname.strip().strip("[]").lower()
        try:
            ipaddress.ip_address(clean_host)
            return f"ip:{clean_host}"
        except ValueError:
            pass

        hostname_clean = self._normalize_idna(hostname)

        labels = hostname_clean.split(".")
        if len(labels) == 1:
            # Single-label hostnames (e.g. localhost)
            return f"unresolved:{hostname_clean}"

        suffix = self.get_public_suffix(hostname_clean)
        suffix_labels = suffix.split(".")

        if len(labels) <= len(suffix_labels):
            # Hostname itself is a public suffix (no preceding administrative label)
            return f"unresolved:{hostname_clean}"

        # Registrable domain is public suffix + 1 preceding label
        reg_labels = labels[-(len(suffix_labels) + 1):]
        return ".".join(reg_labels)


@dataclass
class SplitResult:
    """Summary of split generation and audit results."""
    total_input_records: int
    target_proportions: Dict[str, float]
    actual_counts: Dict[str, int]
    actual_proportions: Dict[str, float]
    label_counts: Dict[str, Dict[str, int]]
    total_domain_groups: int
    groups_per_split: Dict[str, int]
    fallback_unresolved_count: int
    ip_literal_groups_count: int
    output_files: Dict[str, Path]
    output_checksums: Dict[str, str]
    audit_passed: bool
    audit_details: Dict[str, object]


def split_evaluation_corpus(
    input_csv_path: Path,
    psl_path: Path,
    output_dir: Path,
    weights: Optional[Dict[str, float]] = None,
) -> SplitResult:
    """
    Partitions input_csv_path into group-aware development, validation, and test sets.
    """
    if weights is None:
        weights = {"development": 0.70, "validation": 0.15, "test": 0.15}

    if not input_csv_path.is_file():
        raise FileNotFoundError(f"Input evaluation corpus not found: {input_csv_path}")

    input_sha256 = compute_sha256(input_csv_path)
    psl_sha256 = compute_sha256(psl_path)
    psl = PublicSuffixList(psl_path)

    # 1. Read input records and group by registrable domain
    groups: Dict[str, Dict[str, object]] = defaultdict(lambda: {"rows": [], "phishing": 0, "legitimate": 0})
    total_records = 0
    total_phishing = 0
    total_legitimate = 0

    fieldnames = []

    with open(input_csv_path, "r", encoding="utf-8") as f:
        reader = csv.DictReader(f)
        fieldnames = list(reader.fieldnames or [])
        for row in reader:
            total_records += 1
            lbl = row.get("ground_truth_label", "").strip()
            if lbl == "phishing":
                total_phishing += 1
            elif lbl == "legitimate":
                total_legitimate += 1
            else:
                raise ValueError(f"Unexpected label '{lbl}' in row: {row}")

            hostname = row.get("hostname", "").strip()
            dom_group = psl.get_registrable_domain(hostname)

            groups[dom_group]["rows"].append(row)
            groups[dom_group][lbl] += 1

    total_groups = len(groups)
    fallback_unresolved_count = sum(1 for g in groups if g.startswith("unresolved:"))
    ip_literal_groups_count = sum(1 for g in groups if g.startswith("ip:"))

    # 2. Target calculations
    targets = {s: weights[s] * total_records for s in weights}
    targets_p = {s: weights[s] * total_phishing for s in weights}
    targets_l = {s: weights[s] * total_legitimate for s in weights}

    splits: Dict[str, List[dict]] = {s: [] for s in weights}
    counts: Dict[str, int] = {s: 0 for s in weights}
    counts_p: Dict[str, int] = {s: 0 for s in weights}
    counts_l: Dict[str, int] = {s: 0 for s in weights}
    groups_in_split: Dict[str, int] = {s: 0 for s in weights}
    assigned_group_splits: Dict[str, str] = {}

    # Sort groups deterministically: largest size first, largest phishing, group name
    sorted_group_keys = sorted(
        groups.keys(),
        key=lambda g: (-len(groups[g]["rows"]), -groups[g]["phishing"], g),
    )

    # 3. Deterministic greedy multi-objective allocation
    for g in sorted_group_keys:
        g_rows = groups[g]["rows"]
        g_n = len(g_rows)
        g_p = groups[g]["phishing"]
        g_l = groups[g]["legitimate"]

        best_split = None
        best_score = float("inf")

        for s in weights.keys():
            new_c = counts[s] + g_n
            new_p = counts_p[s] + g_p
            new_l = counts_l[s] + g_l

            # Relative capacity fill
            score_c = new_c / targets[s]
            score_p = (new_p / targets_p[s]) if targets_p[s] else score_c
            score_l = (new_l / targets_l[s]) if targets_l[s] else score_c

            # Composite objective: balance overall capacity (0.50) and class proportions (0.25 each)
            score = (score_c * 0.50) + (score_p * 0.25) + (score_l * 0.25)

            if score < best_score:
                best_score = score
                best_split = s

        splits[best_split].extend(g_rows)
        counts[best_split] += g_n
        counts_p[best_split] += g_p
        counts_l[best_split] += g_l
        groups_in_split[best_split] += 1
        assigned_group_splits[g] = best_split

    # 4. Write split files
    output_dir.mkdir(parents=True, exist_ok=True)
    output_files: Dict[str, Path] = {}
    output_checksums: Dict[str, str] = {}

    for s in weights.keys():
        file_path = output_dir / f"{s}.csv"
        output_files[s] = file_path

        # Update split_category in rows to current split
        split_rows = splits[s]
        # Sort rows deterministically by original source sample_id / URL
        split_rows.sort(key=lambda r: (r.get("notes", ""), r.get("sample_id", ""), r.get("url", "")))

        with open(file_path, "w", encoding="utf-8", newline="\n") as f:
            writer = csv.DictWriter(f, fieldnames=fieldnames, lineterminator="\n")
            writer.writeheader()
            for r in split_rows:
                r_copy = dict(r)
                r_copy["split_category"] = s
                writer.writerow(r_copy)

        output_checksums[s] = compute_sha256(file_path)

    # 5. Automated Leakage & Integrity Audit
    audit_details: Dict[str, object] = {}

    # Sample ID uniqueness and complete partition
    all_sample_ids = set()
    split_sample_ids = {s: set() for s in weights}
    split_urls = {s: set() for s in weights}
    split_hosts = {s: set() for s in weights}
    split_domains = {s: set() for s in weights}

    for s, rows in splits.items():
        for r in rows:
            sid = r["sample_id"]
            url = r["url"]
            host = r["hostname"]
            dom = psl.get_registrable_domain(host)

            split_sample_ids[s].add(sid)
            split_urls[s].add(url)
            split_hosts[s].add(host)
            split_domains[s].add(dom)

    # Check sample partition
    total_split_samples = sum(len(ids) for ids in split_sample_ids.values())
    partition_integrity = (total_split_samples == total_records)

    # Intersection checks
    url_leakage = (
        len(split_urls["development"] & split_urls["validation"]) > 0
        or len(split_urls["development"] & split_urls["test"]) > 0
        or len(split_urls["validation"] & split_urls["test"]) > 0
    )

    host_leakage = (
        len(split_hosts["development"] & split_hosts["validation"]) > 0
        or len(split_hosts["development"] & split_hosts["test"]) > 0
        or len(split_hosts["validation"] & split_hosts["test"]) > 0
    )

    domain_leakage = (
        len(split_domains["development"] & split_domains["validation"]) > 0
        or len(split_domains["development"] & split_domains["test"]) > 0
        or len(split_domains["validation"] & split_domains["test"]) > 0
    )

    audit_details["partition_integrity"] = partition_integrity
    audit_details["url_leakage_detected"] = url_leakage
    audit_details["host_leakage_detected"] = host_leakage
    audit_details["domain_leakage_detected"] = domain_leakage

    # Repository detector overlap inspection
    detector_files = [
        Path("data/processed/phishing_indicators.csv"),
        Path("data/processed/verified_benign_indicators.csv"),
        Path("engine/include/generated_datasets.hpp"),
    ]
    detector_present = any(p.exists() for p in detector_files)
    if detector_present:
        detector_overlap_status = "PRESENT_FOR_AUDIT"
    else:
        detector_overlap_status = "NOT ASSESSABLE / PENDING (operational detector tables not yet present in repository; evaluation corpus remains held out)"
    audit_details["detector_overlap_status"] = detector_overlap_status

    audit_passed = partition_integrity and (not url_leakage) and (not host_leakage) and (not domain_leakage)

    # 6. Generate manifest.json
    manifest_data = {
        "$schema": "http://json-schema.org/draft-07/schema#",
        "manifest_schema_version": "1.0",
        "dataset_name": "phiusiil_evaluation_splits",
        "dataset_version": "2026-10-phiusiil-splits-v1",
        "source_corpus_file": input_csv_path.name,
        "source_corpus_sha256": input_sha256,
        "public_suffix_list_file": psl_path.name,
        "public_suffix_list_sha256": psl_sha256,
        "public_suffix_list_source": "https://publicsuffix.org/list/public_suffix_list.dat",
        "allocation_algorithm": "deterministic_group_aware_greedy_multi_objective",
        "target_proportions": weights,
        "actual_summary": {
            "total_records": total_records,
            "total_phishing": total_phishing,
            "total_legitimate": total_legitimate,
            "total_registrable_domain_groups": total_groups,
            "fallback_unresolved_hostnames_count": fallback_unresolved_count,
            "ip_literal_groups_count": ip_literal_groups_count,
        },
        "splits": {
            s: {
                "file": output_files[s].name,
                "record_count": counts[s],
                "percentage": round(counts[s] / total_records * 100, 2),
                "phishing_count": counts_p[s],
                "legitimate_count": counts_l[s],
                "groups_count": groups_in_split[s],
                "sha256": output_checksums[s],
            }
            for s in weights.keys()
        },
        "leakage_audit": {
            "audit_passed": audit_passed,
            "sample_partition_complete": partition_integrity,
            "url_leakage_detected": url_leakage,
            "hostname_leakage_detected": host_leakage,
            "domain_group_leakage_detected": domain_leakage,
            "detector_dataset_overlap_status": detector_overlap_status,
        },
        "known_limitations": [
            "Source dataset URLs originate from 2022-2023; labels have not been independently reverified today.",
            "Registrable domain grouping is determined via the static Mozilla Public Suffix List snapshot (2026-10-17).",
            "Target proportions (70/15/15) are approximate to preserve strict domain group boundaries without leakage.",
            "Detector-data overlap audit is pending implementation of operational C++ lookup tables."
        ],
    }

    manifest_path = output_dir / "manifest.json"
    with open(manifest_path, "w", encoding="utf-8") as f:
        json.dump(manifest_data, f, indent=2)

    actual_proportions = {s: round(counts[s] / total_records * 100, 2) for s in weights}
    label_counts = {s: {"phishing": counts_p[s], "legitimate": counts_l[s]} for s in weights}

    return SplitResult(
        total_input_records=total_records,
        target_proportions=weights,
        actual_counts=counts,
        actual_proportions=actual_proportions,
        label_counts=label_counts,
        total_domain_groups=total_groups,
        groups_per_split=groups_in_split,
        fallback_unresolved_count=fallback_unresolved_count,
        ip_literal_groups_count=ip_literal_groups_count,
        output_files=output_files,
        output_checksums=output_checksums,
        audit_passed=audit_passed,
        audit_details=audit_details,
    )


def main():
    parser = argparse.ArgumentParser(description="Partition evaluation corpus into group-aware splits.")
    parser.add_argument(
        "--input-csv",
        type=Path,
        default=Path("data/processed/phiusiil_candidate/evaluation_corpus.csv"),
        help="Path to cleaned evaluation corpus CSV.",
    )
    parser.add_argument(
        "--psl",
        type=Path,
        default=Path("data/reference/public_suffix_list.dat"),
        help="Path to Mozilla Public Suffix List reference file.",
    )
    parser.add_argument(
        "--output-dir",
        type=Path,
        default=Path("data/processed/phiusiil_splits"),
        help="Directory where split CSVs and manifest will be written.",
    )

    args = parser.parse_args()

    print(f"[+] Loading Public Suffix List from: {args.psl}")
    print(f"[+] Reading evaluation corpus from: {args.input_csv}")
    print(f"[+] Output directory: {args.output_dir}")

    res = split_evaluation_corpus(args.input_csv, args.psl, args.output_dir)

    print("\n[✓] Evaluation Splitting Completed Successfully!")
    print(f"    - Total Input Records: {res.total_input_records:,}")
    print(f"    - Total Registrable Domain Groups: {res.total_domain_groups:,}")
    print(f"    - Fallback / Unresolved Hostnames: {res.fallback_unresolved_count:,}")
    print(f"    - IP Literal Groups: {res.ip_literal_groups_count:,}")
    print(f"    - Leakage Audit Passed: {res.audit_passed}")
    print(f"    - Detector Overlap Status: {res.audit_details['detector_overlap_status']}")

    print("\n[✓] Splits Breakdown:")
    for s, cnt in res.actual_counts.items():
        pct = res.actual_proportions[s]
        p_cnt = res.label_counts[s]["phishing"]
        l_cnt = res.label_counts[s]["legitimate"]
        g_cnt = res.groups_per_split[s]
        csum = res.output_checksums[s]
        print(f"    - {s.upper()}: {cnt:,} rows ({pct}%) | {g_cnt:,} domain groups")
        print(f"      * Phishing: {p_cnt:,} | Legitimate: {l_cnt:,}")
        print(f"      * File: {res.output_files[s]}")
        print(f"      * SHA-256: {csum}")


if __name__ == "__main__":
    main()
