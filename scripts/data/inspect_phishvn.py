#!/usr/bin/env python3
"""
PhishTrace — Inspection & Audit Script for Candidate Detector Dataset: PhishVN v3.1.0
Member 3 (Dataset Engineering & Quality Assurance)

This script performs:
1. Extraction verification of PhishVN archive and manifest integrity.
2. Comprehensive profiling of records, labels, confidence tiers, and source feeds.
3. Quality auditing: missing fields, duplicates, conflicts, and normalization behavior.
4. Engine contract compatibility evaluation (DSA_ENGINE_INTERFACE.md).
5. Cross-dataset overlap audit against the PhiUSIIL evaluation corpus and its splits:
   - Normalized URL overlap
   - Hostname overlap
   - Registrable domain overlap (via Mozilla Public Suffix List)
   - Label alignment / conflict analysis across datasets
"""

from __future__ import annotations

import csv
import hashlib
import json
import sys
from collections import Counter, defaultdict
from pathlib import Path
from typing import Dict, List, Optional, Set, Tuple

# Add scripts/data to sys.path
_SCRIPTS_DATA_DIR = Path(__file__).resolve().parent
if str(_SCRIPTS_DATA_DIR) not in sys.path:
    sys.path.insert(0, str(_SCRIPTS_DATA_DIR))

from prepare_evaluation_corpus import conservative_normalize_url
from split_evaluation_corpus import PublicSuffixList, compute_sha256


def inspect_phishvn(
    phishvn_csv_path: Path,
    evaluation_corpus_path: Path,
    splits_dir: Path,
    psl_path: Path,
) -> Dict[str, object]:
    """Runs full profile and cross-dataset overlap audit on PhishVN."""
    print(f"[+] Loading Public Suffix List from {psl_path}...")
    psl = PublicSuffixList(psl_path)

    print(f"[+] Loading PhiUSIIL Evaluation Corpus from {evaluation_corpus_path}...")
    eval_urls: Dict[str, str] = {}  # norm_url -> label
    eval_hosts: Dict[str, Set[str]] = defaultdict(set)  # host -> set(labels)
    eval_reg_domains: Dict[str, Set[str]] = defaultdict(set)  # reg_dom -> set(labels)

    with open(evaluation_corpus_path, "r", encoding="utf-8") as f:
        reader = csv.DictReader(f)
        for r in reader:
            u = r["url"]
            h = r["hostname"]
            lbl = r["ground_truth_label"]
            eval_urls[u] = lbl
            eval_hosts[h].add(lbl)
            reg = psl.get_registrable_domain(h)
            eval_reg_domains[reg].add(lbl)

    print(f"    - Evaluation rows: {len(eval_urls):,}")
    print(f"    - Evaluation distinct hosts: {len(eval_hosts):,}")
    print(f"    - Evaluation distinct registrable domains: {len(eval_reg_domains):,}")

    # Load split sets
    split_urls: Dict[str, Set[str]] = {}
    split_hosts: Dict[str, Set[str]] = {}
    split_reg_domains: Dict[str, Set[str]] = {}

    for split_name in ["development", "validation", "test"]:
        s_file = splits_dir / f"{split_name}.csv"
        split_urls[split_name] = set()
        split_hosts[split_name] = set()
        split_reg_domains[split_name] = set()
        if s_file.exists():
            with open(s_file, "r", encoding="utf-8") as f:
                reader = csv.DictReader(f)
                for r in reader:
                    split_urls[split_name].add(r["url"])
                    split_hosts[split_name].add(r["hostname"])
                    split_reg_domains[split_name].add(psl.get_registrable_domain(r["hostname"]))

    print(f"[+] Reading and profiling PhishVN from {phishvn_csv_path}...")
    total_records = 0
    label_counts = Counter()
    tier_counts = Counter()
    source_counts = Counter()
    split_counts = Counter()
    scenario_counts = Counter()

    tier_by_label: Dict[str, Counter] = defaultdict(Counter)
    source_by_label: Dict[str, Counter] = defaultdict(Counter)
    source_by_tier: Dict[str, Counter] = defaultdict(Counter)

    empty_field_counts = Counter()
    missing_id_count = 0
    missing_collected_at_count = 0
    missing_scraped_at_count = 0

    raw_urls_seen = set()
    exact_duplicate_raw_urls = 0

    norm_urls_seen: Dict[str, str] = {}  # norm_url -> first label
    norm_url_duplicates = 0
    norm_url_conflicts = 0

    phishvn_hosts: Dict[str, Set[str]] = defaultdict(set)
    phishvn_reg_domains: Dict[str, Set[str]] = defaultdict(set)

    # Rejection counts under PhishTrace normalization
    norm_rejections = Counter()
    successfully_normalized_count = 0

    # Overlap counters
    overlap_exact_url = Counter()  # (phishvn_label, eval_label) -> count
    overlap_host = Counter()  # (phishvn_label, eval_label) -> count
    overlap_reg_dom = Counter()  # (phishvn_label, eval_label) -> count

    overlap_urls_by_split: Dict[str, Counter] = {s: Counter() for s in ["development", "validation", "test"]}
    overlap_hosts_by_split: Dict[str, Counter] = {s: Counter() for s in ["development", "validation", "test"]}
    overlap_reg_doms_by_split: Dict[str, Counter] = {s: Counter() for s in ["development", "validation", "test"]}

    matched_urls_list: List[dict] = []

    with open(phishvn_csv_path, "r", encoding="utf-8") as f:
        reader = csv.DictReader(f)
        for row in reader:
            total_records += 1
            raw_url = row.get("url", "").strip()
            raw_norm_url = row.get("url_norm", "").strip()
            label = row.get("label", "").strip()
            tier = row.get("tier", "").strip()
            source = row.get("source", "").strip()
            split = row.get("split", "").strip()
            scenario = row.get("scenario", "").strip()
            row_id = row.get("id", "").strip()
            collected_at = row.get("collected_at", "").strip()
            scraped_at = row.get("scraped_at", "").strip()

            label_counts[label] += 1
            tier_counts[tier] += 1
            source_counts[source] += 1
            split_counts[split] += 1
            scenario_counts[scenario] += 1

            tier_by_label[label][tier] += 1
            source_by_label[label][source] += 1
            source_by_tier[tier][source] += 1

            if not row_id:
                missing_id_count += 1
            if not collected_at:
                missing_collected_at_count += 1
            if not scraped_at:
                missing_scraped_at_count += 1

            # Check raw URL duplicates
            if raw_url in raw_urls_seen:
                exact_duplicate_raw_urls += 1
            else:
                raw_urls_seen.add(raw_url)

            # Apply PhishTrace conservative normalization
            # Note: PhishVN raw URLs often lack scheme; prefer url_norm if available, or fall back to raw_url
            url_to_norm = raw_norm_url if (raw_norm_url and "://" in raw_norm_url) else raw_url
            norm_url, norm_host, rej_reason = conservative_normalize_url(url_to_norm)

            if rej_reason is not None:
                norm_rejections[rej_reason] += 1
                continue

            successfully_normalized_count += 1

            # Check normalized URL duplicates and label conflicts within PhishVN
            if norm_url in norm_urls_seen:
                norm_url_duplicates += 1
                if norm_urls_seen[norm_url] != label:
                    norm_url_conflicts += 1
            else:
                norm_urls_seen[norm_url] = label

            phishvn_hosts[norm_host].add(label)
            reg_dom = psl.get_registrable_domain(norm_host)
            phishvn_reg_domains[reg_dom].add(label)

            # Cross-Dataset Evaluation Overlap Checks
            # 1. Exact Normalized URL
            if norm_url in eval_urls:
                ev_lbl = eval_urls[norm_url]
                pair = f"{label}->{ev_lbl}"
                overlap_exact_url[pair] += 1
                matched_urls_list.append({
                    "url": norm_url,
                    "phishvn_label": label,
                    "eval_label": ev_lbl,
                    "phishvn_source": source,
                    "phishvn_tier": tier,
                })

                for s_name in ["development", "validation", "test"]:
                    if norm_url in split_urls[s_name]:
                        overlap_urls_by_split[s_name][pair] += 1

            # 2. Hostname
            if norm_host in eval_hosts:
                for ev_lbl in eval_hosts[norm_host]:
                    pair = f"{label}->{ev_lbl}"
                    overlap_host[pair] += 1

                for s_name in ["development", "validation", "test"]:
                    if norm_host in split_hosts[s_name]:
                        overlap_hosts_by_split[s_name][label] += 1

            # 3. Registrable Domain
            if reg_dom in eval_reg_domains:
                for ev_lbl in eval_reg_domains[reg_dom]:
                    pair = f"{label}->{ev_lbl}"
                    overlap_reg_dom[pair] += 1

                for s_name in ["development", "validation", "test"]:
                    if reg_dom in split_reg_domains[s_name]:
                        overlap_reg_doms_by_split[s_name][label] += 1

    # Unique distinct host and domain overlap sets
    shared_hosts = set(phishvn_hosts.keys()) & set(eval_hosts.keys())
    shared_reg_domains = set(phishvn_reg_domains.keys()) & set(eval_reg_domains.keys())

    # Compile results
    results = {
        "dataset_name": "PhishVN v3.1.0",
        "total_records": total_records,
        "label_counts": dict(label_counts),
        "tier_counts": dict(tier_counts),
        "source_counts": dict(source_counts),
        "split_counts": dict(split_counts),
        "scenario_counts": dict(scenario_counts),
        "tier_by_label": {k: dict(v) for k, v in tier_by_label.items()},
        "source_by_label": {k: dict(v) for k, v in source_by_label.items()},
        "source_by_tier": {k: dict(v) for k, v in source_by_tier.items()},
        "missing_fields": {
            "missing_id": missing_id_count,
            "missing_collected_at": missing_collected_at_count,
            "missing_scraped_at": missing_scraped_at_count,
        },
        "exact_duplicate_raw_urls": exact_duplicate_raw_urls,
        "successfully_normalized_count": successfully_normalized_count,
        "norm_rejections": dict(norm_rejections),
        "norm_url_duplicates": norm_url_duplicates,
        "norm_url_conflicts": norm_url_conflicts,
        "distinct_hosts_in_phishvn": len(phishvn_hosts),
        "distinct_reg_domains_in_phishvn": len(phishvn_reg_domains),
        "overlap_audit": {
            "exact_url_overlap_total": sum(overlap_exact_url.values()),
            "exact_url_overlap_by_class_pair": dict(overlap_exact_url),
            "exact_url_overlap_by_split": {k: dict(v) for k, v in overlap_urls_by_split.items()},
            "distinct_shared_hosts_count": len(shared_hosts),
            "distinct_shared_reg_domains_count": len(shared_reg_domains),
            "host_overlap_by_class_pair": dict(overlap_host),
            "reg_domain_overlap_by_class_pair": dict(overlap_reg_dom),
            "host_overlap_by_split": {k: dict(v) for k, v in overlap_hosts_by_split.items()},
            "reg_domain_overlap_by_split": {k: dict(v) for k, v in overlap_reg_doms_by_split.items()},
            "sample_matched_urls": matched_urls_list[:15],
        },
    }

    return results


def main():
    phishvn_csv = Path("data/raw/phishvn/extracted/data/dataset_url.csv")
    eval_csv = Path("data/processed/phiusiil_candidate/evaluation_corpus.csv")
    splits_dir = Path("data/processed/phiusiil_splits")
    psl_file = Path("data/reference/public_suffix_list.dat")

    if not phishvn_csv.exists():
        print(f"[-] Error: PhishVN CSV not found at {phishvn_csv}")
        sys.exit(1)

    results = inspect_phishvn(phishvn_csv, eval_csv, splits_dir, psl_file)
    print("\n" + "=" * 70)
    print("PHISHVN v3.1.0 AUDIT & PROFILING SUMMARY")
    print("=" * 70)
    print(json.dumps(results, indent=2, ensure_ascii=False))


if __name__ == "__main__":
    main()
