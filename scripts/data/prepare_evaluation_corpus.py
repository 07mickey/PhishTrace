#!/usr/bin/env python3
"""
PhishTrace — Evaluation Corpus Preparation & Cleaning Pipeline
Member 3 (Dataset Engineering & Quality Assurance)

This module implements the reproducible cleaning and normalization pipeline
for the UCI PhiUSIIL Phishing URL Dataset to produce a sanitized, out-of-sample
evaluation candidate corpus.

Key Architecture Rules:
- Preserves complete separation between evaluation data and detection lookup tables.
- Leverages PhishTrace's backend URL validator as the single source of truth for URL syntax.
- Strictly performs offline lexical operations without DNS queries or HTTP requests.
- Maps binary labels: 0 -> "phishing", 1 -> "legitimate".
- Enforces exact row accounting:
    input_rows = row_level_rejected_rows
               + rows_in_conflicting_groups
               + duplicate_rows_removed
               + retained_output_rows
- Produces deterministic outputs across repeated runs.
"""

from __future__ import annotations

import argparse
import csv
import hashlib
import json
import os
import sys
from collections import Counter, defaultdict
from dataclasses import dataclass, field
from pathlib import Path
from typing import Dict, List, Optional, Set, Tuple
from urllib.parse import urlsplit, urlunsplit

# Ensure backend services are importable
_BACKEND_DIR = Path(__file__).resolve().parents[2] / "PhishTrace_Backend"
if str(_BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(_BACKEND_DIR))

try:
    from backend.services.url_validator import validate_and_normalize_url
except ImportError:
    # Fallback to local import if run from different working directory
    sys.path.append(os.path.abspath("PhishTrace_Backend"))
    from backend.services.url_validator import validate_and_normalize_url

DEFAULT_MAX_URL_LENGTH = 2048


@dataclass
class SourceRow:
    """Represents a row read from the source dataset."""
    source_row_index: int
    source_sample_id: str
    raw_url: str
    raw_label: str


@dataclass
class NormalizedRecord:
    """Represents a syntactically valid, normalized record."""
    source_row_index: int
    source_sample_id: str
    normalized_url: str
    hostname: str
    mapped_label: str
    raw_url: str


@dataclass
class CleaningAccounting:
    """Strict mutually exclusive row accounting."""
    input_rows: int = 0
    row_level_rejected_rows: int = 0
    rows_in_conflicting_groups: int = 0
    duplicate_rows_removed: int = 0
    retained_output_rows: int = 0

    retained_phishing_count: int = 0
    retained_legitimate_count: int = 0

    # Categorized rejection reasons
    rejection_reasons: Counter = field(default_factory=Counter)
    conflicting_groups_count: int = 0

    def verify_integrity(self) -> bool:
        """Verifies that accounting partitions the input rows completely."""
        accounted = (
            self.row_level_rejected_rows
            + self.rows_in_conflicting_groups
            + self.duplicate_rows_removed
            + self.retained_output_rows
        )
        return accounted == self.input_rows


def compute_sha256(filepath: Path, chunk_size: int = 65536) -> str:
    """Computes SHA-256 digest of a file in streaming chunks."""
    hasher = hashlib.sha256()
    with open(filepath, "rb") as f:
        while chunk := f.read(chunk_size):
            hasher.update(chunk)
    return hasher.hexdigest()


def conservative_normalize_url(raw_url: str, max_length: int = DEFAULT_MAX_URL_LENGTH) -> Tuple[Optional[str], Optional[str], Optional[str]]:
    """
    Applies conservative normalization using backend URL validator.
    Returns (normalized_url, hostname, rejection_reason).

    Rules:
    - Scheme lowercased.
    - IPv6 addresses preserve square bracket notation in netloc ([...]).
    - Hostnames normalized to ASCII IDNA form (punycode) consistently.
    - Explicit ports preserved (including port 0, distinguishing None from 0).
    - Path, query (including parameter order), and fragment preserved.
    """
    if not raw_url or not raw_url.strip():
        return None, None, "empty_url"

    raw_cleaned = raw_url.strip()
    if len(raw_cleaned) > max_length:
        return None, None, f"raw_url_exceeds_max_length_{max_length}"

    try:
        validated = validate_and_normalize_url(raw_cleaned, max_length=max_length)
    except ValueError as exc:
        return None, None, f"validator_rejected_{exc}"
    except Exception as exc:
        return None, None, f"validator_exception_{type(exc).__name__}"

    try:
        parts = urlsplit(validated)
    except Exception as exc:
        return None, None, f"urlsplit_exception_{type(exc).__name__}"

    if not parts.hostname:
        return None, None, "missing_hostname"

    raw_host = parts.hostname.rstrip(".") if parts.hostname else ""
    if ":" in raw_host:
        # IPv6 literal: lowercase hex, preserve square brackets in netloc, do not apply IDNA
        hostname_normalized = raw_host.lower()
        host_repr = f"[{hostname_normalized}]"
    else:
        # DNS hostname or IPv4 literal: normalize to ASCII IDNA form (punycode)
        try:
            hostname_normalized = raw_host.encode("idna").decode("ascii").lower()
        except (UnicodeError, IndexError):
            hostname_normalized = raw_host.lower()
        host_repr = hostname_normalized

    # Preserve explicit ports (distinguish None from actual value, including port 0)
    if parts.port is not None:
        netloc_normalized = f"{host_repr}:{parts.port}"
    else:
        netloc_normalized = host_repr

    # Reconstruct URL preserving path, query (order intact), and fragment
    normalized_url = urlunsplit((parts.scheme.lower(), netloc_normalized, parts.path, parts.query, parts.fragment))

    if len(normalized_url) > max_length:
        return None, None, f"normalized_url_exceeds_max_length_{max_length}"

    return normalized_url, hostname_normalized, None


def map_source_label(raw_label: str) -> Tuple[Optional[str], Optional[str]]:
    """
    Maps PhiUSIIL labels:
    '0' -> 'phishing'
    '1' -> 'legitimate'
    Returns (mapped_label, rejection_reason).
    """
    if raw_label is None:
        return None, "missing_label"
    cleaned = str(raw_label).strip()
    if cleaned == "0":
        return "phishing", None
    elif cleaned == "1":
        return "legitimate", None
    elif not cleaned:
        return None, "empty_label"
    else:
        return None, f"invalid_label_value_{cleaned}"


def process_dataset(
    source_csv_path: Path,
    output_dir: Path,
    source_dataset_name: str = "uci_phiusiil_2024",
    max_rows: Optional[int] = None,
) -> Tuple[CleaningAccounting, Path, Path]:
    """
    Executes the complete cleaning pipeline on the input CSV.
    Writes evaluation_corpus.csv and manifest.json to output_dir.
    Returns (accounting, corpus_path, manifest_path).
    """
    if not source_csv_path.is_file():
        raise FileNotFoundError(f"Source CSV not found: {source_csv_path}")

    source_sha256 = compute_sha256(source_csv_path)

    accounting = CleaningAccounting()

    # Step A: Stream and parse input rows
    valid_records: List[NormalizedRecord] = []

    with open(source_csv_path, "r", encoding="utf-8-sig", errors="replace") as f:
        reader = csv.reader(f)
        try:
            headers = next(reader)
        except StopIteration:
            raise ValueError(f"Input file is empty: {source_csv_path}")

        headers_clean = [h.strip() for h in headers]

        # Header detection
        header_map = {h.lower(): idx for idx, h in enumerate(headers_clean)}

        if "url" not in header_map:
            raise ValueError(f"Required URL column not found in headers: {headers_clean}")
        url_idx = header_map["url"]

        if "label" not in header_map:
            raise ValueError(f"Required label column not found in headers: {headers_clean}")
        label_idx = header_map["label"]

        sample_id_idx = header_map.get("filename", None)

        for row_idx, row in enumerate(reader, start=2):
            if max_rows and accounting.input_rows >= max_rows:
                break

            accounting.input_rows += 1

            if len(row) <= max(url_idx, label_idx):
                accounting.row_level_rejected_rows += 1
                accounting.rejection_reasons["truncated_row"] += 1
                continue

            raw_url = row[url_idx].strip()
            raw_label = row[label_idx].strip()
            source_sample_id = row[sample_id_idx].strip() if sample_id_idx is not None and len(row) > sample_id_idx else f"row_{row_idx}"

            # Validate and map label
            mapped_label, label_err = map_source_label(raw_label)
            if label_err:
                accounting.row_level_rejected_rows += 1
                accounting.rejection_reasons[label_err] += 1
                continue

            # Validate and normalize URL
            normalized_url, hostname, url_err = conservative_normalize_url(raw_url)
            if url_err:
                accounting.row_level_rejected_rows += 1
                accounting.rejection_reasons[url_err] += 1
                continue

            valid_records.append(
                NormalizedRecord(
                    source_row_index=row_idx,
                    source_sample_id=source_sample_id,
                    normalized_url=normalized_url,
                    hostname=hostname,
                    mapped_label=mapped_label,
                    raw_url=raw_url,
                )
            )

    # Step B: Group valid records by normalized URL
    url_groups: Dict[str, List[NormalizedRecord]] = defaultdict(list)
    for rec in valid_records:
        url_groups[rec.normalized_url].append(rec)

    retained_records: List[NormalizedRecord] = []

    # Sort normalized URLs for deterministic ordering
    sorted_normalized_urls = sorted(url_groups.keys())

    for norm_url in sorted_normalized_urls:
        group = url_groups[norm_url]
        labels_in_group = {r.mapped_label for r in group}

        if len(labels_in_group) > 1:
            # Conflicting label group: exclude every row in the group
            accounting.rows_in_conflicting_groups += len(group)
            accounting.conflicting_groups_count += 1
        else:
            # Consistent label: retain one row deterministically (earliest source row)
            sorted_group = sorted(group, key=lambda r: r.source_row_index)
            retained = sorted_group[0]
            retained_records.append(retained)

            # Redundant duplicates
            duplicates_removed = len(group) - 1
            accounting.duplicate_rows_removed += duplicates_removed

    accounting.retained_output_rows = len(retained_records)
    accounting.retained_phishing_count = sum(1 for r in retained_records if r.mapped_label == "phishing")
    accounting.retained_legitimate_count = sum(1 for r in retained_records if r.mapped_label == "legitimate")

    # Verify accounting integrity
    if not accounting.verify_integrity():
        raise RuntimeError(
            f"Row accounting integrity violation! Input: {accounting.input_rows}, "
            f"Accounted: {accounting.row_level_rejected_rows + accounting.rows_in_conflicting_groups + accounting.duplicate_rows_removed + accounting.retained_output_rows}"
        )

    # Sort final retained records deterministically by source_row_index
    retained_records.sort(key=lambda r: r.source_row_index)

    # Step C: Write evaluation_corpus.csv
    output_dir.mkdir(parents=True, exist_ok=True)
    corpus_csv_path = output_dir / "evaluation_corpus.csv"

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

    with open(corpus_csv_path, "w", encoding="utf-8", newline="\n") as f:
        writer = csv.DictWriter(f, fieldnames=fieldnames, lineterminator="\n")
        writer.writeheader()

        for rec in retained_records:
            # Generate deterministic sample_id (SHA-256 digest prefix of dataset + sample_id + normalized_url)
            hasher = hashlib.sha256()
            hasher.update(f"{source_dataset_name}:{rec.source_sample_id}:{rec.normalized_url}".encode("utf-8"))
            sample_id = hasher.hexdigest()[:32]

            writer.writerow({
                "sample_id": sample_id,
                "url": rec.normalized_url,
                "hostname": rec.hostname,
                "ground_truth_label": rec.mapped_label,
                "source_dataset": source_dataset_name,
                "source_sample_id": rec.source_sample_id,
                "collection_date_utc": "",  # Unobtained per-row; documented at corpus level
                "verification_method": "source_dataset_label_not_independently_reverified",
                "split_category": "unsplit_candidate",
                "notes": f"source_row_{rec.source_row_index}",
            })

    output_sha256 = compute_sha256(corpus_csv_path)

    # Step D: Write manifest.json
    manifest_data = {
        "$schema": "http://json-schema.org/draft-07/schema#",
        "manifest_schema_version": "1.0",
        "dataset_name": "phiusiil_evaluation_candidate",
        "dataset_version": "2026-10-phiusiil-eval-candidate-v1",
        "source_name": "UCI Machine Learning Repository — PhiUSIIL Phishing URL (Website)",
        "source_url": "https://archive.ics.uci.edu/dataset/967/phiusil-phishing-url-dataset",
        "source_file": source_csv_path.name,
        "source_sha256": source_sha256,
        "license_or_reuse_status": "CC BY 4.0 (Creative Commons Attribution 4.0 International)",
        "retrieval_date": "2026-10-18",
        "cleaning_pipeline_version": "1.0",
        "normalization_version": "1.0",
        "record_count": accounting.retained_output_rows,
        "file_checksum": output_sha256,
        "checksum_algorithm": "sha256",
        "schema_version": "1.0",
        "label_mapping": {
            "0": "phishing",
            "1": "legitimate"
        },
        "split_status": "unsplit_candidate",
        "row_accounting": {
            "input_rows": accounting.input_rows,
            "row_level_rejected_rows": accounting.row_level_rejected_rows,
            "rows_in_conflicting_groups": accounting.rows_in_conflicting_groups,
            "conflicting_groups_count": accounting.conflicting_groups_count,
            "duplicate_rows_removed": accounting.duplicate_rows_removed,
            "retained_output_rows": accounting.retained_output_rows,
            "retained_phishing_count": accounting.retained_phishing_count,
            "retained_legitimate_count": accounting.retained_legitimate_count,
            "rejection_reasons_breakdown": dict(accounting.rejection_reasons),
        },
        "known_limitations": [
            "Dataset URLs were collected in 2022-2023; source labels have not been independently reverified today.",
            "Per-row collection timestamps were not provided by the source dataset and have not been fabricated.",
            "Webpage-level features (HTML, DOM, JavaScript) were excluded to focus strictly on lexical URL evaluation.",
            "Candidate corpus is unsplit pending domain-grouping and train/test evaluation strategy.",
            "Strictly isolated from C++ engine detection lookup tables (known_phishing and known_benign)."
        ]
    }

    manifest_json_path = output_dir / "manifest.json"
    with open(manifest_json_path, "w", encoding="utf-8") as f:
        json.dump(manifest_data, f, indent=2)

    return accounting, corpus_csv_path, manifest_json_path


def main():
    parser = argparse.ArgumentParser(description="Prepare PhishTrace evaluation corpus from source dataset.")
    parser.add_argument("source_csv", type=Path, help="Path to raw source CSV file.")
    parser.add_argument("--output-dir", type=Path, default=Path("data/processed/phiusiil_candidate"), help="Target output directory.")
    parser.add_argument("--dataset-name", type=str, default="uci_phiusiil_2024", help="Dataset name identifier.")
    parser.add_argument("--max-rows", type=int, default=None, help="Optional max rows limit for testing.")

    args = parser.parse_args()

    print(f"[+] Starting cleaning pipeline on: {args.source_csv}")
    accounting, corpus_path, manifest_path = process_dataset(
        args.source_csv,
        args.output_dir,
        source_dataset_name=args.dataset_name,
        max_rows=args.max_rows,
    )

    print("\n[✓] Cleaning Completed Successfully!")
    print(f"    - Input Rows: {accounting.input_rows:,}")
    print(f"    - Row-level Rejected: {accounting.row_level_rejected_rows:,}")
    print(f"    - Rows in Conflicting Groups: {accounting.rows_in_conflicting_groups:,}")
    print(f"    - Duplicate Rows Removed: {accounting.duplicate_rows_removed:,}")
    print(f"    - Retained Output Rows: {accounting.retained_output_rows:,}")
    print(f"      * Phishing: {accounting.retained_phishing_count:,}")
    print(f"      * Legitimate: {accounting.retained_legitimate_count:,}")
    print(f"    - Corpus CSV: {corpus_path}")
    print(f"    - Manifest JSON: {manifest_path}")


if __name__ == "__main__":
    main()
