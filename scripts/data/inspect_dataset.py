#!/usr/bin/env python3
"""
PhishTrace — Dataset Quality Profiling & Inspection Tool
Member 3 (Dataset Engineering & Quality Assurance)

This script inspects a tabular dataset CSV file using the Python standard library.
It strictly performs offline lexical and structural analysis without executing files,
visiting URLs, or making DNS/HTTP network requests.

Metrics Reported:
- File metadata & SHA-256 checksum
- Exact headers and total row count
- Target label identification and class distribution
- Missing/empty URL or label values
- Duplicate URL analysis
- Conflicting label detection (same URL labeled both legitimate and phishing)
- Basic URL syntax validity (scheme, host, structural validity)
"""

import argparse
import csv
import hashlib
import json
import os
import re
import sys
from collections import Counter, defaultdict
from pathlib import Path
from urllib.parse import urlsplit


def compute_sha256(filepath: Path, chunk_size: int = 65536) -> str:
    """Computes SHA-256 checksum of a file in streaming chunks."""
    hasher = hashlib.sha256()
    with open(filepath, "rb") as f:
        while chunk := f.read(chunk_size):
            hasher.update(chunk)
    return hasher.hexdigest()


def find_column_by_candidates(headers: list, candidates: list) -> str:
    """Finds first matching column name ignoring case and whitespace."""
    header_map = {h.strip().lower(): h for h in headers}
    for cand in candidates:
        if cand.lower() in header_map:
            return header_map[cand.lower()]
    return ""


def validate_url_syntax(url_str: str) -> tuple:
    """
    Validates URL syntax without network access.
    Returns (is_valid: bool, failure_reason: str or None).
    """
    if not url_str or not url_str.strip():
        return False, "empty_or_whitespace"

    cleaned = url_str.strip()
    if len(cleaned) > 2048:
        return False, "exceeds_max_url_length_2048"

    # Must contain no whitespace or unescaped control chars
    if re.search(r"\s", cleaned):
        return False, "contains_whitespace"

    try:
        parts = urlsplit(cleaned)
    except Exception as exc:
        return False, f"parse_exception_{type(exc).__name__}"

    if not parts.scheme:
        # Check if it has a valid host without scheme
        return False, "missing_scheme"

    if parts.scheme.lower() not in ("http", "https"):
        return False, f"unsupported_scheme_{parts.scheme.lower()}"

    if not parts.netloc:
        return False, "missing_netloc_or_host"

    # Extract hostname part from netloc (strip credentials and port)
    hostname = parts.netloc.split("@")[-1].split(":")[0].strip()
    if not hostname:
        return False, "empty_hostname"

    # Hostname syntax checks: valid characters
    if not re.match(r"^[a-zA-Z0-9.-]+$", hostname):
        return False, "invalid_hostname_characters"

    if ".." in hostname or hostname.startswith(".") or hostname.endswith("."):
        return False, "invalid_hostname_dots"

    return True, None


def profile_dataset(
    filepath: Path,
    url_col_override: str = None,
    label_col_override: str = None,
    max_rows: int = None,
) -> dict:
    """Profiles a dataset CSV file and returns comprehensive metrics."""
    if not filepath.is_file():
        raise FileNotFoundError(f"Source file not found: {filepath}")

    file_size_bytes = filepath.stat().st_size
    sha256_checksum = compute_sha256(filepath)

    with open(filepath, "r", encoding="utf-8-sig", errors="replace") as f:
        reader = csv.reader(f)
        try:
            headers = next(reader)
        except StopIteration:
            raise ValueError(f"File is empty: {filepath}")

    headers_stripped = [h.strip() for h in headers]
    if not headers_stripped:
        raise ValueError(f"CSV header row is empty: {filepath}")

    # Identify URL column (optional)
    url_col = None
    if url_col_override:
        if url_col_override not in headers_stripped:
            raise ValueError(f"Specified URL column {url_col_override!r} not found in headers: {headers_stripped}")
        url_col = url_col_override
    else:
        found_url = find_column_by_candidates(
            headers_stripped,
            ["URL", "url", "Url", "url_string", "indicator_value", "reference_domain", "hostname", "domain", "canonical_domain", "token"]
        )
        url_col = found_url if found_url else None

    url_idx = headers_stripped.index(url_col) if url_col else None

    # Identify Label column (optional)
    label_col = None
    if label_col_override:
        if label_col_override not in headers_stripped:
            raise ValueError(f"Specified Label column {label_col_override!r} not found in headers: {headers_stripped}")
        label_col = label_col_override
    else:
        found_label = find_column_by_candidates(
            headers_stripped,
            ["label", "Label", "class", "Class", "target", "result", "status", "dataset_category", "expected_hash_category", "category"]
        )
        label_col = found_label if found_label else None

    label_idx = headers_stripped.index(label_col) if label_col else None

    # Streaming evaluation
    total_rows = 0
    empty_url_rows = 0
    empty_label_rows = 0
    malformed_csv_rows = 0

    label_counter = Counter()
    url_occurrences = Counter()
    url_to_labels = defaultdict(set)
    syntax_failure_counter = Counter()
    valid_syntax_count = 0

    url_lengths = []

    # Determine minimum required columns for row length sanity check
    active_indices = [idx for idx in (url_idx, label_idx) if idx is not None]
    min_required_len = (max(active_indices) + 1) if active_indices else 1

    with open(filepath, "r", encoding="utf-8-sig", errors="replace") as f:
        reader = csv.reader(f)
        _ = next(reader)  # skip header

        for row_num, row in enumerate(reader, start=2):
            if max_rows and total_rows >= max_rows:
                break

            total_rows += 1

            if len(row) < min_required_len:
                malformed_csv_rows += 1
                continue

            raw_url = row[url_idx].strip() if url_idx is not None else None
            raw_label = row[label_idx].strip() if label_idx is not None else None

            if url_idx is not None:
                if not raw_url:
                    empty_url_rows += 1
                url_occurrences[raw_url] += 1
                if raw_url:
                    url_lengths.append(len(raw_url))
                    is_valid, fail_reason = validate_url_syntax(raw_url)
                    if is_valid:
                        valid_syntax_count += 1
                    else:
                        syntax_failure_counter[fail_reason] += 1

            if label_idx is not None:
                if not raw_label:
                    empty_label_rows += 1
                label_counter[raw_label] += 1
                if url_idx is not None and raw_url:
                    url_to_labels[raw_url].add(raw_label)

    # Analysis of duplicates and conflicts
    unique_urls = len(url_occurrences) if url_idx is not None else 0
    duplicate_urls_count = sum(1 for count in url_occurrences.values() if count > 1) if url_idx is not None else 0
    redundant_duplicate_rows = sum(count - 1 for count in url_occurrences.values() if count > 1) if url_idx is not None else 0

    conflicting_urls = (
        {u: list(labels) for u, labels in url_to_labels.items() if len(labels) > 1}
        if (url_idx is not None and label_idx is not None)
        else {}
    )
    conflicting_urls_count = len(conflicting_urls)

    len_min = min(url_lengths) if url_lengths else 0
    len_max = max(url_lengths) if url_lengths else 0
    len_avg = round(sum(url_lengths) / len(url_lengths), 2) if url_lengths else 0.0

    return {
        "file_info": {
            "filename": filepath.name,
            "filepath": str(filepath.resolve()),
            "size_bytes": file_size_bytes,
            "size_mb": round(file_size_bytes / (1024 * 1024), 2),
            "sha256": sha256_checksum,
        },
        "schema_info": {
            "total_columns": len(headers_stripped),
            "headers": headers_stripped,
            "url_column": url_col,
            "label_column": label_col,
            "has_url_column": url_col is not None,
            "has_label_column": label_col is not None,
        },
        "row_counts": {
            "total_rows_parsed": total_rows,
            "malformed_csv_rows": malformed_csv_rows,
            "empty_url_rows": empty_url_rows,
            "empty_label_rows": empty_label_rows,
        },
        "labels": {
            "frequencies": dict(label_counter),
            "distinct_labels": list(label_counter.keys()),
            "status": "labeled" if label_col else "unlabeled_dataset",
        },
        "cardinality_and_duplicates": {
            "unique_urls": unique_urls,
            "duplicate_urls_present": duplicate_urls_count,
            "redundant_row_instances": redundant_duplicate_rows,
            "conflicting_label_urls_count": conflicting_urls_count,
            "sample_conflicting_urls": dict(list(conflicting_urls.items())[:5]),
        },
        "syntax_validation": {
            "valid_syntax_count": valid_syntax_count,
            "syntax_failure_count": sum(syntax_failure_counter.values()),
            "syntax_failure_reasons": dict(syntax_failure_counter),
        },
        "length_statistics": {
            "min_length": len_min,
            "max_length": len_max,
            "avg_length": len_avg,
        },
    }


def format_markdown_report(profile: dict, inspection_date: str) -> str:
    """Formats profile dictionary into a clean markdown report."""
    fi = profile["file_info"]
    si = profile["schema_info"]
    rc = profile["row_counts"]
    lbl = profile["labels"]
    cd = profile["cardinality_and_duplicates"]
    sv = profile["syntax_validation"]
    ls = profile["length_statistics"]

    url_display = si['url_column'] if si['has_url_column'] else "(None — No URL column detected)"
    label_display = si['label_column'] if si['has_label_column'] else "(None — Unlabeled dataset)"

    report_lines = [
        f"# PhishTrace — Dataset Quality Profile: {fi['filename']}",
        "",
        f"**Date Inspected (UTC):** {inspection_date}  ",
        f"**Auditor Role:** Member 3 (Dataset Engineering & Quality Assurance)  ",
        f"**Source File Path:** `{fi['filepath']}`  ",
        f"**Source SHA-256 Checksum:** `{fi['sha256']}`  ",
        f"**File Size:** {fi['size_mb']} MB ({fi['size_bytes']:,} bytes)  ",
        "",
        "---",
        "",
        "## 1. Executive Summary & Quality Scorecard",
        "",
        "| Metric | Result | Description / Impact |",
        "| :--- | :--- | :--- |",
        f"| **Total Rows Parsed** | `{rc['total_rows_parsed']:,}` | Full row scan of the uncompressed CSV |",
        f"| **Total Columns** | `{si['total_columns']}` | Total feature columns in header |",
        f"| **Identified URL Field** | `{url_display}` | Target field evaluated for lexical features |",
        f"| **Identified Label Field** | `{label_display}` | Binary classification ground truth |",
        f"| **Empty / Missing URLs** | `{rc['empty_url_rows']:,}` | Records lacking any URL string |",
        f"| **Empty / Missing Labels** | `{rc['empty_label_rows']:,}` | Records lacking ground-truth class |",
        f"| **Unique URL Strings** | `{cd['unique_urls']:,}` | Distinct URL cardinality |",
        f"| **Duplicate URL Records** | `{cd['duplicate_urls_present']:,}` | URLs occurring more than once |",
        f"| **Conflicting-Label URLs** | `{cd['conflicting_label_urls_count']:,}` | URLs labeled as BOTH legitimate and phishing |",
        f"| **Syntactically Valid URLs** | `{sv['valid_syntax_count']:,}` | Valid HTTP/HTTPS scheme and network host |",
        f"| **Syntax Failures** | `{sv['syntax_failure_count']:,}` | Malformed or non-canonical URLs |",
        "",
        "---",
        "",
        "## 2. Label Distribution Analysis",
        "",
    ]

    total_parsed = rc["total_rows_parsed"]
    if si["has_label_column"] and lbl["frequencies"]:
        report_lines.extend([
            "| Raw Label Value | Record Count | Percentage | Published Mapping |",
            "| :---: | :---: | :---: | :--- |",
        ])
        for raw_label, count in lbl["frequencies"].items():
            pct = round((count / total_parsed) * 100, 2) if total_parsed else 0.0
            mapping_desc = (
                "Legitimate (Benign)"
                if str(raw_label) == "1"
                else ("Phishing (Malicious)" if str(raw_label) == "0" else "Categorical / Enum Value")
            )
            report_lines.append(f"| `{raw_label}` | {count:,} | {pct}% | {mapping_desc} |")
    else:
        report_lines.append("No classification label column detected. Label distribution analysis skipped for this dataset.")

    report_lines.extend([
        "",
        "---",
        "",
        "## 3. Data Integrity & Cardinality Findings",
        "",
        "### Deduplication & Multi-Instance Rows",
    ])

    if si["has_url_column"]:
        report_lines.extend([
            f"- **Unique URLs**: `{cd['unique_urls']:,}` distinct URL entries out of `{total_parsed:,}` rows.",
            f"- **Duplicate URLs**: `{cd['duplicate_urls_present']:,}` URLs appear across multiple rows.",
            f"- **Redundant Row Overhead**: `{cd['redundant_row_instances']:,}` redundant duplicate row instances exist that must be pruned during canonical deduplication.",
            "",
            "### Conflicting Labels",
            f"- **Conflicting URLs Count**: `{cd['conflicting_label_urls_count']:,}`",
        ])
        if cd["conflicting_label_urls_count"] > 0:
            report_lines.append("- **Sample Conflicting URLs & Mapped Labels**:")
            for url, labels in cd["sample_conflicting_urls"].items():
                report_lines.append(f"  - `{url}` $\\rightarrow$ labels `{labels}`")
            report_lines.append("> **Quality Mandate**: Conflicting-label entries are toxic to evaluation integrity and must be discarded from the benchmark corpus.")
        elif si["has_label_column"]:
            report_lines.append("- Zero conflicting-label URLs detected.")
        else:
            report_lines.append("- Conflicting label analysis skipped (unlabeled dataset).")
    else:
        report_lines.append("- URL cardinality and duplicate checks skipped (no URL column detected).")

    report_lines.extend([
        "",
        "---",
        "",
        "## 4. URL Syntax & Lexical Distribution",
        "",
    ])

    if si["has_url_column"]:
        report_lines.extend([
            f"- **Valid Canonical Syntax**: `{sv['valid_syntax_count']:,}` ({round((sv['valid_syntax_count']/total_parsed)*100, 2) if total_parsed else 0}%)",
            f"- **Syntax Failures**: `{sv['syntax_failure_count']:,}` ({round((sv['syntax_failure_count']/total_parsed)*100, 2) if total_parsed else 0}%)",
            "",
            "| Failure Reason | Occurrences | Impact on Lexical Engine |",
            "| :--- | :---: | :--- |",
        ])
        if sv["syntax_failure_reasons"]:
            for reason, cnt in sv["syntax_failure_reasons"].items():
                report_lines.append(f"| `{reason}` | {cnt:,} | Requires canonical prefix normalization or exclusion |")
        else:
            report_lines.append("| None | 0 | All URLs conform to basic URI syntax |")

        report_lines.extend([
            "",
            "### URL String Length Statistics",
            f"- **Shortest URL**: `{ls['min_length']}` characters",
            f"- **Longest URL**: `{ls['max_length']}` characters",
            f"- **Mean Length**: `{ls['avg_length']}` characters",
        ])
    else:
        report_lines.append("- URL syntax and length analysis skipped (no URL column detected).")

    report_lines.extend([
        "",
        "---",
        "",
        "## 5. CSV Schema Headers in Source File",
        "",
        f"The source file contains **{si['total_columns']} columns**:",
        "```text",
        ", ".join(si["headers"]),
        "```",
    ])

    return "\n".join(report_lines) + "\n"


def main():
    parser = argparse.ArgumentParser(description="Profile a dataset CSV file for PhishTrace.")
    parser.add_argument("csv_path", type=Path, help="Path to the dataset CSV file.")
    parser.add_argument("--url-col", type=str, default=None, help="Explicit URL column name.")
    parser.add_argument("--label-col", type=str, default=None, help="Explicit Label column name.")
    parser.add_argument("--max-rows", type=int, default=None, help="Limit rows for testing.")
    parser.add_argument("--json-out", type=Path, default=None, help="Export JSON metrics.")
    parser.add_argument("--markdown-out", type=Path, default=None, help="Export Markdown report.")
    parser.add_argument("--date", type=str, default="2026-10-18", help="Audit date.")

    args = parser.parse_args()

    print(f"[+] Profiling dataset: {args.csv_path}")
    try:
        profile = profile_dataset(
            args.csv_path,
            url_col_override=args.url_col,
            label_col_override=args.label_col,
            max_rows=args.max_rows,
        )
    except (FileNotFoundError, ValueError) as err:
        print(f"[!] Error inspecting dataset: {err}", file=sys.stderr)
        sys.exit(1)

    fi = profile["file_info"]
    si = profile["schema_info"]
    rc = profile["row_counts"]
    lbl = profile["labels"]
    cd = profile["cardinality_and_duplicates"]

    print(f"[✓] Inspected {rc['total_rows_parsed']:,} rows across {si['total_columns']} columns.")
    print(f"[✓] SHA-256: {fi['sha256']}")
    if si["has_label_column"]:
        print(f"[✓] Labels: {lbl['frequencies']}")
    else:
        print("[✓] Labels: Skipped (unlabeled dataset)")

    if si["has_url_column"]:
        print(f"[✓] Unique URLs: {cd['unique_urls']:,} | Duplicates: {cd['duplicate_urls_present']:,}")
        print(f"[✓] Conflicting Labels: {cd['conflicting_label_urls_count']:,}")
    else:
        print("[✓] URL Analysis: Skipped (no URL column detected)")

    if args.json_out:
        with open(args.json_out, "w", encoding="utf-8") as f:
            json.dump(profile, f, indent=2)
        print(f"[✓] JSON profile exported to: {args.json_out}")

    if args.markdown_out:
        report_md = format_markdown_report(profile, args.date)
        with open(args.markdown_out, "w", encoding="utf-8") as f:
            f.write(report_md)
        print(f"[✓] Markdown profile report exported to: {args.markdown_out}")


if __name__ == "__main__":
    main()
