#!/usr/bin/env python3
"""
PhishTrace — Synthetic Test Fixtures Validation Pipeline
Member 3 (Dataset Engineering & Quality Assurance)

Validates synthetic fixtures under data/synthetic/:
1. Required CSV headers and strict column schemas.
2. Unique fixture IDs and absence of conflicting expected outcomes.
3. Strict enforcement of RFC 2606 / RFC 6761 reserved testing namespaces (.test, .invalid, .example, localhost).
4. Referential consistency between detector cases and brand reference domains.
5. Semantic consistency between detector cases and hash indicators (matches & non-matches).
6. Semantic consistency between detector cases and Trie token vocabulary.
7. Accurate restricted Damerau–Levenshtein (OSA) string distance calculations.
8. Allowed category enums for Trie vocabulary and Hash Table expectations.
9. Deterministic SHA-256 cryptographic digests for all synthetic assets.
"""

from __future__ import annotations

import argparse
import csv
import hashlib
import json
import re
import sys
from dataclasses import dataclass, field
from pathlib import Path
from typing import Dict, List, Optional, Set, Tuple
from urllib.parse import urlparse

RESERVED_TLDS: Set[str] = {".test", ".invalid", ".example", ".localhost"}
ALLOWED_TRIE_CATEGORIES: Set[str] = {
    "brand_name",
    "credential_action",
    "urgency_keyword",
    "security_token",
    "generic",
}
ALLOWED_HASH_CATEGORIES: Set[str] = {"known_phishing", "known_benign", "none", ""}
ALLOWED_HASH_TYPES: Set[str] = {"url_exact", "domain_exact", "none", ""}
FORBIDDEN_POLICY_VERDICTS: Set[str] = {
    "flagged_suspicious",
    "clean_allowlist",
    "authentic_brand",
}

EXPECTED_HASH_INDICATORS_HEADERS = [
    "indicator_id",
    "indicator_type",
    "indicator_value",
    "dataset_category",
    "notes",
]

EXPECTED_REFERENCE_DOMAINS_HEADERS = [
    "domain_id",
    "reference_domain",
    "brand_name",
    "registrable_label",
    "sector",
    "notes",
]

EXPECTED_TRIE_VOCABULARY_HEADERS = [
    "token_id",
    "token",
    "category",
    "description",
    "notes",
]

EXPECTED_DETECTOR_CASES_HEADERS = [
    "case_id",
    "url",
    "hostname",
    "path",
    "query",
    "expected_input_valid",
    "expected_hash_matched",
    "expected_hash_category",
    "expected_hash_type",
    "expected_is_typosquat",
    "expected_closest_candidate",
    "expected_edit_distance",
    "expected_trie_categories",
    "test_purpose",
    "notes",
]


@dataclass
class ValidationResult:
    """Encapsulates the outcome of synthetic dataset validation."""
    is_valid: bool = True
    errors: List[str] = field(default_factory=list)
    warnings: List[str] = field(default_factory=list)
    file_checksums: Dict[str, str] = field(default_factory=dict)
    counts: Dict[str, int] = field(default_factory=dict)

    def add_error(self, message: str) -> None:
        self.is_valid = False
        self.errors.append(message)

    def add_warning(self, message: str) -> None:
        self.warnings.append(message)


def compute_sha256(filepath: Path, chunk_size: int = 65536) -> str:
    """Computes SHA-256 digest of a file in streaming chunks."""
    hasher = hashlib.sha256()
    with open(filepath, "rb") as f:
        while chunk := f.read(chunk_size):
            hasher.update(chunk)
    return hasher.hexdigest()


def is_reserved_host(hostname: str) -> bool:
    """Verifies that a hostname belongs to an RFC 2606 / RFC 6761 reserved namespace."""
    clean = hostname.strip().lower()
    if clean == "localhost" or clean == "127.0.0.1" or clean == "::1":
        return True
    return any(clean.endswith(tld) for tld in RESERVED_TLDS)


def extract_registrable_label(hostname: str) -> str:
    """Extracts the registrable domain label immediately preceding the reserved TLD."""
    clean = hostname.strip().lower()
    for tld in RESERVED_TLDS:
        if clean.endswith(tld):
            remainder = clean[:-len(tld)]
            parts = remainder.split(".")
            return parts[-1] if parts else clean
    # Fallback if no dot
    return clean.split(".")[0]


def damerau_levenshtein_distance(s1: str, s2: str) -> int:
    """
    Computes restricted Damerau-Levenshtein distance (Optimal String Alignment / OSA).
    Supports insertion, deletion, substitution, and adjacent transposition.
    """
    d = [[0] * (len(s2) + 1) for _ in range(len(s1) + 1)]
    for i in range(len(s1) + 1):
        d[i][0] = i
    for j in range(len(s2) + 1):
        d[0][j] = j

    for i in range(1, len(s1) + 1):
        for j in range(1, len(s2) + 1):
            cost = 0 if s1[i - 1] == s2[j - 1] else 1
            d[i][j] = min(
                d[i - 1][j] + 1,       # deletion
                d[i][j - 1] + 1,       # insertion
                d[i - 1][j - 1] + cost  # substitution
            )
            # Adjacent transposition
            if i > 1 and j > 1 and s1[i - 1] == s2[j - 2] and s1[i - 2] == s2[j - 1]:
                d[i][j] = min(d[i][j], d[i - 2][j - 2] + 1)

    return d[len(s1)][len(s2)]


def extract_url_tokens(url: str, hostname: str, path: str, query: str) -> Set[str]:
    """
    Extracts lexical tokens across hostname, path, and query matching engine rules:
    Splits on standard delimiters: . - _ / ? = & @ and includes compound sub-components.
    """
    tokens: Set[str] = set()
    for component in (hostname, path, query):
        if not component:
            continue
        # Standard delimiters
        parts = re.split(r"[\.\-_/\?=&@]+", component)
        for p in parts:
            clean = p.strip().lower()
            if clean:
                tokens.add(clean)
        # Preserve compound sub-components (e.g. action-required, novacredit-portal)
        compound_parts = re.split(r"[/:\?=&@]+", component)
        for cp in compound_parts:
            for sub in cp.split("."):
                clean = sub.strip().lower()
                if clean:
                    tokens.add(clean)
    return tokens


def validate_hash_indicators(
    filepath: Path,
    result: ValidationResult,
) -> Tuple[Dict[str, Tuple[str, str]], Dict[str, Tuple[str, str]]]:
    """
    Validates data/synthetic/hash_indicators.csv and returns lookup dictionaries:
    (known_hash_urls, known_hash_domains) -> indicator_value -> (dataset_category, indicator_type)
    """
    known_urls: Dict[str, Tuple[str, str]] = {}
    known_domains: Dict[str, Tuple[str, str]] = {}

    if not filepath.exists():
        result.add_error(f"Missing required file: {filepath}")
        return known_urls, known_domains

    result.file_checksums[filepath.name] = compute_sha256(filepath)
    seen_ids: Set[str] = set()
    seen_values: Set[str] = set()
    row_count = 0

    with open(filepath, "r", encoding="utf-8") as f:
        reader = csv.reader(f)
        try:
            headers = next(reader)
        except StopIteration:
            result.add_error(f"{filepath.name} is empty")
            return known_urls, known_domains

        if headers != EXPECTED_HASH_INDICATORS_HEADERS:
            result.add_error(
                f"{filepath.name} header mismatch: expected {EXPECTED_HASH_INDICATORS_HEADERS}, got {headers}"
            )

        for line_num, row in enumerate(reader, start=2):
            if not row:
                continue
            row_count += 1
            if len(row) != len(EXPECTED_HASH_INDICATORS_HEADERS):
                result.add_error(
                    f"{filepath.name}:{line_num}: Column count mismatch (expected {len(EXPECTED_HASH_INDICATORS_HEADERS)}, got {len(row)})"
                )
                continue

            # Reject forbidden policy verdicts
            for cell in row:
                for forbidden in FORBIDDEN_POLICY_VERDICTS:
                    if forbidden in cell:
                        result.add_error(
                            f"{filepath.name}:{line_num}: Forbidden policy classification verdict '{forbidden}' found."
                        )

            r_dict = dict(zip(EXPECTED_HASH_INDICATORS_HEADERS, row))
            ind_id = r_dict["indicator_id"].strip()
            ind_type = r_dict["indicator_type"].strip()
            ind_val = r_dict["indicator_value"].strip()
            cat = r_dict["dataset_category"].strip()

            if not ind_id:
                result.add_error(f"{filepath.name}:{line_num}: Empty indicator_id")
            elif ind_id in seen_ids:
                result.add_error(f"{filepath.name}:{line_num}: Duplicate indicator_id '{ind_id}'")
            else:
                seen_ids.add(ind_id)

            if ind_type not in {"url_exact", "domain_exact"}:
                result.add_error(
                    f"{filepath.name}:{line_num}: Invalid indicator_type '{ind_type}' (allowed: url_exact, domain_exact)"
                )

            if cat not in {"known_phishing", "known_benign"}:
                result.add_error(
                    f"{filepath.name}:{line_num}: Invalid dataset_category '{cat}' (allowed: known_phishing, known_benign)"
                )

            if not ind_val:
                result.add_error(f"{filepath.name}:{line_num}: Empty indicator_value")
            elif ind_val in seen_values:
                result.add_error(f"{filepath.name}:{line_num}: Duplicate indicator_value '{ind_val}'")
            else:
                seen_values.add(ind_val)
                if ind_type == "domain_exact":
                    if not is_reserved_host(ind_val):
                        result.add_error(
                            f"{filepath.name}:{line_num}: Domain '{ind_val}' violates reserved testing namespace (.test, .invalid, .example)"
                        )
                    known_domains[ind_val.lower()] = (cat, ind_type)
                elif ind_type == "url_exact":
                    parsed = urlparse(ind_val)
                    if not parsed.hostname or not is_reserved_host(parsed.hostname):
                        result.add_error(
                            f"{filepath.name}:{line_num}: URL '{ind_val}' does not use a reserved testing host (.test, .invalid, .example)"
                        )
                    known_urls[ind_val] = (cat, ind_type)

    result.counts[filepath.name] = row_count
    return known_urls, known_domains


def validate_reference_domains(filepath: Path, result: ValidationResult) -> Set[str]:
    """Validates data/synthetic/reference_domains.csv and returns set of known brand names."""
    known_brands: Set[str] = set()
    if not filepath.exists():
        result.add_error(f"Missing required file: {filepath}")
        return known_brands

    result.file_checksums[filepath.name] = compute_sha256(filepath)
    seen_ids: Set[str] = set()
    seen_domains: Set[str] = set()
    row_count = 0

    with open(filepath, "r", encoding="utf-8") as f:
        reader = csv.reader(f)
        try:
            headers = next(reader)
        except StopIteration:
            result.add_error(f"{filepath.name} is empty")
            return known_brands

        if headers != EXPECTED_REFERENCE_DOMAINS_HEADERS:
            result.add_error(
                f"{filepath.name} header mismatch: expected {EXPECTED_REFERENCE_DOMAINS_HEADERS}, got {headers}"
            )

        for line_num, row in enumerate(reader, start=2):
            if not row:
                continue
            row_count += 1
            if len(row) != len(EXPECTED_REFERENCE_DOMAINS_HEADERS):
                result.add_error(
                    f"{filepath.name}:{line_num}: Column count mismatch (expected {len(EXPECTED_REFERENCE_DOMAINS_HEADERS)}, got {len(row)})"
                )
                continue

            r_dict = dict(zip(EXPECTED_REFERENCE_DOMAINS_HEADERS, row))
            dom_id = r_dict["domain_id"].strip()
            ref_dom = r_dict["reference_domain"].strip().lower()
            brand = r_dict["brand_name"].strip().lower()
            reg_label = r_dict["registrable_label"].strip().lower()

            if not dom_id:
                result.add_error(f"{filepath.name}:{line_num}: Empty domain_id")
            elif dom_id in seen_ids:
                result.add_error(f"{filepath.name}:{line_num}: Duplicate domain_id '{dom_id}'")
            else:
                seen_ids.add(dom_id)

            if not ref_dom:
                result.add_error(f"{filepath.name}:{line_num}: Empty reference_domain")
            elif ref_dom in seen_domains:
                result.add_error(f"{filepath.name}:{line_num}: Duplicate reference_domain '{ref_dom}'")
            else:
                seen_domains.add(ref_dom)

            if not is_reserved_host(ref_dom):
                result.add_error(
                    f"{filepath.name}:{line_num}: Domain '{ref_dom}' violates reserved testing namespace (.test, .invalid, .example)"
                )

            if not brand:
                result.add_error(f"{filepath.name}:{line_num}: Empty brand_name")
            else:
                known_brands.add(brand)

            if not reg_label:
                result.add_error(f"{filepath.name}:{line_num}: Empty registrable_label")

    result.counts[filepath.name] = row_count
    return known_brands


def validate_trie_vocabulary(
    filepath: Path,
    result: ValidationResult,
) -> Tuple[Set[str], Dict[str, str]]:
    """
    Validates data/synthetic/trie_vocabulary.csv and returns:
    (known_tokens, token_category_map)
    """
    known_tokens: Set[str] = set()
    token_category_map: Dict[str, str] = {}

    if not filepath.exists():
        result.add_error(f"Missing required file: {filepath}")
        return known_tokens, token_category_map

    result.file_checksums[filepath.name] = compute_sha256(filepath)
    seen_ids: Set[str] = set()
    row_count = 0

    with open(filepath, "r", encoding="utf-8") as f:
        reader = csv.reader(f)
        try:
            headers = next(reader)
        except StopIteration:
            result.add_error(f"{filepath.name} is empty")
            return known_tokens, token_category_map

        if headers != EXPECTED_TRIE_VOCABULARY_HEADERS:
            result.add_error(
                f"{filepath.name} header mismatch: expected {EXPECTED_TRIE_VOCABULARY_HEADERS}, got {headers}"
            )

        for line_num, row in enumerate(reader, start=2):
            if not row:
                continue
            row_count += 1
            if len(row) != len(EXPECTED_TRIE_VOCABULARY_HEADERS):
                result.add_error(
                    f"{filepath.name}:{line_num}: Column count mismatch (expected {len(EXPECTED_TRIE_VOCABULARY_HEADERS)}, got {len(row)})"
                )
                continue

            r_dict = dict(zip(EXPECTED_TRIE_VOCABULARY_HEADERS, row))
            tok_id = r_dict["token_id"].strip()
            token = r_dict["token"].strip().lower()
            cat = r_dict["category"].strip()

            if not tok_id:
                result.add_error(f"{filepath.name}:{line_num}: Empty token_id")
            elif tok_id in seen_ids:
                result.add_error(f"{filepath.name}:{line_num}: Duplicate token_id '{tok_id}'")
            else:
                seen_ids.add(tok_id)

            if not token:
                result.add_error(f"{filepath.name}:{line_num}: Empty token")
            elif token in known_tokens:
                result.add_error(f"{filepath.name}:{line_num}: Duplicate token '{token}'")
            else:
                known_tokens.add(token)
                token_category_map[token] = cat

            if cat not in ALLOWED_TRIE_CATEGORIES:
                result.add_error(
                    f"{filepath.name}:{line_num}: Invalid category '{cat}' (allowed: {ALLOWED_TRIE_CATEGORIES})"
                )

    result.counts[filepath.name] = row_count
    return known_tokens, token_category_map


def validate_detector_cases(
    filepath: Path,
    known_brands: Set[str],
    token_category_map: Dict[str, str],
    known_hash_urls: Dict[str, Tuple[str, str]],
    known_hash_domains: Dict[str, Tuple[str, str]],
    result: ValidationResult,
) -> None:
    """
    Validates data/synthetic/detector_cases.csv against engine constraints,
    referential integrity, hash indicator ground truth, and Trie semantic token matching.
    """
    if not filepath.exists():
        result.add_error(f"Missing required file: {filepath}")
        return

    result.file_checksums[filepath.name] = compute_sha256(filepath)
    seen_ids: Set[str] = set()
    row_count = 0

    with open(filepath, "r", encoding="utf-8") as f:
        reader = csv.reader(f)
        try:
            headers = next(reader)
        except StopIteration:
            result.add_error(f"{filepath.name} is empty")
            return

        if headers != EXPECTED_DETECTOR_CASES_HEADERS:
            result.add_error(
                f"{filepath.name} header mismatch: expected {EXPECTED_DETECTOR_CASES_HEADERS}, got {headers}"
            )

        for line_num, row in enumerate(reader, start=2):
            if not row:
                continue
            row_count += 1
            if len(row) != len(EXPECTED_DETECTOR_CASES_HEADERS):
                result.add_error(
                    f"{filepath.name}:{line_num}: Column count mismatch (expected {len(EXPECTED_DETECTOR_CASES_HEADERS)}, got {len(row)})"
                )
                continue

            r_dict = dict(zip(EXPECTED_DETECTOR_CASES_HEADERS, row))
            case_id = r_dict["case_id"].strip()
            url = r_dict["url"].strip()
            hostname = r_dict["hostname"].strip().lower()
            path_val = r_dict["path"].strip()
            query_val = r_dict["query"].strip()
            purpose = r_dict["test_purpose"].strip()

            is_input_valid = r_dict["expected_input_valid"].strip().lower()
            is_hash_matched = r_dict["expected_hash_matched"].strip().lower()
            hash_cat = r_dict["expected_hash_category"].strip()
            hash_type = r_dict["expected_hash_type"].strip()

            is_typosquat = r_dict["expected_is_typosquat"].strip().lower()
            closest_cand = r_dict["expected_closest_candidate"].strip().lower()
            edit_dist_str = r_dict["expected_edit_distance"].strip()
            expected_trie_cats_str = r_dict["expected_trie_categories"].strip()

            # Enforce evidence vs policy separation: reject ambiguous policy verdicts
            for cell in row:
                for forbidden in FORBIDDEN_POLICY_VERDICTS:
                    if forbidden in cell:
                        result.add_error(
                            f"{filepath.name}:{line_num}: Forbidden policy classification verdict '{forbidden}' found. "
                            f"Test fixtures must document objective algorithmic evidence, not risk verdicts."
                        )

            if not case_id:
                result.add_error(f"{filepath.name}:{line_num}: Empty case_id")
            elif case_id in seen_ids:
                result.add_error(f"{filepath.name}:{line_num}: Duplicate case_id '{case_id}'")
            else:
                seen_ids.add(case_id)

            if not purpose:
                result.add_error(f"{filepath.name}:{line_num}: Empty test_purpose")

            # Validate expected_input_valid
            if is_input_valid not in {"true", "false"}:
                result.add_error(
                    f"{filepath.name}:{line_num}: Invalid expected_input_valid '{is_input_valid}' (must be true/false)"
                )
            elif is_input_valid == "false":
                if not purpose.startswith("invalid_"):
                    result.add_error(
                        f"{filepath.name}:{line_num}: expected_input_valid is false but test_purpose does not start with 'invalid_'"
                    )
                # Enforce that invalid inputs rejected pre-engine have clean empty engine expectations
                if is_hash_matched != "false":
                    result.add_error(
                        f"{filepath.name}:{line_num}: Invalid input case '{case_id}' cannot have expected_hash_matched=true (rejected pre-engine)"
                    )
                if hash_cat != "none":
                    result.add_error(
                        f"{filepath.name}:{line_num}: Invalid input case '{case_id}' cannot have expected_hash_category other than 'none' (rejected pre-engine)"
                    )
                if hash_type != "none":
                    result.add_error(
                        f"{filepath.name}:{line_num}: Invalid input case '{case_id}' cannot have expected_hash_type other than 'none' (rejected pre-engine)"
                    )
                if is_typosquat != "false":
                    result.add_error(
                        f"{filepath.name}:{line_num}: Invalid input case '{case_id}' cannot have expected_is_typosquat=true (rejected pre-engine)"
                    )
                if closest_cand != "none":
                    result.add_error(
                        f"{filepath.name}:{line_num}: Invalid input case '{case_id}' cannot have expected_closest_candidate other than 'none' (rejected pre-engine)"
                    )
                if edit_dist_str != "none":
                    result.add_error(
                        f"{filepath.name}:{line_num}: Invalid input case '{case_id}' cannot have expected_edit_distance other than 'none' (rejected pre-engine)"
                    )
                if expected_trie_cats_str != "none":
                    result.add_error(
                        f"{filepath.name}:{line_num}: Invalid input case '{case_id}' cannot have expected_trie_categories other than 'none' (rejected pre-engine)"
                    )
            else:
                if purpose.startswith("invalid_"):
                    result.add_error(
                        f"{filepath.name}:{line_num}: expected_input_valid is true but test_purpose starts with 'invalid_'"
                    )
                if not url:
                    result.add_error(f"{filepath.name}:{line_num}: Empty URL for valid test purpose '{purpose}'")
                if not hostname:
                    result.add_error(f"{filepath.name}:{line_num}: Empty hostname for valid test purpose '{purpose}'")
                elif not is_reserved_host(hostname):
                    result.add_error(
                        f"{filepath.name}:{line_num}: Hostname '{hostname}' violates reserved testing namespace (.test, .invalid, .example)"
                    )

                # --- URL / COMPONENT CONSISTENCY CHECK ---
                try:
                    parsed = urlparse(url)
                    parsed_host = (parsed.hostname or "").lower()
                    parsed_path = parsed.path
                    parsed_query = parsed.query

                    if hostname != parsed_host:
                        result.add_error(
                            f"{filepath.name}:{line_num}: Hostname column '{hostname}' does not match parsed hostname '{parsed_host}' from URL '{url}'"
                        )
                    if path_val != parsed_path:
                        result.add_error(
                            f"{filepath.name}:{line_num}: Path column '{path_val}' does not match parsed path '{parsed_path}' from URL '{url}'"
                        )
                    if query_val != parsed_query:
                        result.add_error(
                            f"{filepath.name}:{line_num}: Query column '{query_val}' does not match parsed query '{parsed_query}' from URL '{url}'"
                        )
                except Exception as exc:
                    result.add_error(
                        f"{filepath.name}:{line_num}: Failed to parse URL '{url}': {exc}"
                    )

            # Check boolean fields
            if is_hash_matched not in {"true", "false"}:
                result.add_error(
                    f"{filepath.name}:{line_num}: Invalid expected_hash_matched '{is_hash_matched}' (must be true/false)"
                )
            if is_typosquat not in {"true", "false"}:
                result.add_error(
                    f"{filepath.name}:{line_num}: Invalid expected_is_typosquat '{is_typosquat}' (must be true/false)"
                )

            # Check hash categories
            if hash_cat not in ALLOWED_HASH_CATEGORIES:
                result.add_error(
                    f"{filepath.name}:{line_num}: Invalid expected_hash_category '{hash_cat}' (allowed: {ALLOWED_HASH_CATEGORIES})"
                )
            if hash_type not in ALLOWED_HASH_TYPES:
                result.add_error(
                    f"{filepath.name}:{line_num}: Invalid expected_hash_type '{hash_type}' (allowed: {ALLOWED_HASH_TYPES})"
                )

            # --- SEMANTIC HASH CONSISTENCY ---
            if is_hash_matched == "true":
                if hash_type == "url_exact":
                    if url not in known_hash_urls:
                        result.add_error(
                            f"{filepath.name}:{line_num}: expected_hash_matched is true (url_exact) but URL '{url}' is not in hash_indicators.csv"
                        )
                    elif known_hash_urls[url][0] != hash_cat:
                        result.add_error(
                            f"{filepath.name}:{line_num}: Category mismatch for URL '{url}': expected {hash_cat}, hash_indicators.csv has {known_hash_urls[url][0]}"
                        )
                elif hash_type == "domain_exact":
                    if hostname not in known_hash_domains:
                        result.add_error(
                            f"{filepath.name}:{line_num}: expected_hash_matched is true (domain_exact) but hostname '{hostname}' is not in hash_indicators.csv"
                        )
                    elif known_hash_domains[hostname][0] != hash_cat:
                        result.add_error(
                            f"{filepath.name}:{line_num}: Category mismatch for domain '{hostname}': expected {hash_cat}, hash_indicators.csv has {known_hash_domains[hostname][0]}"
                        )
            else:
                # If expected_hash_matched is false, neither URL nor hostname must match an entry in hash_indicators.csv
                if url in known_hash_urls:
                    result.add_error(
                        f"{filepath.name}:{line_num}: expected_hash_matched is false, but URL '{url}' exists in hash_indicators.csv"
                    )
                if hostname in known_hash_domains:
                    result.add_error(
                        f"{filepath.name}:{line_num}: expected_hash_matched is false, but hostname '{hostname}' exists in hash_indicators.csv"
                    )
                if hash_cat != "none":
                    result.add_error(
                        f"{filepath.name}:{line_num}: expected_hash_matched is false, but expected_hash_category is '{hash_cat}' (must be 'none')"
                    )
                if hash_type != "none":
                    result.add_error(
                        f"{filepath.name}:{line_num}: expected_hash_matched is false, but expected_hash_type is '{hash_type}' (must be 'none')"
                    )

            # --- SEMANTIC TRIE CONSISTENCY ---
            if is_input_valid == "true":
                url_tokens = extract_url_tokens(url, hostname, path_val, query_val)
                actual_matched_categories = {
                    token_category_map[t] for t in url_tokens if t in token_category_map
                }
                expected_categories = set() if expected_trie_cats_str == "none" else set(expected_trie_cats_str.split("|"))

                for exp_cat in expected_categories:
                    if exp_cat not in ALLOWED_TRIE_CATEGORIES:
                        result.add_error(
                            f"{filepath.name}:{line_num}: Unapproved expected Trie category '{exp_cat}'"
                        )

                # Categories expected but NOT matched in URL tokens
                unsupported_cats = expected_categories - actual_matched_categories
                for m_cat in unsupported_cats:
                    result.add_error(
                        f"{filepath.name}:{line_num}: Expected Trie category '{m_cat}' is not supported by any matching token in URL '{url}'"
                    )

                # Categories matched in URL tokens but NOT declared in expected
                missing_from_exp = actual_matched_categories - expected_categories
                for u_cat in missing_from_exp:
                    result.add_error(
                        f"{filepath.name}:{line_num}: URL '{url}' matched Trie category '{u_cat}' from vocabulary, but it is missing from expected_trie_categories '{expected_trie_cats_str}'"
                    )

            # --- SEMANTIC DAMERAU-LEVENSHTEIN OSA CONSISTENCY ---
            if is_input_valid == "true" and hostname:
                reg_label = extract_registrable_label(hostname)

                if closest_cand != "none":
                    if closest_cand not in known_brands:
                        result.add_error(
                            f"{filepath.name}:{line_num}: closest_candidate '{closest_cand}' not found in reference_domains.csv brands"
                        )
                    else:
                        actual_dist = damerau_levenshtein_distance(reg_label, closest_cand)
                        try:
                            exp_dist = int(edit_dist_str)
                            if actual_dist != exp_dist:
                                result.add_error(
                                    f"{filepath.name}:{line_num}: Computed OSA distance {actual_dist} does not match expected_edit_distance {exp_dist} for '{reg_label}' vs '{closest_cand}'"
                                )
                            if (1 <= actual_dist <= 2) and is_typosquat != "true":
                                result.add_error(
                                    f"{filepath.name}:{line_num}: Edit distance {actual_dist} is in [1, 2], so expected_is_typosquat must be true"
                                )
                            if is_typosquat == "true" and (actual_dist < 1 or actual_dist > 2):
                                result.add_error(
                                    f"{filepath.name}:{line_num}: is_typosquat is true but edit_distance {actual_dist} is outside [1, 2]"
                                )
                            if actual_dist == 0 and is_typosquat == "true":
                                result.add_error(
                                    f"{filepath.name}:{line_num}: Distance is 0 (reference brand match), so is_typosquat must be false"
                                )
                        except ValueError:
                            result.add_error(
                                f"{filepath.name}:{line_num}: Non-integer edit_distance '{edit_dist_str}'"
                            )
                else:
                    if is_typosquat == "true":
                        result.add_error(
                            f"{filepath.name}:{line_num}: is_typosquat is true but closest_candidate is none"
                        )
                    if edit_dist_str != "none":
                        result.add_error(
                            f"{filepath.name}:{line_num}: closest_candidate is none but expected_edit_distance is '{edit_dist_str}' (must be 'none')"
                        )
                    # Verify that domain actually has distance >= 3 from all reference brands
                    for b in known_brands:
                        d = damerau_levenshtein_distance(reg_label, b)
                        if d <= 2:
                            result.add_error(
                                f"{filepath.name}:{line_num}: Registrable label '{reg_label}' is within distance {d} of brand '{b}' but marked with closest_candidate 'none'"
                            )

    result.counts[filepath.name] = row_count


def validate_synthetic_dataset(synthetic_dir: Path) -> ValidationResult:
    """Validates the complete synthetic test dataset suite."""
    result = ValidationResult()

    hash_file = synthetic_dir / "hash_indicators.csv"
    ref_file = synthetic_dir / "reference_domains.csv"
    trie_file = synthetic_dir / "trie_vocabulary.csv"
    cases_file = synthetic_dir / "detector_cases.csv"

    known_hash_urls, known_hash_domains = validate_hash_indicators(hash_file, result)
    known_brands = validate_reference_domains(ref_file, result)
    known_tokens, token_category_map = validate_trie_vocabulary(trie_file, result)

    validate_detector_cases(
        cases_file,
        known_brands,
        token_category_map,
        known_hash_urls,
        known_hash_domains,
        result,
    )

    return result


def main():
    parser = argparse.ArgumentParser(description="Validate PhishTrace synthetic test fixtures")
    parser.add_argument(
        "--synthetic-dir",
        type=Path,
        default=Path("data/synthetic"),
        help="Path to directory containing synthetic fixtures",
    )
    args = parser.parse_args()

    result = validate_synthetic_dataset(args.synthetic_dir)

    print("=" * 70)
    print("PHISHTRACE SYNTHETIC DATASET VALIDATION REPORT")
    print("=" * 70)
    print(f"Directory: {args.synthetic_dir.resolve()}")
    print(f"Validation Status: {'PASSED [OK]' if result.is_valid else 'FAILED [ERROR]'}")
    print("\nFile Statistics & Cryptographic Checksums (SHA-256):")
    for fname, count in sorted(result.counts.items()):
        sha = result.file_checksums.get(fname, "N/A")
        print(f"  * {fname:25s}: {count:3d} rows | SHA-256: {sha}")

    if result.errors:
        print("\nValidation Errors:")
        for err in result.errors:
            print(f"  [!] ERROR: {err}")

    if result.warnings:
        print("\nWarnings:")
        for w in result.warnings:
            print(f"  [*] WARNING: {w}")

    print("=" * 70)

    if not result.is_valid:
        sys.exit(1)


if __name__ == "__main__":
    main()
