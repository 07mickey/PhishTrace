# PhishTrace — Data Processing Scripts & Testing Guide

## 1. Overview & Operational Status

This directory contains data validation and processing scripts developed by **Member 3 (M3)**.

Under the approved **synthetic-only operational policy**, PhishTrace uses authored synthetic test fixtures exclusively (`data/synthetic/`). No external threat feeds, commercial datasets, or third-party suffix lists are downloaded, imported, or executed.

---

## 2. Active Synthetic Workflow

The active data workflow consists of:
1. **Authoritative Fixtures**: [`data/synthetic/`](file:///Users/manojv/Desktop/DSA%20Project/PhishTrace/data/synthetic/)
   - `hash_indicators.csv`: Ground-truth synthetic hash indicators (`.test`) for URL/domain exact lookups.
   - `detector_cases.csv`: Algorithmic test cases for exact matches, non-matches, typosquats, Trie categories, and input validation.
   - `reference_domains.csv`: Fictional reference brand domains (`.test`) for Damerau–Levenshtein distance evaluation.
   - `trie_vocabulary.csv`: Keyword token dictionary categorized across the 5 C++ engine Trie categories.
2. **Active Validator**: [`scripts/data/validate_synthetic_data.py`](file:///Users/manojv/Desktop/DSA%20Project/PhishTrace/scripts/data/validate_synthetic_data.py)
   - Verifies RFC 4180 CSV syntax and column header conformity across all 4 files.
   - Ensures unique fixture IDs and non-empty required fields.
   - Enforces RFC 2606 / RFC 6761 reserved namespace rules (`.test`, `.invalid`, `.example`, `.localhost`).
   - Verifies semantic hash consistency (exact matches, non-matches, and category alignment).
   - Verifies semantic Trie token category containment in URL paths/queries/hosts.
   - Verifies semantic string distance accuracy (restricted Damerau–Levenshtein OSA).
   - Computes deterministic SHA-256 cryptographic digests.

### Running the Active Synthetic Validator
```bash
python3 scripts/data/validate_synthetic_data.py
```

Expected output:
```text
======================================================================
PHISHTRACE SYNTHETIC DATASET VALIDATION REPORT
======================================================================
Directory: /.../data/synthetic
Validation Status: PASSED [OK]

File Statistics & Cryptographic Checksums (SHA-256):
  * detector_cases.csv       :  20 rows | SHA-256: 7405eac742323b90b65268f42d9443b44dadaa7217cfbf96032fa97dc1d45f6e
  * hash_indicators.csv      :   5 rows | SHA-256: 49e15f7e972a86c8ce3f7bcdf87820bb999e421acf38a31e6ed942afa2ab7616
  * reference_domains.csv    :  10 rows | SHA-256: a68e4713912852428438e8b8106b82c1c596b9a90378ab6ca2730ad6d62b928c
  * trie_vocabulary.csv      :  38 rows | SHA-256: 0a1f2416e9ba359f0c58bb261751995041d1b96fed340b3b26bf44455334b520
======================================================================
```

---

## 3. Retired External-Dataset Workflow (Legacy Scripts)

The scripts listed below were created during early exploratory milestones (M3-02 through M3-05A) to profile, clean, and partition third-party datasets (UCI PhiUSIIL and Mendeley PhishVN) and parse the Mozilla Public Suffix List.

> [!WARNING]
> **RETIRED FROM ACTIVE USE**:
> These legacy scripts are preserved on disk solely for historical auditability, reproducible academic provenance, and algorithmic reference.
> **They are not part of the active synthetic workflow.**
> The underlying raw datasets (`data/raw/`), candidate evaluation splits (`data/processed/`), and downloaded suffix lists (`data/reference/public_suffix_list.dat`) have been permanently purged from the local environment and are excluded from Git via `data/.gitignore`. Running these scripts against the active repository state will fail due to missing external source files.

| Script | Historical Milestone | Purpose & Former Target | Required External Asset (Now Absent) |
| :--- | :--- | :--- | :--- |
| [`inspect_dataset.py`](file:///Users/manojv/Desktop/DSA%20Project/PhishTrace/scripts/data/inspect_dataset.py) | M3-02 | Statistical profiling of raw UCI PhiUSIIL CSV | `data/raw/phiusiil/PhiUSIIL_Phishing_URL_Dataset.csv` |
| [`inspect_phishvn.py`](file:///Users/manojv/Desktop/DSA%20Project/PhishTrace/scripts/data/inspect_phishvn.py) | M3-05A | Structural audit of Mendeley PhishVN v3.1.0 | `data/raw/phishvn/` |
| [`prepare_evaluation_corpus.py`](file:///Users/manojv/Desktop/DSA%20Project/PhishTrace/scripts/data/prepare_evaluation_corpus.py) | M3-03 | Ingestion, IDNA normalization, and deduplication pipeline | `data/raw/phiusiil/PhiUSIIL_Phishing_URL_Dataset.csv` |
| [`split_evaluation_corpus.py`](file:///Users/manojv/Desktop/DSA%20Project/PhishTrace/scripts/data/split_evaluation_corpus.py) | M3-04 | Group-aware train/val/test splitting using Mozilla PSL | `data/reference/public_suffix_list.dat` & `evaluation_corpus.csv` |

---

## 4. Running Active Unit Tests

All unit test suites under [`scripts/data/tests/`](file:///Users/manojv/Desktop/DSA%20Project/PhishTrace/scripts/data/tests/) run 100% offline using in-memory synthetic fixtures and temporary directories. No external files, downloaded PSL rules, or network access are required.

### Test Files Overview
- **[`test_validate_synthetic_data.py`](file:///Users/manojv/Desktop/DSA%20Project/PhishTrace/scripts/data/tests/test_validate_synthetic_data.py)** (25 tests):
  - Validates actual repository synthetic CSV fixtures.
  - Verifies rejection of corrupted headers, duplicate IDs, live non-reserved domains, missing fields, unapproved Trie categories, and inconsistent typosquat candidates.
  - Verifies semantic hash consistency (missing matches, conflicting non-matches, category mismatch, stray categories on non-matches).
  - Verifies semantic Trie category containment, missing expected categories, and unexpected token detection.
  - Verifies semantic OSA edit distance calculation, typosquat candidate boolean enforcement, and distance 0 typosquat rejection.
  - Verifies that invalid-input cases rejected pre-engine have clean empty engine expectations.
  - Verifies strict consistency between input URLs and extracted component columns (hostname, path, query).
- **[`test_prepare_evaluation_corpus.py`](file:///Users/manojv/Desktop/DSA%20Project/PhishTrace/scripts/data/tests/test_prepare_evaluation_corpus.py)** (15 tests):
  - Tests URL normalization, IDNA Punycode conversion, IPv6 handling with/without ports, explicit port 0 preservation, deduplication, and row accounting using synthetic test inputs.
- **[`test_split_evaluation_corpus.py`](file:///Users/manojv/Desktop/DSA%20Project/PhishTrace/scripts/data/tests/test_split_evaluation_corpus.py)** (10 tests):
  - Tests registrable domain grouping, multi-label ccTLD parsing (`.co.uk`), synthetic private multi-tenant hosting namespaces (`userpages.test`), Unicode/wildcard/exception rule parsing, and zero-leakage split partitioning using an in-memory synthetic PSL fixture.

### Executing the Test Suite

Run all tests from the repository root:
```bash
python3 -m unittest discover -s scripts/data/tests -v
```

Run individual test modules:
```bash
python3 -m unittest scripts/data/tests/test_validate_synthetic_data.py -v
python3 -m unittest scripts/data/tests/test_prepare_evaluation_corpus.py -v
python3 -m unittest scripts/data/tests/test_split_evaluation_corpus.py -v
```

Expected summary:
```text
Ran 50 tests in ~0.050s

OK
```
