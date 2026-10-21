# PhishTrace — Member 4 (DSA Engine) Synthetic Data Handoff

**Author:** Member 3 (Dataset Engineering, Governance & Quality Assurance)
**Recipient:** Member 4 (C++ Data Structures & Algorithms Detection Engine)
**Document Status:** Complete Handoff Specification (Contract Aligned)
**Operational Scope:** Synthetic-Only Testing & Algorithm Verification

---

## 1. Executive Summary & Core Architectural Principles

PhishTrace operates under a **strictly synthetic-only data policy** for detector development, unit testing, and algorithmic verification.

- **Zero Third-Party Dependency**: No external phishing intelligence feeds, commercial databases, or live domain suffix lists (e.g. Mozilla Public Suffix List) are required or utilized.
- **Reserved Namespaces**: All synthetic indicators are restricted to RFC 2606 / RFC 6761 reserved top-level domains (`.test`, `.invalid`, `.example`, `.localhost`) and fictional brand entities.
- **Testing Scope vs. Threat Intelligence**: All synthetic cases are authored purely as deterministic software test fixtures to exercise and verify algorithmic execution. **They are not real threat intelligence, live malicious sites, verified benign sites, or a real-world detection benchmark, and cannot measure real-world detection accuracy.**
- **Integration Status**: Member 3 has finalized the synthetic fixtures, validation scripts, and schema mappings. The C++ detection engine executable (`engine/bin/phishtrace_engine`) has not yet been implemented or integrated; integration cannot be claimed complete until Member 4 builds the engine binary and validates it against these fixtures.

### Foundational Contract Principles (per `DSA_ENGINE_INTERFACE.md`)

1. **Separation of Evidence and Policy**:
   - The C++ engine reports objective, deterministic algorithmic observations: hash table presence, token hits in the Trie, and string distance from a brand label.
   - The engine **never** outputs risk percentages, policy verdicts, or threat classifications (such as `flagged_suspicious`, `clean_allowlist`, or `authentic_brand`).
   - The Python backend evaluates the engine's evidence, enforces security policies, and generates the final client response.
2. **Benign Indicator Match is Never Proof of Safety**:
   - Matching a known benign entry in `hash_table_lookup` (`dataset_category: "known_benign"`) is an algorithmic indicator observation against an audited endpoint list.
   - It is **never an unconditional proof of safety**. Subdomains, open redirects, or compromised paths on benign infrastructure can still host attacks.
3. **Absence of Evidence is Not Proof of Safety**:
   - Zero matches across Trie, Hash Table, and Damerau–Levenshtein means only that no known signatures or lookalikes were observed (`no_evidence_detected`).
   - Newly minted zero-day phishing campaigns never appear in static lists. Zero matches **must never** be represented as proof that a URL is safe or legitimate.

---

## 2. Synthetic Dataset Catalog & Schemas

All canonical synthetic files reside in [`data/synthetic/`](file:///Users/manojv/Desktop/DSA%20Project/PhishTrace/data/synthetic/):

```text
data/synthetic/
├── README.md                  # Synthetic testing specification and policy disclaimer
├── hash_indicators.csv        # Ground-truth synthetic hash indicators for URL/domain matching (5 rows)
├── reference_domains.csv      # Fictional reference brand domains for string distance (10 rows)
├── trie_vocabulary.csv        # Keyword token dictionary categorized across 5 Trie enums (38 rows)
├── detector_cases.csv         # Algorithmic evidence test cases for detector validation (20 rows)
└── M4_HANDOFF.md              # This technical handoff specification
```

### 1. `hash_indicators.csv` (5 rows)
Provides the explicit ground-truth indicator dictionary for exact-match hash table lookups (`evidence.hash_table_lookup`). Supports exact canonical URL lookups and exact domain lookups.

| Column Name | Type | Description | Validation Rules | Sample Value |
| :--- | :--- | :--- | :--- | :--- |
| `indicator_id` | String | Unique fixture identifier | `^[a-z0-9_-]{2,64}$` | `hash-001` |
| `indicator_type` | Enum | Match granularity (`url_exact`, `domain_exact`) | Enum: `url_exact`, `domain_exact` | `url_exact` |
| `indicator_value` | String | Canonical URL or FQDN string | Reserved namespace (`.test`, `.invalid`) | `https://bad-indicator.test/auth/login.html` |
| `dataset_category`| Enum | Algorithmic indicator category | Enum: `known_phishing`, `known_benign` | `known_phishing` |
| `notes` | String | Technical test purpose and notes | Documentation | `Synthetic exact-match phishing URL fixture` |

> [!NOTE]
> **Benign Indicator Disclaimer**: The `known_benign` category exercises engine lookup against simulated internal or static endpoints. It is purely an algorithmic test fixture and must **NEVER be interpreted as proof of safety or legitimacy**.

### 2. `reference_domains.csv` (10 rows)
Provides the approved reference corpus of legitimate brand targets against which incoming domains are compared via restricted Damerau–Levenshtein (Optimal String Alignment / OSA) distance.

| Column Name | Type | Description | Validation Rules | Sample Value |
| :--- | :--- | :--- | :--- | :--- |
| `domain_id` | String | Unique identifier for brand record | `^[a-z0-9_-]{2,64}$` | `ref-001` |
| `reference_domain` | String | Fictional brand FQDN in reserved namespace | Reserved `.test` domain | `apexbank.test` |
| `brand_name` | String | Fictional brand identifier | Min 2, max 128 chars | `apexbank` |
| `registrable_label` | String | Extracted core label for string comparison | Single-label lowercase string | `apexbank` |
| `sector` | Enum | Fictional industry classification | Standard industry sector enum | `banking` |
| `notes` | String | Fixture context and notes | Documentation | `Primary financial reference domain` |

### 3. `trie_vocabulary.csv` (38 rows)
Provides the token keyword vocabulary for prefix-tree pattern matching (`evidence.trie_matches`). The C++ engine tokenizes URL components on standard delimiters (`.`, `-`, `_`, `/`, `?`, `=`, `&`, `@`) and matches tokens against this vocabulary.

| Column Name | Type | Description | Validation Rules | Sample Value |
| :--- | :--- | :--- | :--- | :--- |
| `token_id` | String | Unique identifier for the vocabulary token | `^[a-z0-9_-]{2,64}$` | `tok-001` |
| `token` | String | Exact lowercase pattern stored in Trie nodes | `^[a-z0-9-]{2,64}$`, no delimiters | `login` |
| `category` | Enum | Pattern category matching engine enums | Exact 5 engine categories | `credential_action` |
| `description` | String | Explanatory note on phishing indicator role | Min 5, max 255 chars | `Authentication verb` |
| `notes` | String | Technical notes | Documentation | `Common login action` |

### 4. `detector_cases.csv` (20 rows, 15 Columns)
Contains 20 authored test cases providing end-to-end algorithmic scenarios covering every branch of the C++ engine interface contract, specifying expected **algorithmic evidence** rather than subjective risk verdicts.

| Column Name | Type | Description | Corresponding Engine Response Field |
| :--- | :--- | :--- | :--- |
| `case_id` | String | Unique test case identifier | Correlation / debugging ID |
| `url` | String | Input URL tested | Request parameter `url` |
| `hostname` | String | Input FQDN tested | Request parameter `hostname` |
| `path` | String | URL path component | Request parameter `path` |
| `query` | String | URL query string | Request parameter `query` |
| `expected_input_valid` | Boolean | Whether URL passes pre-engine syntax validation | Pre-engine input validator |
| `expected_hash_matched` | Boolean | Expected hash table lookup result | `evidence.hash_table_lookup.matched` |
| `expected_hash_category`| Enum | Expected hash match category (`known_phishing`, `known_benign`, `none`) | `evidence.hash_table_lookup.dataset_category` |
| `expected_hash_type` | Enum | Expected hash match target type (`url_exact`, `domain_exact`, `none`) | `evidence.hash_table_lookup.target_type` |
| `expected_is_typosquat` | Boolean | Expected typosquat determination ($1 \le k \le 2$) | `evidence.levenshtein_analysis.is_typosquat_candidate` |
| `expected_closest_candidate`| String | Closest matching brand label (or `none`) | `evidence.levenshtein_analysis.closest_candidate` |
| `expected_edit_distance` | Integer / String | Expected OSA edit distance (`0`, `1`, `2`, or `none`) | `evidence.levenshtein_analysis.edit_distance` |
| `expected_trie_categories`| String | Pipe-delimited Trie categories detected (or `none`) | `evidence.trie_matches[].category` |
| `test_purpose` | String | Algorithmic test scenario selector | Test harness selector |
| `notes` | String | Technical notes and evidence context | Documentation |

---

## 3. How Synthetic Fixtures Exercise Algorithmic Components

The test cases in [`detector_cases.csv`](file:///Users/manojv/Desktop/DSA%20Project/PhishTrace/data/synthetic/detector_cases.csv) are structured to test all primary data structures and pre-engine input validation:

### 1. Hash Table Lookup (`hash_table_lookup`)
- **Exact URL Match (`case-001`)**: `https://bad-indicator.test/auth/login.html`
  - Engine matches the full normalized canonical URL string in the hash table.
  - Returns `matched: true`, `target_type: "url_exact"`, `dataset_category: "known_phishing"`.
- **Exact Domain Match (`case-002`)**: `https://phishing-domain.test/landing`
  - Matches the FQDN `phishing-domain.test`.
  - Returns `matched: true`, `target_type: "domain_exact"`, `dataset_category: "known_phishing"`.
- **Exact Benign Allowlist Match (`case-003`)**: `https://auth.internal-service.test/status`
  - Matches the audited infrastructure FQDN `auth.internal-service.test`.
  - Returns `matched: true`, `target_type: "domain_exact"`, `dataset_category: "known_benign"`.
  - **Critical Contract Rule**: This is strictly an algorithmic lookup hit; it is **never** proof that the URL is safe.
- **Negative Lookup / Non-Match (`case-004`)**: `https://unknown-domain.test/portal/home`
  - Verifies that unlisted domains return `matched: false`, `target_type: null`, `dataset_category: null`.
  - Proves that negative lookup does not produce a false positive.

### 2. Prefix Tree Token Matching (`trie_matches`)
- **Tokenization Boundaries**: URL strings are tokenized on delimiters (`.`, `-`, `_`, `/`, `?`, `=`, `&`, `@`).
- **Category Coverage**:
  - `credential_action`: `case-001` matches `auth` and `login`; `case-003` matches `auth`; `case-005` matches `login`; `case-008` matches `signin`; `case-010` matches `auth`; `case-012` matches `signin`.
  - `urgency_keyword`: `case-006` matches `verify`; `case-010` matches `verify`, `action-required`, and `immediate`; `case-011` matches `alert` and `locked`.
  - `security_token`: `case-004` matches `portal`; `case-005` matches `account`; `case-006` matches `support`; `case-007` matches `wallet`; `case-008` matches `recovery`; `case-011` matches `portal`, `kyc`, and `account`; `case-012` matches `portal`.
  - `generic`: `case-007` matches `confirm`; `case-010` matches `secure` and `session`.
  - `brand_name`: `case-009` matches `apexbank`; `case-012` matches `novacredit`.
- **Multi-Category Compound Extraction (`case-010`, `case-011`, `case-012`)**:
  - Exercises concurrent matches across multiple categories in path and query components.

### 3. Restricted Damerau–Levenshtein (OSA) Analysis (`levenshtein_analysis`)
Evaluated against `reference_domains.csv` using threshold $k=2$:
- **Single Deletion ($k=1$) (`case-005`)**:
  - `apexbnk.test` $\rightarrow$ missing `a` compared to `apexbank`. Edit distance = 1.
  - Returns `is_typosquat_candidate: true`, `closest_candidate: "apexbank"`, `edit_distance: 1`.
- **Single Substitution ($k=1$) (`case-006`)**:
  - `nexuscl0ud.test` $\rightarrow$ substituted `0` for `o` compared to `nexuscloud`. Edit distance = 1.
  - Returns `is_typosquat_candidate: true`, `closest_candidate: "nexuscloud"`, `edit_distance: 1`.
- **Adjacent Character Transposition ($k=1$) (`case-007`)**:
  - `starligthpay.test` $\rightarrow$ transposed `t` and `h` (`th` $\leftrightarrow$ `ht`).
  - Restricted Damerau–Levenshtein (OSA) costs **1 edit** (classical Levenshtein would incorrectly compute 2 edits).
  - Crucial test for Member 4's implementation of the transposition matrix rule.
- **Two Edits ($k=2$) (`case-008`)**:
  - `vortxmaill.test` $\rightarrow$ deletion of `e` and insertion of duplicate `l` compared to `vortexmail`. Edit distance = 2.
  - Returns `is_typosquat_candidate: true`, `closest_candidate: "vortexmail"`, `edit_distance: 2`.
- **Reference Brand Match ($k=0$) (`case-009`)**:
  - `apexbank.test` matches legitimate brand `apexbank` with distance $k=0$.
  - Engine must report `is_typosquat_candidate: false` because matching an authentic reference brand identity with 0 edits is not an impersonating lookalike.
- **Distance Exceeds Threshold ($k \ge 3$) (`case-015`)**:
  - `apexcooperativeunion.test` compared against `apexbank` yields edit distance $> 2$.
  - Candidate pruning skips domain; returns `is_typosquat_candidate: false`, `closest_candidate: null`, `edit_distance: null`.

### 4. Neutral Cases (Absence of Evidence)
- **Neutral URLs (`case-013`, `case-014`)**:
  - `https://documentation-docs.test/library/manual/index.html`, `https://public-weather.test/forecast?city=metropolis&units=metric`
  - Produce zero hash matches, zero typosquat candidates ($k \ge 3$), and zero Trie matches.
  - Verifies that clean neutral URLs return `matched: false`, `is_typosquat_candidate: false`, and empty `trie_matches`.
  - **Absence of Evidence Disclaimer**: Confirms `no_evidence_detected`; this is **never** an assertion that the URL is verified safe.

### 5. Input Validation Rejections
- **Pre-Engine Input Validation (`case-016` through `case-020`)**:
  - `case-016`: Empty string (`""`) $\rightarrow$ `expected_input_valid: false`.
  - `case-017`: Missing hostname (`"https:///missing-host-path"`) $\rightarrow$ `expected_input_valid: false`.
  - `case-018`: Unsupported URI scheme (`"ftp://fileserver.test/archive/dump.tar"`) $\rightarrow$ `expected_input_valid: false`.
  - `case-019`: Embedded userinfo credentials (`"https://admin:secret123@portal.test/login"`) $\rightarrow$ `expected_input_valid: false`.
  - `case-020`: Overlength URL placeholder $\rightarrow$ `expected_input_valid: false`.
  - Pre-engine URL validator rejects these inputs before invoking the C++ engine, preventing malformed inputs from causing segmentation faults, infinite loops, or crashes.

---

## 4. Complete Algorithmic Evidence Matrix (`detector_cases.csv`)

| Case ID | Input URL / Hostname | Input Valid | Hash Match (Category, Type) | Typosquat (Candidate, Dist) | Trie Categories | Test Purpose |
| :--- | :--- | :---: | :---: | :---: | :--- | :--- |
| `case-001` | `https://bad-indicator.test/auth/login.html` | `true` | `true` (`known_phishing`, `url_exact`) | `false` (`none`, `none`) | `credential_action` | `exact_phishing_url_match` |
| `case-002` | `https://phishing-domain.test/landing` | `true` | `true` (`known_phishing`, `domain_exact`) | `false` (`none`, `none`) | `none` | `exact_phishing_domain_match` |
| `case-003` | `https://auth.internal-service.test/status` | `true` | `true` (`known_benign`, `domain_exact`) | `false` (`none`, `none`) | `credential_action` | `exact_benign_domain_match` |
| `case-004` | `https://unknown-domain.test/portal/home` | `true` | `false` (`none`, `none`) | `false` (`none`, `none`) | `security_token` | `exact_non_match` |
| `case-005` | `https://apexbnk.test/account/login` | `true` | `false` (`none`, `none`) | `true` (`apexbank`, 1) | `credential_action\|security_token` | `lookalike_distance_1` |
| `case-006` | `https://nexuscl0ud.test/support/verify` | `true` | `false` (`none`, `none`) | `true` (`nexuscloud`, 1) | `urgency_keyword\|security_token` | `lookalike_distance_1` |
| `case-007` | `https://starligthpay.test/wallet/confirm` | `true` | `false` (`none`, `none`) | `true` (`starlightpay`, 1) | `generic\|security_token` | `lookalike_distance_1_transposition` |
| `case-008` | `https://vortxmaill.test/signin/recovery` | `true` | `false` (`none`, `none`) | `true` (`vortexmail`, 2) | `credential_action\|security_token` | `lookalike_distance_2` |
| `case-009` | `https://apexbank.test/dashboard/overview` | `true` | `false` (`none`, `none`) | `false` (`apexbank`, 0) | `brand_name` | `reference_brand_distance_0` |
| `case-010` | `https://secure-gateway.test/auth/verify?...` | `true` | `false` (`none`, `none`) | `false` (`none`, `none`) | `credential_action\|generic\|urgency_keyword` | `trie_multi_token_path_and_query` |
| `case-011` | `https://compliance-portal.test/kyc/alert?...` | `true` | `false` (`none`, `none`) | `false` (`none`, `none`) | `security_token\|urgency_keyword` | `trie_urgency_and_security` |
| `case-012` | `https://novacredit-portal.test/signin` | `true` | `false` (`none`, `none`) | `false` (`none`, `none`) | `brand_name\|credential_action\|security_token` | `trie_brand_and_credential` |
| `case-013` | `https://documentation-docs.test/library/...` | `true` | `false` (`none`, `none`) | `false` (`none`, `none`) | `none` | `neutral_zero_evidence` |
| `case-014` | `https://public-weather.test/forecast?...` | `true` | `false` (`none`, `none`) | `false` (`none`, `none`) | `none` | `neutral_zero_evidence_with_query` |
| `case-015` | `https://apexcooperativeunion.test/about/...` | `true` | `false` (`none`, `none`) | `false` (`none`, `none`) | `none` | `distance_exceeds_threshold` |
| `case-016` | *(empty string)* | `false` | `false` (`none`, `none`) | `false` (`none`, `none`) | `none` | `invalid_empty_url` |
| `case-017` | `https:///missing-host-path` | `false` | `false` (`none`, `none`) | `false` (`none`, `none`) | `none` | `invalid_malformed_url` |
| `case-018` | `ftp://fileserver.test/archive/dump.tar` | `false` | `false` (`none`, `none`) | `false` (`none`, `none`) | `none` | `invalid_unsupported_scheme` |
| `case-019` | `https://admin:secret123@portal.test/login` | `false` | `false` (`none`, `none`) | `false` (`none`, `none`) | `credential_action\|security_token` | `invalid_embedded_credentials` |
| `case-020` | `https://buffer-overflow-test.test/long-path` | `false` | `false` (`none`, `none`) | `false` (`none`, `none`) | `none` | `invalid_overlength_url` |

---

## 5. Schema Mappings & Interface Alignment Notes

Member 4 should note the following mappings between the CSV schemas and the C++ engine JSON interface:

1. **`trie_vocabulary.csv` vs Engine Response**:
   - In CSV: column is named `token`.
   - In Engine JSON: field in `evidence.trie_matches[]` is named `pattern`.
   - The 5 category enums (`brand_name`, `credential_action`, `urgency_keyword`, `security_token`, `generic`) are **100% identical**.
2. **Multiple Trie Token Matches**:
   - In `phish_response_v1`, `evidence.trie_matches` is an array. When multiple tokens match (as in `case-005`, `case-006`, `case-007`, `case-008`, `case-010`, `case-011`, `case-012`), the engine must emit all matching tokens with their respective locations (`matched_in`, `start_index`, `length`).
3. **Public Suffix & Registrable Domain Parsing**:
   - The C++ engine contract specifies an MVP hardcoded suffix lookup table (`.co.uk`, `.com.au`, `.gov.uk`, etc.) with fallback to single-label TLDs.
   - For all synthetic fixtures, domains terminate in single-label reserved suffixes (`.test`, `.invalid`).
   - The engine's registrable domain parser must extract the second-level label before `.test` (e.g. `apexbnk.test` $\rightarrow$ `apexbnk`) when passing the label to the Damerau–Levenshtein OSA comparator.
4. **Exact Match Keys in Hash Table**:
   - The engine response `evidence.hash_table_lookup.matched_key` reports the string matched.
   - In `case-001`, this is the canonical URL (`https://bad-indicator.test/auth/login.html`).
   - In `case-002`, this is the domain name (`phishing-domain.test`).
   - In `case-003`, this is the domain name (`auth.internal-service.test`).

---

## 6. How Member 4 Can Reproduce Validation Locally

Member 4 can verify the synthetic dataset integrity and run the full test suite locally at any time without external dependencies:

### 1. Validate Synthetic Fixtures
Run the validation script from the project root:
```bash
python3 scripts/data/validate_synthetic_data.py
```
This script checks:
- Strict 15-column schema adherence and absence of empty required fields.
- RFC 2606 reserved namespace compliance across all URLs.
- Absence of ambiguous policy classification verdicts.
- Referential integrity between detector cases and candidate brands.
- Distance logic and enum validity.
- Cryptographic SHA-256 digests.

### 2. Run the Full Unit Test Suite
Run the 50 offline unit tests:
```bash
python3 -m unittest discover -s scripts/data/tests -v
```
All 50 tests run completely offline in under 0.05 seconds.

### 3. Checksums for Verification
| File Name | Row Count | SHA-256 Digest |
| :--- | :---: | :--- |
| `hash_indicators.csv` | 5 | `49e15f7e972a86c8ce3f7bcdf87820bb999e421acf38a31e6ed942afa2ab7616` |
| `reference_domains.csv` | 10 | `a68e4713912852428438e8b8106b82c1c596b9a90378ab6ca2730ad6d62b928c` |
| `trie_vocabulary.csv` | 38 | `0a1f2416e9ba359f0c58bb261751995041d1b96fed340b3b26bf44455334b520` |
| `detector_cases.csv` | 20 | `7405eac742323b90b65268f42d9443b44dadaa7217cfbf96032fa97dc1d45f6e` |

---

## 7. Next Steps for Member 4

1. Implement the C++ detection engine source files under `engine/src/`:
   - `trie.cpp` / `trie.hpp`: Prefix tree with multi-delimiter tokenization.
   - `hash_table.cpp` / `hash_table.hpp`: Closed-addressing or `std::unordered_set` lookup.
   - `levenshtein.cpp` / `levenshtein.hpp`: Restricted Damerau–Levenshtein (OSA) with adjacent transposition support.
   - `main.cpp`: JSON stdin/stdout processing conforming to `phish_request_v1` and `phish_response_v1`.
2. Generate C++ static headers or lookup tables from `data/synthetic/` fixtures.
3. Validate engine binary outputs against the 20 test cases in `detector_cases.csv`.
