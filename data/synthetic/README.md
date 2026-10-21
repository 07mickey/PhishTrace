# PhishTrace — Synthetic Test Fixtures (Detector Development)

**Subsystem:** Member 3 (Dataset Engineering & Quality Assurance)
**Governance Scope:** Synthetic-Only Testing & Algorithm Verification
**Standard:** RFC 2606 & RFC 6761 Reserved Top-Level Domains

---

## 1. Overview & Project Policy

This directory contains **100% synthetic fixtures** authored specifically for **PhishTrace** detector development, integration testing, and C++ Data Structures and Algorithms (DSA) engine validation.

> [!IMPORTANT]
> **SYNTHETIC-ONLY TESTING POLICY**
> In accordance with project governance requirements:
> - **Zero Third-Party Data**: No external phishing intelligence dumps, commercial blocklists, or third-party domain lists are included or required.
> - **Testing Fixtures Only**: These records are synthetic software test cases designed to verify engine component behavior, lookup logic, token parsing, and distance algorithms.
> - **Not Real Threat Intelligence**: These records are **NOT** real-world phishing feeds, verified malicious URLs, verified benign infrastructure lists, or an empirical detection benchmark.
> - **No Performance Claims**: Synthetic test passing confirms algorithmic correctness against unit test specifications, not real-world classification accuracy.

---

## 2. Reserved Testing Namespaces & Fictional Entities

To prevent unintended interactions with live Internet infrastructure, all test cases and reference domains strictly adhere to **RFC 2606 / RFC 6761**:
- Top-level domain `.test` is reserved for software testing and will never resolve on the global DNS.
- Top-level domain `.invalid` is reserved for demonstrably invalid hostnames.
- All organization names (e.g., *Apex Bank*, *Nexus Cloud*, *Starlight Pay*, *Vortex Mail*, *Aegis Security*, *Nova Credit*, *Solar Pay*, *Zenith Energy*) are **entirely fictional**.

---

## 3. Fixture Manifest & Structure

### A. Hash Indicators (`hash_indicators.csv`)
- **Algorithmic Role**: Explicit ground-truth test fixtures for exact-match hash table lookups (O(1) amortized hash matching across full URLs and hostnames/domains).
- **Engine Mapping**: Used by C++ `hash_exact_match` component.
- **Fields (5 Columns)**:
  - `indicator_id`: Deterministic fixture identifier (`hash-001`, `hash-002`, ...).
  - `indicator_type`: Match granularity (`url_exact` for canonical URLs, `domain_exact` for FQDNs).
  - `indicator_value`: Canonical URL or FQDN string in an RFC 2606 reserved testing namespace (`.test`, `.invalid`).
  - `dataset_category`: Algorithmic category indicator (`known_phishing`, `known_benign`).
  - `notes`: Technical scenario and test fixture rationale.
- **Exact-Match Semantics & Matching Contract**:
  - `url_exact`: Case-sensitive exact string matching against the canonicalized URL (scheme normalized to lowercase, default ports stripped, host lowercased, path/query preserved).
  - `domain_exact`: Case-insensitive exact string matching against the extracted FQDN.
  - **Benign Indicator Disclaimer**: The `known_benign` category exercises engine lookup of simulated internal infrastructure or safe endpoints. It is **purely an algorithmic test fixture** and must **NEVER be interpreted as proof of safety or legitimacy**.

### B. Reference Domains (`reference_domains.csv`)
- **Algorithmic Role**: Candidate target pool for restricted Damerau–Levenshtein (Optimal String Alignment / OSA) typosquatting comparisons ($k \le 2$).
- **Engine Mapping**: Used by C++ `levenshtein_analysis` component.
- **Fields**:
  - `domain_id`: Unique identifier (`ref-001`, `ref-002`, ...).
  - `reference_domain`: Fictional brand FQDN in reserved namespace (e.g., `apexbank.test`).
  - `brand_name`: Fictional brand identifier (e.g., `apexbank`).
  - `registrable_label`: Extracted registrable label for string distance calculation.
  - `sector`: Fictional industry classification (`banking`, `cloud_services`, `payment_gateway`).
  - `notes`: Fixture context and notes.

### C. Trie Vocabulary (`trie_vocabulary.csv`)
- **Algorithmic Role**: Prefix Tree (Trie) keyword dictionary for token matching across `hostname`, `path`, and `query`.
- **Engine Mapping**: Used by C++ `trie_matches` component.
- **Token Categories** (per `PhishTrace_Backend/docs/DSA_ENGINE_INTERFACE.md`):
  - `brand_name`: Fictional brand tokens (`apexbank`, `nexuscloud`, `starlightpay`, `vortexmail`).
  - `credential_action`: High-risk verbs (`login`, `signin`, `auth`, `password`, `authenticate`, `passcode`, `credential`).
  - `urgency_keyword`: Social engineering urgency indicators (`verify`, `suspended`, `urgent`, `locked`, `action-required`, `alert`, `expire`, `immediate`).
  - `security_token`: Trust indicators (`security`, `account`, `billing`, `wallet`, `kyc`, `recovery`, `support`, `portal`).
  - `generic`: Common modifier tokens (`secure`, `update`, `session`, `confirm`, `profile`).
- **Fields**: `token_id,token,category,description,notes`.

### D. Detector Cases (`detector_cases.csv`)
- **Algorithmic Role**: Ground-truth expectations for end-to-end engine verification, specifying objective **algorithmic evidence** rather than subjective risk verdicts.
- **Evidence vs. Policy Separation**:
  - The C++ engine reports deterministic algorithmic observations (hash presence, token patterns, string distance).
  - Risk verdicts (e.g., `flagged_suspicious`, `clean_allowlist`, `authentic_brand`) belong strictly to the Python backend policy layer and are prohibited in the test contract.
  - **Benign Match Disclaimer**: Matching a benign indicator (`expected_hash_matched: true, expected_hash_category: "known_benign"`) is an algorithmic lookup hit against audited static endpoints; it is **never** proof that a URL is safe.
  - **Absence of Evidence**: Neutral URLs triggering zero DSA hits confirm absence of known indicators (`no_evidence_detected`); this is **never** an assertion of legitimacy or safety.
- **Fields (15 Columns)**:
  1. `case_id`: Deterministic fixture identifier (`case-001`, `case-002`, ...).
  2. `url`: Canonical input URL under test.
  3. `hostname`: Extracted FQDN in reserved namespace.
  4. `path`: URL path component.
  5. `query`: URL query string.
  6. `expected_input_valid`: Boolean indicating whether pre-engine URL validation accepts the input (`true` for well-formed URLs, `false` for malformed inputs).
  7. `expected_hash_matched`: Boolean indicating whether hash lookup finds a match.
  8. `expected_hash_category`: Category enum (`known_phishing`, `known_benign`, `none`).
  9. `expected_hash_type`: Entity matched (`url_exact`, `domain_exact`, `none`).
  10. `expected_is_typosquat`: Boolean indicating whether registrable label is within OSA distance $1 \le k \le 2$ of an unapproved brand impersonation.
  11. `expected_closest_candidate`: Closest brand name from `reference_domains.csv` (or `none`).
  12. `expected_edit_distance`: Integer edit distance (`0`, `1`, `2`, or `none`).
  13. `expected_trie_categories`: Pipe-delimited Trie categories detected (`credential_action`, `security_token`, `urgency_keyword`, `brand_name`, `generic`, or `none`).
  14. `test_purpose`: Explicit algorithmic scenario selector (e.g., `exact_phishing_url_match`, `lookalike_distance_1`, `reference_brand_distance_0`, `neutral_zero_evidence`, `invalid_empty_url`).
  15. `notes`: Technical implementation context.

- **Test Scenarios Covered**:
  1. **Exact-Match Phishing Hit**: Known phishing URL and domain exact matching (`expected_hash_matched: true, expected_hash_category: "known_phishing"`).
  2. **Exact-Match Benign Hit**: Internal audited service endpoint (`expected_hash_matched: true, expected_hash_category: "known_benign"`). Algorithmic indicator only; never proof of safety.
  3. **Exact-Match Non-Match**: Unknown URLs emitting `expected_hash_matched: false`.
  4. **Lookalike Typosquatting Distance**:
     - Single deletion ($k = 1$): `apexbnk.test` vs `apexbank`.
     - Single substitution ($k = 1$): `nexuscl0ud.test` vs `nexuscloud`.
     - Adjacent transposition ($k = 1$, OSA): `starligthpay.test` vs `starlightpay`.
     - Two edits ($k = 2$): `vortxmaill.test` vs `vortexmail`.
     - Reference brand identity ($k = 0$): `apexbank.test` matching brand label with zero edits (`expected_is_typosquat: false`).
     - Distance exceeds threshold ($k \ge 3$): `apexcooperativeunion.test` emitting `expected_is_typosquat: false`.
  5. **Trie Multi-Category Keyword Matching**: Verifies token detection across `hostname`, `path`, and `query`.
  6. **Neutral Clean URLs**: Verifies that standard neutral URLs trigger zero DSA hits (`expected_hash_matched: false`, `expected_is_typosquat: false`, `expected_trie_categories: none`).
  7. **Input Validation Rejections**: Pre-engine input validator rejects empty strings, malformed hosts, unsupported schemes (`ftp://`), embedded userinfo credentials (`user:pass@host`), and overlength URLs (`expected_input_valid: false`).

---

## 4. Validation & Automated Quality Assurance

All synthetic fixtures are deterministically validated using `scripts/data/validate_synthetic_data.py`:
- **Schema & Formatting**: Enforces strict header definitions, column counts, and unique fixture IDs across all 4 fixture files.
- **Reserved Namespaces**: Validates that all domains strictly use reserved testing namespaces (`.test`, `.invalid`, `.example`, `localhost`).
- **Policy Verdict Rejection**: Rejects any ambiguous policy classification verdicts (`flagged_suspicious`, `clean_allowlist`, `authentic_brand`).
- **Semantic Hash Consistency**:
  - Every case with `expected_hash_matched: true` is verified against explicit records in `hash_indicators.csv`, checking category and match type.
  - Every case with `expected_hash_matched: false` is verified to ensure neither its URL nor its domain appears in `hash_indicators.csv`.
- **Semantic Trie Category Containment**:
  - Every expected Trie category in a test case is verified to be supported by at least one actual matching token present in the URL (`hostname`, `path`, or `query`) from `trie_vocabulary.csv`.
  - Cases expecting `none` are verified to contain zero matching tokens from `trie_vocabulary.csv`.
- **Semantic String Distance Verification**:
  - Computes restricted Damerau–Levenshtein (OSA) distance between extracted registrable labels and reference brand names.
  - Verifies that `expected_edit_distance` matches the actual OSA distance.
  - Verifies that `expected_is_typosquat` is strictly true for $1 \le k \le 2$ and false for $k = 0$ or $k \ge 3$.
- **Cross-Fixture Referential Integrity**: Confirms all referenced candidate brands exist in `reference_domains.csv`.
- **Cryptographic Checksums**: Verifies deterministic SHA-256 digests across all fixture files.
