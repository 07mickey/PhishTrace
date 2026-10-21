# PhishTrace — Canonical Dataset Schemas & Column Contracts

## 1. Overview & General Formatting Specifications

This document defines the canonical CSV schemas for all processed datasets in PhishTrace. These schemas serve as the contract between raw data curation (Member 3), the C++ engine code generation pipeline (`scripts/generate_engine_datasets.py`), and the Python evaluation suite.

### File Format Standards
- **Standard**: RFC 4180 compliant CSV.
- **Character Encoding**: UTF-8 without Byte Order Mark (BOM).
- **Line Terminology**: Unix line feeds (`LF`, `\n`).
- **Header Row**: Mandatory single header row on line 1 containing exact snake_case column names.
- **Quoting Rules**: Fields containing commas, quotation marks, or whitespace must be enclosed in double quotes (`"`). Literal double quotes within fields must be escaped with an additional double quote (`""`).
- **Null / Missing Value Representation**: Where permitted, missing values are represented as empty strings (`""` or adjacent delimiters `,,`). Literal tokens like `"NULL"`, `"None"`, `"NaN"`, or `"-"` are prohibited unless explicitly specified.
- **Example Data Policy**: In accordance with project integrity standards, these schema contracts define column types and validation rules only; no real records or fabricated example rows are introduced into this specification.

---

## 2. Schema 1: Phishing Indicators (`phishing_indicators.csv`)

### Purpose & Engine Target
Provides verified malicious URLs and hostnames for the C++ engine's hash table exact-match lookup component (`evidence.hash_table_lookup`). When matched, the engine returns `matched: true`, `target_type: "url_exact"` or `"domain_exact"`, and `dataset_category: "known_phishing"`.

### Column Contract

| Column Name | Type | Required | Missing Permitted | Meaning & Rationale | Validation Rules |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `indicator_id` | String | Yes | No | Unique deterministic identifier for the indicator record within PhishTrace. | Non-empty ASCII string matching regex `^[a-f0-9]{16,64}$` (hex digest of normalized indicator value) or UUID format `^[0-9a-f-]{36}$`. Max length: 64 chars. |
| `indicator_type` | Enum | Yes | No | Target entity type matching the C++ engine's `target_type` field. | Must strictly equal either `url_exact` or `domain_exact`. |
| `indicator_value` | String | Yes | No | The normalized URL or lowercase FQDN. | If `indicator_type == "url_exact"`: valid canonical URL matching `^https?://[^\s/$.?#].[^\s]*$`, min length 1, max length 2048 chars.<br>If `indicator_type == "domain_exact"`: lowercase FQDN matching `^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)+$`, no trailing dot, no port, min length 3, max length 253 chars. |
| `source_feed` | String | Yes | No | Authoritative name or provider of the threat feed. | Non-empty alphanumeric string matching `^[A-Za-z0-9_-]{2,64}$` (e.g. `phishtank`, `openphish`, `urlhaus`). |
| `source_record_id` | String | No | Yes | Original identifier assigned by the upstream feed, preserving provenance. | ASCII string matching `^[A-Za-z0-9._-]{1,128}$` or empty string if upstream does not provide individual IDs. |
| `first_observed_utc` | DateTime | Yes | No | Timestamp when the indicator was first observed or published by the source. | ISO 8601 UTC format: `^20[0-9]{2}-(0[1-9]|1[0-2])-(0[1-9]|[12][0-9]|3[01])T([01][0-9]|2[0-3]):[0-5][0-9]:[0-5][0-9]Z$`. |
| `confidence_score` | Float | No | Yes | Source-reported confidence in the phishing classification. | Float in range `0.00` to `1.00` formatted with up to 2 decimal places, or empty string if not reported by source feed. Never fabricated or imputed. |
| `target_brand` | String | No | Yes | Targeted entity or brand name if identified by threat intelligence. | Lowercase alphanumeric string with hyphens: `^[a-z0-9-]{1,64}$` or empty string if unknown. |
| `status` | Enum | Yes | No | Operational status of the indicator. | Must strictly equal `active` or `archived`. |

---

## 3. Schema 2: Verified Exact-Match Benign Indicators (`verified_benign_indicators.csv`)

### Purpose, Justification & Strict Limitations
Provides an exact-match allowlist for high-integrity, static endpoints evaluated by the C++ engine's hash table component (`evidence.hash_table_lookup`). When matched, the engine returns `matched: true`, `target_type: "url_exact"` or `"domain_exact"`, and `dataset_category: "known_benign"`.

> **Mandatory Policy Restrictions**:
> 1. **Popularity $\ne$ Benign**: Popular domains (e.g., top Alexa or Tranco ranks) **must never** be automatically included in this table. Cloud hosting providers, file-sharing platforms, and code hosts are frequently used to host active phishing attacks.
> 2. **Absence of Match $\ne$ Safe**: The absence of a URL in the phishing indicator table must never result in adding it here.
> 3. **Audit Requirement**: Every entry requires an audited business justification, named verifier, and scheduled review date. If suitable high-confidence data is unavailable, this table remains unpopulated.

### Column Contract

| Column Name | Type | Required | Missing Permitted | Meaning & Rationale | Validation Rules |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `indicator_id` | String | Yes | No | Unique deterministic identifier for the benign indicator record. | Non-empty ASCII string matching regex `^[a-f0-9]{16,64}$` or UUID format `^[0-9a-f-]{36}$`. Max length: 64 chars. |
| `indicator_type` | Enum | Yes | No | Target entity type matching C++ engine's `target_type`. | Must strictly equal either `url_exact` or `domain_exact`. |
| `indicator_value` | String | Yes | No | The normalized URL or lowercase FQDN. | Canonical URL (max length 2048) or lowercase FQDN (max length 253), without trailing dot or port numbers. |
| `source_corpus` | String | Yes | No | Authoritative corpus or institutional authority validating benign status. | Non-empty string matching `^[A-Za-z0-9_-]{2,64}$`. |
| `justification` | String | Yes | No | Concrete documented reason for exact-match allowlisting. | Non-empty explanatory text, min 10 chars, max 255 chars (e.g., `"root certificate authority ocsp verification endpoint"`). |
| `verification_date_utc` | DateTime | Yes | No | Timestamp when the entry was audited and approved. | ISO 8601 UTC format: `^20[0-9]{2}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z$`. |
| `verified_by` | String | Yes | No | Team member or auditor responsible for verifying this record. | Non-empty identifier matching `^[A-Za-z0-9._-]{2,64}$`. |
| `review_cycle_days` | Integer | Yes | No | Maximum validity duration before mandatory re-audit. | Positive integer between `30` and `365`. |

---

## 4. Schema 3: Typosquatting Reference Domains (`reference_brands.csv`)

### Purpose & Engine Target
Provides the approved corpus of high-value brands against which incoming domains are evaluated using the restricted Damerau–Levenshtein (Optimal String Alignment / OSA) algorithm (`evidence.levenshtein_analysis`). When an incoming registrable domain is within distance $1 \le k \le 2$ of an entry, the engine flags `is_typosquat_candidate = true` and reports the closest candidate.

> **Operational Distinction**:
> Entries in this table represent **authentic legitimate targets** (e.g., `paypal`, `microsoft`, `chase`), NOT phishing domains. An exact match ($k=0$) confirms that the analyzed domain matches the authentic brand identity, whereas $1 \le k \le 2$ flags potential impersonation.

### Column Contract

| Column Name | Type | Required | Missing Permitted | Meaning & Rationale | Validation Rules |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `brand_id` | String | Yes | No | Canonical alphanumeric slug identifying the brand entity. | Lowercase ASCII matching `^[a-z0-9_-]{2,64}$` (e.g. `paypal`, `microsoft`, `apple`). |
| `brand_name` | String | Yes | No | Official commercial name of the organization or brand. | Non-empty string, min length 2, max length 128 chars (e.g. `"PayPal"`, `"Microsoft Corporation"`). |
| `canonical_domain` | String | Yes | No | Primary official fully qualified domain name. | Valid FQDN matching `^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)+$`, lowercase, max 253 chars (e.g. `paypal.com`). |
| `registrable_label` | String | Yes | No | The core second-level domain label evaluated by Damerau–Levenshtein. | Lowercase single-label alphanumeric string matching `^[a-z0-9-]{2,63}$` (e.g. `paypal`, `microsoft`). Must not contain dots. |
| `industry_sector` | Enum | Yes | No | Targeted market sector for risk weighting and contextual explanation. | Must strictly equal one of: `financial_services`, `cloud_identity`, `ecommerce`, `social_media`, `telecommunications`, `cryptocurrency`, `government`, `generic`. |
| `ranking_reference` | String | No | Yes | Source ranking list from which brand popularity was referenced. | Alphanumeric string matching `^[A-Za-z0-9._-]{2,64}$` (e.g. `tranco_top_10k`) or empty string. |
| `ranking_position` | Integer | No | Yes | Position on reference popularity list if applicable. | Positive integer $\ge 1$ or empty string. |
| `active_monitoring` | Boolean | Yes | No | Whether this brand is currently compiled into active engine string-distance arrays. | Must strictly equal `true` or `false`. |

---

## 5. Schema 4: Trie Suspicious-Pattern Vocabulary (`trie_vocabulary.csv`)

### Purpose & Engine Target
Provides the token keyword vocabulary for prefix-tree pattern matching (`evidence.trie_matches`). The C++ engine tokenizes URL components on standard delimiters (`.`, `-`, `_`, `/`, `?`, `=`, `&`, `@`) and matches tokens against this vocabulary.

### Column Contract

| Column Name | Type | Required | Missing Permitted | Meaning & Rationale | Validation Rules |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `token_id` | String | Yes | No | Unique identifier for the vocabulary token. | Non-empty string matching `^[a-z0-9_-]{2,64}$`. |
| `token_value` | String | Yes | No | Exact lowercase string pattern stored in Trie nodes. | Lowercase ASCII matching `^[a-z0-9-]{2,64}$`. Must not contain whitespace, slashes, or delimiters. |
| `category` | Enum | Yes | No | Pattern category matching the C++ engine's `category` enum in `trie_matches`. | Must strictly equal one of the five engine enum values:<br>- `brand_name`<br>- `credential_action`<br>- `urgency_keyword`<br>- `security_token`<br>- `generic` |
| `target_component` | Enum | Yes | No | URL component(s) where token matching is evaluated. | Must strictly equal one of:<br>- `hostname`<br>- `path`<br>- `query`<br>- `any` |
| `risk_weight` | Enum | Yes | No | Indicator weight used by Python backend during evidence synthesis. | Must strictly equal `low`, `medium`, or `high`. |
| `description` | String | Yes | No | Documented explanation of why this token indicates phishing risk. | Non-empty string, min length 5, max length 255 chars. |

---

## 6. Schema 5: Labelled Evaluation Corpus (`evaluation_corpus.csv`)

### Purpose & Engine Target
An independent, ground-truth labeled test corpus used exclusively by the evaluation harness to compute **Precision, Recall, F1-Score, False-Positive Rate, and Execution Latency**. It is **never** compiled into the C++ engine lookup tables.

### Column Contract

| Column Name | Type | Required | Missing Permitted | Meaning & Rationale | Validation Rules |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `sample_id` | String | Yes | No | Unique deterministic identifier for the evaluation sample. | Non-empty ASCII string matching regex `^[a-f0-9]{16,64}$` or UUID format `^[0-9a-f-]{36}$`. |
| `url` | String | Yes | No | Normalized canonical evaluation URL. | Valid URL matching `^https?://[^\s/$.?#].[^\s]*$`, min length 1, max length 2048 chars. |
| `hostname` | String | Yes | No | Extracted lowercase hostname. | Lowercase FQDN without port or trailing dot, min length 3, max length 253 chars. |
| `ground_truth_label` | Enum | Yes | No | Source-provided classification label used as an evaluation reference; has not been independently reverified by PhishTrace. | Must strictly equal either `phishing` or `legitimate`. |
| `source_dataset` | String | Yes | No | Name of authoritative collection source for this sample. | Non-empty string matching `^[A-Za-z0-9._-]{2,64}$`. |
| `source_sample_id` | String | No | Yes | Deterministic locator or upstream dataset record ID. | String matching `^[A-Za-z0-9._-]{1,128}$` or empty string. |
| `collection_date_utc` | DateTime | No | Yes | Date when this sample was captured (if provided by source). | ISO 8601 UTC format: `^20[0-9]{2}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z$` or empty string if not recorded per-row (captured at dataset manifest level; never fabricated). |
| `verification_method` | Enum | Yes | No | Method used to verify ground-truth label accuracy. | Must strictly equal one of:<br>- `source_dataset_label_not_independently_reverified` (Label provided directly by upstream source dataset; not independently reverified by PhishTrace today)<br>- `manual_expert_review`<br>- `third_party_consensus`<br>- `registrar_takedown`<br>- `active_benign_crawl` |
| `split_category` | Enum | Yes | No | Dataset split designation. | Must strictly equal one of:<br>- `unsplit_candidate`<br>- `development`<br>- `validation`<br>- `test`<br>- `robustness_variant` |
| `notes` | String | No | Yes | Additional documentation (e.g., specific variation type applied for robustness testing). | String max length 255 chars or empty string. |

---

## 7. Comparison Against C++ Engine Interface (`DSA_ENGINE_INTERFACE.md`)

The proposed CSV schemas map directly to the technical specifications defined in `PhishTrace_Backend/docs/DSA_ENGINE_INTERFACE.md`:

| Engine Interface Field | Interface Specification in C++ | Corresponding CSV Column in Proposed Contract | Compatibility Status |
| :--- | :--- | :--- | :--- |
| `evidence.hash_table_lookup.matched` | `bool` | Inferred dynamically from table lookup match | Fully Compatible |
| `evidence.hash_table_lookup.target_type` | Enum: `"url_exact"`, `"domain_exact"`, `null` | `phishing_indicators.csv: indicator_type`<br>`verified_benign_indicators.csv: indicator_type` | Exact Match |
| `evidence.hash_table_lookup.dataset_category` | Enum: `"known_phishing"`, `"known_benign"`, `null` | Derived directly from table identity (`phishing_indicators` vs `verified_benign_indicators`) | Exact Match |
| `evidence.hash_table_lookup.matched_key` | `std::string` | `indicator_value` | Exact Match |
| `evidence.levenshtein_analysis.closest_candidate` | `std::string` or `null` | `reference_brands.csv: canonical_domain` | Exact Match |
| `evidence.levenshtein_analysis.threshold_used` | Integer: `2` (hardcoded OSA constraint) | Evaluated against `reference_brands.csv: registrable_label` | Exact Match |
| `evidence.trie_matches[].pattern` | `std::string` | `trie_vocabulary.csv: token_value` | Exact Match |
| `evidence.trie_matches[].category` | Enum: `"brand_name"`, `"credential_action"`, `"urgency_keyword"`, `"security_token"`, `"generic"` | `trie_vocabulary.csv: category` (exact 5 enums matched) | Exact Match |
| `evidence.trie_matches[].matched_in` | Enum: `"hostname"`, `"path"`, `"query"` | Governed by `trie_vocabulary.csv: target_component` | Exact Match |

---

## 8. Data Leakage Prevention: Evaluation Overlap Audit Protocol

To ensure valid evaluation without artificial score inflation, the evaluation corpus must be strictly separated from all detection engine data.

### Formal Verification Protocol
Prior to any evaluation run or C++ header compilation, an automated validation script (`scripts/verify_dataset_integrity.py`) executes the following set operations:

1. **Indicator Extraction**:
   - Let $S_{\text{eval\_urls}} = \{ \text{url} \in \text{evaluation\_corpus} \}$
   - Let $S_{\text{eval\_hosts}} = \{ \text{hostname} \in \text{evaluation\_corpus} \}$
   - Let $S_{\text{phish\_urls}} = \{ \text{indicator\_value} \mid \text{indicator\_type} = \text{"url\_exact"} \in \text{phishing\_indicators} \}$
   - Let $S_{\text{phish\_hosts}} = \{ \text{indicator\_value} \mid \text{indicator\_type} = \text{"domain\_exact"} \in \text{phishing\_indicators} \}$
   - Let $S_{\text{benign\_urls}} = \{ \text{indicator\_value} \mid \text{indicator\_type} = \text{"url\_exact"} \in \text{verified\_benign\_indicators} \}$
   - Let $S_{\text{benign\_hosts}} = \{ \text{indicator\_value} \mid \text{indicator\_type} = \text{"domain\_exact"} \in \text{verified\_benign\_indicators} \}$

2. **Intersection Checks**:
   - $\text{URL Overlap} = S_{\text{eval\_urls}} \cap (S_{\text{phish\_urls}} \cup S_{\text{benign\_urls}})$
   - $\text{Hostname Overlap} = S_{\text{eval\_hosts}} \cap (S_{\text{phish\_hosts}} \cup S_{\text{benign\_hosts}})$

3. **Pass / Fail Criteria**:
   - If $|\text{URL Overlap}| > 0$ or $|\text{Hostname Overlap}| > 0$, the integrity audit **FAILS**.
   - The script outputs a detailed discrepancy log listing every overlapping indicator.
   - The build process terminates with exit code `1`.
