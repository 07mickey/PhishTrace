# PhishTrace — Dataset Governance, Architecture & Provenance (Member 3)

## 1. Overview & M3 Responsibilities

This directory contains the canonical dataset specifications, schemas, manifests, and data governance policies for **PhishTrace**.

Within the PhishTrace project, dataset responsibilities are assigned to **Member 3 (M3)**:
- **Synthetic Test Fixture Authoring**: Developing robust, fully synthetic test fixtures using RFC 2606 / RFC 6761 reserved namespaces (`.test`, `.invalid`) and fictional entities to thoroughly exercise algorithmic edge cases.
- **Data Cleaning & Normalization**: Standardizing URL representations, domain segmentation, case normalization, and lexical cleanup.
- **Integrity & Validation**: Enforcing strict CSV schemas, deterministic SHA-256 digests, unique fixture IDs, and referential integrity via automated validation scripts (`scripts/data/validate_synthetic_data.py`).
- **Provenance & Licensing Documentation**: Maintaining comprehensive provenance records, distinguishing historical external research from active synthetic fixtures.
- **Evaluation & Engine Coordination**: Providing clean, standardized canonical CSV exports and test fixtures that align with the C++ engine contract (`PhishTrace_Backend/docs/DSA_ENGINE_INTERFACE.md`) without claiming real-world threat detection accuracy.

### Current Operational Mandate: Synthetic-Only Transition
PhishTrace operates under a **strictly synthetic-only data policy** for detector-development fixtures and pipeline testing:
- **Zero Third-Party Data Dependency**: The project does not download, import, redistribute, or rely on third-party phishing datasets (such as PhiUSIIL or PhishVN) or external suffix lists (such as the live Mozilla Public Suffix List).
- **Reserved Testing Namespaces Only**: All test fixtures use RFC 2606 / RFC 6761 reserved top-level domains (`.test`, `.invalid`, `.example`, `.localhost`) and fictional brand/organization names.
- **Software Testing Scope**: All fixture data exists solely to verify deterministic algorithmic execution (exact hash lookups, restricted Damerau–Levenshtein distance, multi-pattern Trie token extraction, and input validation). They do NOT represent real threat intelligence, live malicious sites, verified benign sites, or a real-world detection benchmark.
- **Historical Source Notes**: Prior research into third-party datasets is archived locally for historical provenance and governance records (`data/reports/`, `data/reference/`), but those external datasets are excluded from Git via `data/.gitignore` and are not required by the project.

---

## 2. Directory Layout & Lifecycle Architecture

To maintain strict traceability, test isolation, and transparency, the `data/` subsystem follows this layout:

```text
data/
├── README.md                      # Architecture, governance policies, and lifecycle documentation (this file)
├── SCHEMAS.md                     # Column-level CSV contracts, validation rules, and schema mappings
├── SOURCES.md                     # Historical source provenance and synthetic-only transition documentation
├── .gitignore                     # Ignores local raw data, processed corpora, and historical reports
├── manifest.template.json         # Standardized metadata manifest template
├── synthetic/                     # Authoritative synthetic test fixture suite (committed)
│   ├── README.md                  # Scope, reserved namespace rules, and testing disclaimer
│   ├── hash_indicators.csv        # Synthetic exact-match hash indicators (.test) for URL/domain lookup
│   ├── detector_cases.csv         # Synthetic test cases for exact matches, non-matches, typosquats, trie tokens, invalid inputs
│   ├── reference_domains.csv      # Fictional reference brand domains (.test) for Damerau–Levenshtein distance testing
│   └── trie_vocabulary.csv        # Synthetic keyword/token dictionary across 5 engine categories
├── reports/                       # (Local historical archive, git-ignored) Third-party evaluation audits
└── reference/                     # (Local historical archive, git-ignored) Historical reference notes
```

### Synthetic-Only Test Pipeline

```text
┌──────────────────────────┐       ┌───────────────────────────────┐       ┌───────────────────────────────┐
│   Synthetic Fixtures     │ ───►  │ Validation & Integrity Suite  │ ───►  │ Engine Verification & Tests   │
│  (`data/synthetic/`)     │       │ (`validate_synthetic_data.py`)│       │ (`scripts/data/tests/`)       │
│  - RFC 2606 reserved TLDs│       │ - Header & schema enforcement │       │ - C++ Engine contract fixtures│
│  - Fictional brands/URIs │       │ - Referential integrity       │       │ - Damerau-Levenshtein tests   │
│  - Deterministic CSVs    │       │ - Deterministic SHA-256 sums  │       │ - Trie token & hash checks    │
└──────────────────────────┘       └───────────────────────────────┘       └───────────────────────────────┘
```

1. **Authoring**: Test fixtures are authored specifically for PhishTrace using reserved test domains (`.test`, `.invalid`) and fictional organizations.
2. **Automated Validation**: `scripts/data/validate_synthetic_data.py` validates column headers, non-empty fields, reserved namespace compliance, referential integrity between test cases and reference domains, unique IDs, and SHA-256 checksums.
3. **Automated Testing**: Unit test suites under `scripts/data/tests/` verify both valid fixtures and rejection of malformed data without internet access.
4. **Engine Alignment**: Fixtures mirror the exact data structures and enums specified in `DSA_ENGINE_INTERFACE.md`.

---

## 3. Core Datasets & Algorithmic Roles

Each dataset in PhishTrace serves a distinct, mathematically bounded purpose within the detection pipeline:

### 1. Phishing Indicators (`phishing_indicators.csv`)
- **Algorithmic Role**: Hash-Table Exact Matching ($O(1)$ lookup).
- **Target Subsystem**: C++ `hash_table_lookup` component.
- **Engine Output Mapping**: When matched, emits `matched: true, dataset_category: "known_phishing"`.
- **Content**: Exact canonical URLs (`target_type: "url_exact"`) and fully qualified domain names (`target_type: "domain_exact"`) verified as malicious phishing sites.

### 2. Verified Exact-Match Benign Indicators (`verified_benign_indicators.csv`)
- **Algorithmic Role**: Fast allowlist exact matching ($O(1)$ lookup).
- **Target Subsystem**: C++ `hash_table_lookup` component.
- **Engine Output Mapping**: When matched, emits `matched: true, dataset_category: "known_benign"`.
- **Strict Scope & Justification**: *See Section 5 for mandatory justification and limitations.* Only mission-critical infrastructure and verified static endpoints belong here. It is never an automatic trust list for popular domains.

### 3. Reference Domains for Typosquatting Comparisons (`reference_brands.csv`)
- **Algorithmic Role**: Restricted Damerau–Levenshtein (Optimal String Alignment / OSA) comparison.
- **Target Subsystem**: C++ `levenshtein_analysis` component.
- **Engine Output Mapping**: Emits `closest_candidate`, `edit_distance`, `similarity_ratio`, and `is_typosquat_candidate = true` when $1 \le k \le 2$.
- **Content**: High-value, frequently targeted brand domains (financial institutions, cloud authentication, payment gateways, e-commerce) and their extracted registrable second-level labels.

### 4. Trie Suspicious-Pattern Vocabulary (`trie_vocabulary.csv`)
- **Algorithmic Role**: Multi-pattern Prefix Tree token matching ($O(m)$ where $m$ is token length).
- **Target Subsystem**: C++ `trie_matches` component.
- **Engine Output Mapping**: Emits token hits with categories (`brand_name`, `credential_action`, `urgency_keyword`, `security_token`, `generic`).
- **Content**: Lexical tokens commonly observed in phishing lures, segmented by risk category and token delimiter boundaries.

### 5. Labelled Evaluation Corpus (`evaluation_corpus.csv`)
- **Algorithmic Role**: Independent, empirical performance benchmarking.
- **Target Subsystem**: Offline Python evaluation runner and robustness test suite.
- **Evaluation Output**: Precision, Recall, F1-Score, False-Positive Rate, and execution latency.
- **Content**: Balanced, verified positive (phishing) and negative (benign) URLs held completely isolated from operational lookup tables.

---

## 4. Phishing Indicators vs. Typosquatting Reference Domains

A foundational principle of PhishTrace is the strict conceptual and operational separation between **phishing indicators** and **typosquatting reference domains**. Conflating these two collections leads to catastrophic detection errors.

| Dimension | Phishing Indicators (`phishing_indicators.csv`) | Typosquatting Reference Domains (`reference_brands.csv`) |
| :--- | :--- | :--- |
| **Semantic Meaning** | Verified malicious entities (known bad actors). | Legitimate, highly trusted organizations (target victims). |
| **Data Structure** | Hash Table (`std::unordered_set<std::string>`). | Candidate array for Damerau–Levenshtein OSA distance. |
| **Matching Logic** | Exact match ($k = 0$) on URL or FQDN. | Near-neighbor string distance ($1 \le k \le 2$) on registrable domain label. |
| **Exact Match ($k=0$) Meaning** | **Confirmed Phishing** $\rightarrow$ Flag immediately as high-risk threat. | **Authentic Brand** $\rightarrow$ Host matches legitimate identity; NOT a typosquat. |
| **Near Match ($k=1, 2$) Meaning** | Irrelevant; partial match against known phishing URLs does not indicate malice. | **Impersonation Suspected** $\rightarrow$ High-risk lookalike imitating legitimate brand. |
| **False-Positive Consequence of Conflation** | If a brand domain is placed here, legitimate user visits to authentic sites get blocked. | If a phishing domain is placed here, lookalike algorithms will measure similarity to malicious URLs rather than genuine brands. |

---

## 5. Rules for Verified Exact-Match Benign Indicators

The presence of a `verified_benign_indicators.csv` table is subject to strict engineering safeguards:

1. **Absence of Phishing Match is Never Proof of Safety**:
   - The absence of a URL in `phishing_indicators.csv` indicates only that the URL was not in the reference database at retrieval time.
   - Newly minted zero-day phishing campaigns never appear in static lists. The engine must report `unclassified` or `no_evidence_detected`, never `safe`.
2. **Popularity Does Not Imply Benign Status**:
   - High traffic ranking (e.g., top Alexa or Tranco sites) **must never** be used as an automated justification for marking a domain as `verified_benign`.
   - High-reputation platforms (e.g., cloud hosts, content distribution networks, code repositories, document-sharing platforms) are routinely abused to host phishing landing pages via subdomains, path routes, or open redirects.
3. **Mandatory Scope & Inclusion Criteria**:
   - Only explicitly audited, immutable infrastructure domains with no open user-content hosting (or specific authoritative service endpoints) may be considered for exact-match benign categorization.
   - Every entry must carry an audited business justification, audit date, auditor identifier, and mandatory re-verification interval (e.g., 90 days).
   - If suitable data cannot be verified with high confidence, the benign indicators table will remain empty or omitted from active C++ compilation.

---

## 6. Data Governance, Provenance, and Hygiene Rules

### Rule 1: Immutable Provenance Tracking
Every ingested data file must have an accompanying manifest matching `data/manifest.template.json`. The manifest must record:
- Canonical dataset version (e.g., `2026-10-phish-v1`)
- Upstream provider name and authoritative source URL
- Applicable license, terms of use, and redistribution constraints
- Exact retrieval date and UTC timestamp
- Verified record count after cleaning
- SHA-256 cryptographic checksum of the canonical CSV file
- Schema contract version and normalization pipeline version
- Explicitly documented known limitations and biases

### Rule 2: Strict Licensing & Redistribution Compliance
- Open data sources (e.g., public research feeds, MIT/CC-licensed sets) may be stored and processed within repository pipelines.
- Data subject to terms prohibiting direct redistribution must be downloaded via reproducible local fetch scripts (`scripts/fetch_data.py`) rather than committed to the public Git repository.
- No commercial or restricted feed data may be committed without explicit license confirmation.

### Rule 3: Canonical URL & Hostname Normalization
Before insertion into processed tables, all data must undergo deterministic normalization:
- **Case Folding**: All hostnames and schemes are lowercased (ASCII).
- **Scheme Handling**: Standardize on `http://` or `https://`; strip default ports (`:80`, `:443`).
- **Trailing Slashes**: Normalize URL root paths (e.g., `https://example.com/` vs `https://example.com`).
- **Punycode / IDN**: Internationalized Domain Names (IDNs) must be converted to standard Punycode (`xn--...`) to detect homograph attacks.
- **Delimiter Cleaning**: Remove leading/trailing whitespace, non-printable ASCII characters, and fragment identifiers (`#...`) which are not sent to HTTP servers.
- **Registrable Label Extraction**: Suffixes must be segmented according to the MVP multi-label suffix table (`.co.uk`, `.com.au`, `.edu.in`, `.com`, `.org`, etc.) documented in `DSA_ENGINE_INTERFACE.md`.

### Rule 4: Deterministic Deduplication
- Duplicate indicators within the same category must be purged.
- If identical URLs or hostnames appear across multiple feeds, prioritize the earliest verified observation or merge provenance metadata without duplicating the operational entry.

### Rule 5: Strict Isolation of Evaluation Data (Anti-Leakage Mandate)
- **Zero-Overlap Guarantee**: No indicator in `data/evaluation/evaluation_corpus.csv` may exist in `phishing_indicators.csv`, `verified_benign_indicators.csv`, or `reference_brands.csv`.
- **Automated Collision Audit**: Prior to running any evaluation or generating C++ engine headers, an automated script must perform an exact set intersection check:
  $$\text{Overlap} = \text{EvaluationSet} \cap (\text{PhishingIndicators} \cup \text{BenignIndicators} \cup \text{ReferenceBrands}) = \emptyset$$
  If $|\text{Overlap}| > 0$, the build/evaluation pipeline must terminate with a fatal error.
- **Reporting Integrity**: Evaluation metrics (Precision, Recall, F1, False-Positive Rate) must reflect true out-of-sample generalization. Performance scores must never be fabricated, simulated, or optimized through data leakage.

---

## 7. Coordination with C++ Engine (`DSA_ENGINE_INTERFACE.md`)

All canonical schemas in `data/` map directly to the technical requirements in `PhishTrace_Backend/docs/DSA_ENGINE_INTERFACE.md`:

| Canonical File | Generated Engine Header | C++ Data Structure | Primary Section in Spec |
| :--- | :--- | :--- | :--- |
| `phishing_indicators.csv` | `engine/include/generated_datasets.hpp` | `std::unordered_set<std::string>` | Section 4 & 5.2 (`hash_table_lookup`) |
| `verified_benign_indicators.csv` | `engine/include/generated_datasets.hpp` | `std::unordered_set<std::string>` | Section 4 & 5.2 (`hash_table_lookup`) |
| `reference_brands.csv` | `engine/include/generated_datasets.hpp` | `std::vector<BrandEntry>` | Section 4 & 5.3 (`levenshtein_analysis`) |
| `trie_vocabulary.csv` | `engine/include/generated_datasets.hpp` | Trie Root Node (`TrieNode`) | Section 4 & 5.1 (`trie_matches`) |
| `evaluation_corpus.csv` | *(Not compiled into engine)* | Python Test Fixtures | Section 7 & Root `README.md` Evaluation |

Rebuilding the compiled static datasets requires running `scripts/generate_engine_datasets.py` and recompiling the C++ binary (`phishtrace_engine`).
