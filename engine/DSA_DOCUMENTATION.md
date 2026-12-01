# PhishTrace — DSA Algorithm Documentation

**Role:** Member 4 — DSA Algorithm Developer & Evaluation Engineer  
**Technologies:** C++ (C++17, MSVC 19), Python 3.15, Data Structures & Algorithms  
**Project:** PhishTrace: Explainable Phishing URL Detection and Robustness Testing  
**Document version:** October 2026

---

## Table of Contents

1. [Project Overview](#1-project-overview)
2. [System Architecture](#2-system-architecture)
3. [Algorithm 1 — Trie-Based Pattern Matching](#3-algorithm-1--trie-based-pattern-matching)
4. [Algorithm 2 — Hash-Table Threat Intelligence Lookup](#4-algorithm-2--hash-table-threat-intelligence-lookup)
5. [Algorithm 3 — Levenshtein Edit Distance](#5-algorithm-3--levenshtein-edit-distance)
6. [URL Parser & Percent-Decoding](#6-url-parser--percent-decoding)
7. [Combined Detection Engine (Version 4)](#7-combined-detection-engine-version-4)
8. [Test Coverage](#8-test-coverage)
9. [Evaluation Methodology](#9-evaluation-methodology)
10. [Measured Results](#10-measured-results)
11. [Robustness Testing](#11-robustness-testing)
12. [Known Limitations](#12-known-limitations)
13. [Data File Formats](#13-data-file-formats)
14. [Build & Run Instructions](#14-build--run-instructions)

---

## 1. Project Overview

PhishTrace uses classical DSA techniques—not machine learning—to detect phishing URLs. The C++ engine examines structural signals in a URL: keyword patterns in the path, exact matches against threat feed blacklists, and edit-distance similarity to known legitimate brand names. All three algorithms run in sub-millisecond time and return explainable evidence rather than a black-box score.

The engine exposes a JSON interface consumed by the Flask backend (Member 2) to drive the web UI.

---

## 2. System Architecture

```
Input URL (raw string)
        │
        ▼
┌─────────────────────┐
│   URL Parser        │   Extracts: scheme, host, port, path,
│   (url_parser.cpp)  │   query, fragment. Decodes percent-
│                     │   encoded path and query safely.
└──────────┬──────────┘
           │
     ┌─────┴──────────────────┐
     │                        │
     ▼                        ▼                        ▼
┌──────────────┐    ┌──────────────────┐    ┌───────────────────┐
│  Trie Engine │    │  Hash-Table      │    │ Levenshtein Engine│
│  (trie.cpp)  │    │  (hash_lookup    │    │ (edit_distance    │
│              │    │   .cpp)          │    │  .cpp)            │
│ Keyword scan │    │ Blacklist lookup │    │ Typosquatting and │
│ over host,   │    │ multi-tier:      │    │ brand-imperson-   │
│ path, query  │    │ URL→host→domain  │    │ ation detection   │
└──────┬───────┘    └───────┬──────────┘    └────────┬──────────┘
       │                    │                         │
       └────────────────────┴─────────────────────────┘
                            │
                            ▼
               ┌────────────────────────┐
               │  JSON Serialization    │
               │  (json_helper.h)       │
               │  stdout → Flask / CLI  │
               └────────────────────────┘
```

**Operational modes:**
- `--json` — reads a JSON payload from stdin, writes JSON to stdout (primary mode for Flask IPC).
- `--url <URL>` — analyses a single URL from the CLI argument.
- `--batch <in> <out>` — processes a newline-delimited file of URLs.

**Algorithm versions selectable via `--version`:**

| Version | Algorithms active |
|---------|-------------------|
| 1 | Trie only |
| 2 | Hash table only |
| 3 | Trie + Hash table |
| **4** | **Trie + Hash table + Levenshtein** (production default) |

---

## 3. Algorithm 1 — Trie-Based Pattern Matching

**Source files:** [`src/trie.h`](src/trie.h), [`src/trie.cpp`](src/trie.cpp)

### 3.1 What is a Trie?

A Trie (prefix tree) is a tree-shaped data structure where each edge corresponds to one character and each node represents a string prefix. A node marked `is_terminal = true` records a complete pattern (e.g., `"login"`).

Storing patterns in a Trie allows the engine to scan arbitrary URL text efficiently: starting from every offset $i$ in the text, it descends the Trie edge by edge. The scan terminates (backtracks) as soon as no edge matches the next character, so unrelated substrings are rejected quickly. Substring matching uses this sliding-window traversal over the Trie ($O(L \cdot m_{\max})$ time, where $L$ is text length and $m_{\max}$ is maximum pattern depth). It does not use Aho-Corasick failure transitions, maintaining lower memory overhead and straightforward deterministic execution for compact token dictionaries.

### 3.2 Node Structure

```cpp
class TrieNode {
public:
    std::unordered_map<char, std::unique_ptr<TrieNode>> children;
    bool is_terminal = false;
    std::string pattern;    // full pattern string (at terminal nodes)
    std::string category;   // e.g. "credential", "financial", "urgency"
    double weight = 0.0;    // threat significance [0.0, 1.0]
};
```

Children are stored in an `unordered_map` rather than a fixed-size array of 256 pointers. This minimises memory for large alphabets since URL patterns use only a small subset of ASCII characters.

### 3.3 Insertion — `Trie::insert()`

Traverses existing edges character by character (case-folded). Creates a new `TrieNode` when no edge exists. Marks the final node `is_terminal = true` and stores metadata (category, weight).

**Time complexity:** O(m), where m = pattern length.  
**Space complexity:** O(m) new nodes in the worst case (no shared prefix with existing patterns).

### 3.4 Exact Search — `Trie::search_exact()`

Traverses edges for each character of the query string. Returns `true` only if the traversal ends on a terminal node.

**Time complexity:** O(m).  
**Space complexity:** O(1) auxiliary.

### 3.5 Substring Scanning — `Trie::search_substrings()`

This is the primary detection function. It implements a *sliding-window* scan:

```
for each start position i in text (0 … n-1):
    descend Trie from root following text[i], text[i+1], …
    record a match whenever a terminal node is reached
    stop descending when no child edge matches
```

A short-pattern guard prevents noise: patterns of length ≤ 3 are only accepted at word boundaries (non-alphanumeric character or string edge on both sides).

**Time complexity:** O(L × m_max), where L = text length and m_max = depth of the deepest Trie branch.  
**Space complexity:** O(k) for the result vector, where k = number of matched patterns.

### 3.6 URL Scanning — `Trie::scan_url()`

Calls `search_substrings()` on four URL components: raw host, raw path, percent-decoded path, raw query, and percent-decoded query. A de-duplication pass ensures the same pattern matched in both the raw and decoded version of the same component is reported only once.

### 3.7 Configured Patterns

Patterns are loaded from `data/suspicious_patterns.txt` (CSV: `pattern,category,weight`). As of this version there are **50 patterns** across five categories:

| Category | Example patterns |
|----------|-----------------|
| `credential` | `login`, `signin`, `password`, `authenticate`, `webscr`, `wp-login` |
| `financial` | `banking`, `billing`, `wallet`, `payment`, `invoice`, `kyc` |
| `security` | `verify`, `verification`, `confirm`, `security`, `validation` |
| `urgency` | `suspend`, `reactivate`, `alert`, `unlock` |
| `account` | `account`, `accounts`, `helpdesk`, `portal` |

### 3.8 Overall Trie Storage

**Space complexity:** O(N × |Σ|) in the worst case, where N is the total number of characters across all patterns. In practice, shared prefixes (e.g., `verify` / `verification`) reduce node count. Using `unordered_map` means only actually-needed transitions consume memory.

---

## 4. Algorithm 2 — Hash-Table Threat Intelligence Lookup

**Source files:** [`src/hash_lookup.h`](src/hash_lookup.h), [`src/hash_lookup.cpp`](src/hash_lookup.cpp)

### 4.1 Purpose

Performs deterministic, constant-time lookups of URLs and hostnames against a compiled threat feed of known malicious indicators. A direct match at any tier immediately classifies the URL as phishing.

### 4.2 Backing Data Structure

Uses `std::unordered_map<std::string, ThreatRecord>` — C++ standard library's hash table with bucket chaining (closed addressing). The implementation delegates hash computation to the STL's default `std::hash<std::string>`. Key comparisons use exact string equality after canonical normalization.

### 4.3 Normalisation Before Hashing

Performed by `HashLookup::normalize_indicator()`:
1. Strip leading/trailing whitespace.
2. Convert to lowercase.
3. Strip scheme prefixes (`http://`, `https://`, `ftp://`).
4. Strip `www.` prefix.
5. Strip port numbers (`:80`, `:443`, etc.).
6. Strip trailing slashes.

This ensures that `https://www.PayPal-Phish.com/` and `paypal-phish.com` both hash to the same key.

### 4.4 Multi-Tier Hierarchical Matching — `HashLookup::lookup()`

The lookup cascade for a `ParsedURL`:

1. **Exact URL** — normalised full path (e.g., `paypal-security-update.com/verify`).
2. **Full hostname** — normalised hostname including subdomains (e.g., `login.paypal.attacker.xyz`).
3. **Registered domain** — two-label base domain (e.g., `attacker.xyz`).

The first hit at any level returns immediately, avoiding unnecessary lookups.

**Time complexity:** O(d) hash lookups, where d is domain depth (≤ 3 in practice) → effectively **O(1)**.  
**Worst-case time:** O(n) if all n entries collide to the same bucket.  
**Space complexity:** O(n × L_avg) where n = number of threat indicators and L_avg = average string length.

### 4.5 Known Malicious Indicators

Loaded from `data/known_malicious.txt`. Format: `indicator[,threat_type,source]`. The file contains blacklisted hostnames and domains used as synthetic stand-ins for real threat-feed entries. Every entry is labelled with source provenance.

> [!NOTE]
> The threat feed used in this project is a **synthetic educational blacklist** assembled for algorithm demonstration. It is not a live or independently verified threat intelligence feed. Do not use it in production without substituting a verified feed such as PhishTank or OpenPhish.

---

## 5. Algorithm 3 — Restricted Damerau–Levenshtein (OSA) Edit Distance

**Source files:** [`src/edit_distance.h`](src/edit_distance.h), [`src/edit_distance.cpp`](src/edit_distance.cpp)

### 5.1 Purpose

Detects typosquatting (e.g., `paypa1.com` → `paypal`, `starligthpay.test` → `starlightpay`) and subdomain brand spoofing (e.g., `paypal.attacker.xyz`) by measuring how many single-character edits (insertions, deletions, substitutions, and adjacent transpositions) separate a candidate domain token from each monitored brand name.

### 5.2 Dynamic Programming Formulation (Optimal String Alignment / OSA)

PhishTrace implements the **Restricted Damerau–Levenshtein (Optimal String Alignment / OSA)** distance. It supports four primitive edit operations:
1. **Deletion**: removing a character from s1 (cost 1)
2. **Insertion**: inserting a character into s1 (cost 1)
3. **Substitution**: replacing a character in s1 (cost 1 if mismatch, 0 if match)
4. **Adjacent Character Transposition**: swapping two immediately adjacent characters (cost 1, e.g. `th` <-> `ht`)

Let $s_1$ and $s_2$ be two strings of lengths $m$ and $n$ respectively. Define $d[i][j]$ as the minimum cost to convert $s_1[0..i-1]$ into $s_2[0..j-1]$:

- Base cases: $d[i][0] = i$ for $0 \le i \le m$, $d[0][j] = j$ for $0 \le j \le n$.
- Recurrence for $i \ge 1, j \ge 1$:
  $$\text{cost} = (s_1[i-1] == s_2[j-1]) \ ? \ 0 : 1$$
  $$d[i][j] = \min \begin{cases}
  d[i-1][j] + 1 & \text{(deletion)} \\
  d[i][j-1] + 1 & \text{(insertion)} \\
  d[i-1][j-1] + \text{cost} & \text{(substitution)}
  \end{cases}$$
- Adjacent transposition condition (for $i > 1$ and $j > 1$ when $s_1[i-1] == s_2[j-2]$ and $s_1[i-2] == s_2[j-1]$):
  $$d[i][j] = \min(d[i][j], \ d[i-2][j-2] + 1)$$

> [!NOTE]
> Under Optimal String Alignment (OSA), no substring may be transformed more than once under transposition. This distinguishes OSA from unrestricted Damerau–Levenshtein.

**Time complexity:** $\Theta(m \cdot n)$ — evaluates all cells of an $(m+1) \times (n+1)$ dynamic programming matrix.

### 5.3 Space Complexity

Because adjacent character transposition requires accessing $d[i-2][j-2]$ (looking back two rows and two columns in the recurrence), the implementation allocates a full 2D matrix:
`std::vector<std::vector<int>> d(m + 1, std::vector<int>(n + 1, 0))`

**Space complexity:** $\Theta(m \cdot n)$ auxiliary space. Monitored brand tokens and domain labels have lengths bounded by 32 characters, so $(m+1)(n+1) \le 1100$ integers (~4.4 KB), which executes comfortably within CPU L1 cache.

### 5.4 Similarity Ratio

`similarity_ratio = 1.0 - (edit_distance / max(len1, len2))`

A ratio of 1.0 means identical strings; 0.0 means completely different strings of the same maximum length.

### 5.5 Brand Set Scanning — `EditDistanceEngine::detect_lookalikes()`

For each label token extracted from the candidate hostname, the engine computes Levenshtein distance against every brand token in the reference set.

**Time complexity:** O(K × m × n̄), where K = number of reference brands (32), m = candidate label length, n̄ = average brand name length.

**Detection thresholds and safeguards:**
- Only flags if `0 < distance ≤ 2` (configurable via `--version`).
- Only flags tokens of length ≥ 3 (avoids spurious short-string matches).
- **Legitimate domain exemption:** if the candidate's registered domain exactly matches the brand's legitimate domain (e.g., `paypal.com`), a distance of 0 is treated as authentic — not phishing.
- **Subdomain spoofing detection:** if distance is 0 on an *unregistered* domain (e.g., `paypal` appearing as a subdomain on `attacker.xyz`), it is flagged as `subdomain_spoofing`.

### 5.6 Reference Brands

Loaded from `data/reference_brands.txt` (CSV: `brand_token,legitimate_domain`). Currently monitors **32 brands**: PayPal, Google, Microsoft, Apple, Amazon, Netflix, Facebook, Instagram, Twitter, Chase, Wells Fargo, Bank of America, Binance, Coinbase, GitHub, Dropbox, Steam, LinkedIn, Yahoo, Adobe, Walmart, eBay, Spotify, MetaMask, Telegram, WhatsApp, Outlook, Office365, Citibank, Fidelity, AmericanExpress, Roblox.

---

## 6. URL Parser & Percent-Decoding

**Source files:** [`src/url_parser.h`](src/url_parser.h), [`src/url_parser.cpp`](src/url_parser.cpp)

### 6.1 Structural Parsing

`URLParser::parse()` decomposes a raw URL into components following RFC 3986 conventions without external library dependencies:
1. Extract scheme (`http`, `https`, `ftp`).
2. Strip fragment.
3. Strip query string.
4. Separate authority from path.
5. Separate host and port from authority.
6. Normalise host (lowercase, strip `www.`, strip trailing dot).
7. Extract registered domain and subdomain list.

Percent-decoding is applied **after** structural separation, so encoded reserved characters (`%2F`, `%3F`, `%23`) cannot alter component boundaries.

### 6.2 Percent-Decode Safety — `URLParser::percent_decode()`

Single-pass decoder (O(n)):
- Recognises `%HH` (both upper and lowercase hex digits).
- Replaces `%00` (null byte) with a space to prevent null-byte injection.
- Preserves malformed sequences (e.g., `%ZZ`, truncated `%6`) literally rather than throwing exceptions.
- `decode_reserved = false` mode preserves structural delimiters (`/`, `?`, `#`, `&`, `=`) when decoding hostnames (where they would change meaning).

The decoder runs in a single pass — advancing by 3 characters after each valid `%HH` — preventing double-decoding attacks (e.g., `%256c` → `%6c` → `l`).

> [!IMPORTANT]
> Percent-decoding is applied to the **path** and **query** components only after they are structurally isolated from the host. This is the correct RFC 3986 order and prevents `%2F` in a path from being misinterpreted as a path separator during host extraction.

---

## 7. Combined Detection Engine & JSON Evidence Interface

**Source files:** [`src/main.cpp`](src/main.cpp), [`src/json_helper.h`](src/json_helper.h)

The production engine (`--version 4`) executes all three core algorithmic components deterministically:

```
Step 1: Trie::scan_url(parsed)                       → trie_matches[]
Step 2: HashLookup::lookup(parsed)                   → hash_result
Step 3: EditDistanceEngine::detect_lookalikes(parsed) → edit_matches[]
```

### 7.1 Separation of Evidence and Policy (`phish_response_v1`)

Conforming to the contract in `PhishTrace_Backend/docs/DSA_ENGINE_INTERFACE.md`, all results are serialised to JSON via `JSONHelper::serialize_evidence_response()` strictly under an `"evidence"` container:

- `evidence.trie_matches`: Array of matched pattern objects (`pattern`, `category`, `matched_in`, `start_index`, `length`).
- `evidence.hash_table_lookup`: Hash lookup observations (`matched`, `target_type`, `dataset_category`, `matched_key`).
- `evidence.levenshtein_analysis`: Near-neighbor distance results (`analyzed_domain`, `closest_candidate`, `edit_distance`, `similarity_ratio`, `threshold_used`, `is_typosquat_candidate`).

The C++ engine **never outputs subjective policy verdicts, risk scores, or threat classifications**. Enforcing policy remains strictly the responsibility of the Python backend service.

### 7.2 Decision Classifier (`evaluation/classifier.py`)

For standalone offline evaluation, the multi-signal classifier translates raw DSA evidence into binary decisions (1 = Phishing, 0 = Legitimate) based on the following hierarchy:

1. **Threat Blacklist Match**: `evidence.hash_table_lookup.matched == true` → Phishing (Risk: 1.0)
2. **Brand Lookalike Impersonation**: `evidence.levenshtein_analysis.is_typosquat_candidate == true` ($1 \le k \le 2$) → Phishing (Risk: 0.95)
3. **Deceptive Infrastructure**: Raw IP host or unusual port hosting credential paths → Phishing (Risk: 0.90)
4. **Obfuscation**: Percent-encoded hex path concealing sensitive keywords → Phishing (Risk: 0.85)
5. **Multi-Keyword Attack**: $\ge 2$ composite suspicious keywords across host and path → Phishing (Risk: 0.80)
6. **Isolated Single Keyword**: Single keyword on registered host without threat indicators → Legitimate (Risk: 0.20)
7. **Clean URL**: Zero matching indicators or lookalikes → Legitimate (Risk: 0.05)

---

## 8. Test Coverage

### 8.1 Automated C++ Unit Tests (5 suites, all passing)

| Test binary | Test cases | What is verified |
|-------------|-----------|-----------------|
| `test_trie.exe` | 4 | Basic insertion/search, empty/repeated patterns, overlapping prefixes, substring scanning with component tracking |
| `test_hash_lookup.exe` | 5 | Insertion and lookup, normalisation rules, hierarchical domain matching, duplicates, missing-file handling |
| `test_edit_distance.exe` | 3 | Pairwise Levenshtein distances, similarity ratios, brand lookalike detection (paypa1, amaz0n, g1thub) |
| `test_integration.exe` | 3 | Full pipeline for typosquatting, blacklist hit, malformed/empty URL error handling |
| `test_percent_decoding.exe` | 6 | `%6c%6f%67%69%6e` → `login`, mixed encoding, uppercase/lowercase hex, malformed sequences, `%2F` reserved character, Trie detection on encoded vs legitimate URLs |

Run with:
```
python dsa_engine\tests\run_all_tests.py
```

Expected output: `Summary: 5/5 test suites passed.`

### 8.2 Python Evaluation Scripts

| Script | Purpose |
|--------|---------|
| `evaluation/run_evaluation.py` | Evaluates V4 engine against `test_evaluation_dataset.csv`; reports TP/TN/FP/FN + all metrics + per-category breakdown; saves `results/test_dataset_evaluation_results.json` |
| `evaluation/comprehensive_robustness.py` | 15 adversarial test cases (URL encoding, misleading subdomains, typosquatting, IP hosts, unusual ports, punycode, legitimate-with-keywords); saves `results/updated_robustness_results.json` |
| `evaluation/evaluate.py` | Compares all four versions (V1–V4) on `labeled_urls.csv` (88 URLs); saves `results/comparison_results.json` |
| `evaluation/evaluate_expanded.py` | Policy A vs Policy B comparison on `expanded_evaluation_dataset.csv` (60 URLs) |

---

## 9. Evaluation Methodology

### 9.1 Primary Evaluation Dataset

**File:** `data/test_evaluation_dataset.csv`  
**Size:** 100 samples (50 phishing, 50 legitimate)  
**Format:** `url,hostname,label,label_source,category`

Labels and sources:

| `label_source` value | Meaning |
|----------------------|---------|
| `verified_threat_feed` | Indicator appears in the engine's blacklist (`known_malicious.txt`), or is a confirmed synthetic lookalike corresponding to a blacklisted brand |
| `synthetic_subdomain` | Constructed to test subdomain-spoofing detection; label derived from structural analysis |
| `synthetic_pattern` | Constructed with multiple phishing keywords; label derived from domain name analysis |
| `synthetic_obfuscation` | Constructed to test percent-encoding evasion; label derived from decoded path content |
| `synthetic_ip_host` | Raw IP-address host with phishing-keyword paths; label derived from structural heuristic |
| `synthetic_unusual_port` | Non-standard web port with phishing-keyword paths; label derived from structural heuristic |
| `assumed_legitimate` | Well-known public-domain URLs assumed legitimate for evaluation purposes; labels are **not independently security-verified** |

> [!WARNING]
> All phishing-labelled samples are either blacklisted in `known_malicious.txt` or are **synthetically constructed** for algorithm testing. They do not represent independently confirmed real-world phishing campaigns. Legitimate-labelled samples use well-known domains and are labelled `assumed_legitimate` — they are not independently verified as clean by a threat feed.

### 9.2 Dataset Categories

| Category | Count | Class | Purpose |
|----------|-------|-------|---------|
| `typosquatting` | 12 | Phishing | Character-substitution brand lookalikes |
| `verified_blacklist` | 10 | Phishing | Direct blacklist matches |
| `subdomain_spoofing` | 6 | Phishing | Brand embedded as subdomain on attacker domain |
| `keyword_phishing` | 8 | Phishing | Multiple high-weight Trie pattern hits |
| `encoded_path` | 5 | Phishing | Percent-encoded phishing keywords in path |
| `ip_host_phishing` | 5 | Phishing | Raw IP address host |
| `unusual_port_phishing` | 4 | Phishing | Non-standard TCP port |
| `legitimate_clean` | 30 | Legitimate | No phishing signals |
| `legitimate_with_keyword` | 10 | Legitimate | Allowlisted domain with `login`/`signin` |
| `legitimate_with_keyword_unlisted` | 10 | Legitimate | Non-allowlisted domain with `login`/`signin` |

### 9.3 Prediction Rule

The Python function `decide_prediction()` in `run_evaluation.py` translates engine JSON output into a binary class label:

1. `known_list_match == true` → **Phishing**
2. `similar_domains` non-empty AND hostname not in allowlist → **Phishing**
3. `trie_matches` non-empty AND hostname not in allowlist → **Phishing**
4. Otherwise → **Legitimate**

An allowlist of ~40 well-known legitimate domains prevents false positives for sites like `google.com/login` and `paypal.com/signin`. This rule is a heuristic — see Limitations.

### 9.4 Metrics Computed

- **TP** — Phishing correctly identified as phishing.
- **TN** — Legitimate correctly identified as legitimate.
- **FP** — Legitimate incorrectly classified as phishing.
- **FN** — Phishing incorrectly classified as legitimate.
- **Precision** = TP / (TP + FP)
- **Recall** = TP / (TP + FN)
- **F1-Score** = 2 × Precision × Recall / (Precision + Recall)
- **False Positive Rate (FPR)** = FP / (FP + TN)
- **Accuracy** = (TP + TN) / Total

All metrics are saved to `results/test_dataset_evaluation_results.json` with a per-category breakdown.

---

## 10. Measured Results & Empirical Verification

> [!NOTE]
> The metrics below represent reproducible executions of `run_evaluation.py` and unit test suites on the current codebase.

### 10.1 Primary Benchmark Evaluation (`test_evaluation_dataset.csv`, 100 samples)

The baseline evaluation dataset comprises 100 samples (50 phishing, 50 legitimate).

| Metric | Persisted JSON Artifact (`results/test_dataset_evaluation_results.json`) | Current Live Execution (`phishtrace_engine` + `phish_response_v1`) | Earlier Allowlisted Run (Phase 1 Baseline) |
|---|---|---|---|
| Dataset size | 100 URLs (50 phishing, 50 legitimate) | 100 URLs (50 phishing, 50 legitimate) | 100 URLs |
| True Positives (TP) | **50** | **48** | 50 |
| True Negatives (TN) | **44** | **44** | 50 |
| False Positives (FP) | **6** | **6** | 0 |
| False Negatives (FN) | **0** | **2** | 0 |
| **Precision** | **0.8929 (89.29%)** | **0.8889 (88.89%)** | 1.0000 (100%) |
| **Recall** | **1.0000 (100.00%)** | **0.9600 (96.00%)** | 1.0000 (100%) |
| **F1-Score** | **0.9434 (94.34%)** | **0.9231 (92.31%)** | 1.0000 (100%) |
| **False Positive Rate (FPR)** | **0.1200 (12.00%)** | **0.1200 (12.00%)** | 0.0000 (0.00%) |
| **Accuracy** | **0.9400 (94.00%)** | **0.9200 (92.00%)** | 1.0000 (100%) |
| Average engine runtime | ~0.109 ms per URL | ~0.030 ms per URL | ~0.193 ms per URL |
| Subprocess Roundtrip | ~397.45 ms per URL (Windows) | ~2.01 ms per URL (POSIX arm64) | ~402.22 ms per URL (Windows) |

**Sample Breakdown of the 2 FN Primary Discrepancy (94% vs 92%):**
- In the historical Phase 2b engine (`results/test_dataset_evaluation_results.json`), two compound subdomains (`https://paypal.com.evil-site.ru/signin` and `https://microsoft.com.update-required.cc/windows`) were flagged because `similar_domains` matched `paypal` and `microsoft` with edit distance 0, populating `match_type: "subdomain_spoofing"`.
- In the current Phase 4 C++ engine (`phish_response_v1`), algorithmic evidence is decoupled from heuristic verdict logic: `levenshtein_analysis` sets `is_typosquat_candidate = true` strictly when $1 \le k \le 2$. When edit distance is 0 on a subdomain, it reports exact match distance 0 (`is_typosquat_candidate: false`). The standalone evaluation classifier `classifier.py` previously checked only `is_typosquat_candidate`, resulting in 2 false negatives (predicting 0 for true label 1).
- Confusion matrix sum holds exactly: $48 + 44 + 6 + 2 = 100$.

**Per-Category Breakdown (Current Engine Execution):**

| Category | N | TP | TN | FP | FN | Precision | Recall | Notes |
|---|---|---|---|---|---|---|---|---|
| `typosquatting` | 12 | 12 | 0 | 0 | 0 | 1.0000 | 1.0000 | Caught by Levenshtein edit distance ($1 \le k \le 2$) |
| `verified_blacklist` | 10 | 10 | 0 | 0 | 0 | 1.0000 | 1.0000 | Direct hash-table matches (*see Leakage Note below*) |
| `subdomain_spoofing` | 6 | 4 | 0 | 0 | 2 | 1.0000 | 0.6667 | 2 compound subdomains require explicit subdomain check |
| `keyword_phishing` | 8 | 8 | 0 | 0 | 0 | 1.0000 | 1.0000 | Caught by Trie multi-token path/query matching |
| `encoded_path` | 5 | 5 | 0 | 0 | 0 | 1.0000 | 1.0000 | Caught by Trie after RFC 3986 percent-decoding |
| `ip_host_phishing` | 5 | 5 | 0 | 0 | 0 | 1.0000 | 1.0000 | Caught by IP host detection + Trie path keywords |
| `unusual_port_phishing` | 4 | 4 | 0 | 0 | 0 | 1.0000 | 1.0000 | Caught by non-standard port + Trie keywords |
| `legitimate_clean` | 30 | 0 | 30 | 0 | 0 | N/A | N/A | Correctly classified clean URLs |
| `legitimate_with_keyword` | 10 | 0 | 8 | 2 | 0 | 0.0000 | N/A | 2 false positives on legitimate login paths |
| `legitimate_with_keyword_unlisted` | 10 | 0 | 6 | 4 | 0 | 0.0000 | N/A | 4 false positives on unlisted authentication endpoints |

> [!WARNING]
> **Data Leakage in Primary Benchmark (`test_evaluation_dataset.csv`)**:
> Audit of `test_evaluation_dataset.csv` confirmed that **11 hostnames** in the dataset (`known-malicious.example`, `paypal-security-update.com`, `secure-login-chase.net`, `netflix-billing-alert.com`, `bankofamerica-login-auth.com`, `microsoft-teams-verify.xyz`, `coinbase-wallet-unlock.cc`, `amazon-order-confirmation-update.top`, `binance-security-kyc.top`, `chase-online-banking-alerts.com`, `paypa1-account-login.com`) were copied directly from `known_malicious.txt`. In addition, **33 legitimate URLs** use domains identical to entries in `reference_brands.txt`. The 100% recall on blacklist cases and suppressed FPR on known brands reflect **construction overlap (data leakage)** rather than out-of-sample generalization.

### 10.2 Held-Out Generalization Evaluation (`held_out_evaluation_dataset.csv`, 100 samples)

To measure true generalization without data leakage, `held_out_evaluation_dataset.csv` was evaluated (100 samples: 50 synthetic phishing lures, 50 legitimate URLs from universities, credit unions, and public agencies with **0 overlap** against `known_malicious.txt` and **0 overlap** against `reference_brands.txt`):

| Metric | Persisted JSON Artifact (`results/held_out_evaluation_results.json`) | Current Live Execution (`phishtrace_engine` + `phish_response_v1`) |
|---|---|---|
| Dataset size | 100 URLs (50 phishing, 50 legitimate) | 100 URLs (50 phishing, 50 legitimate) |
| True Positives (TP) | **49** | **48** |
| True Negatives (TN) | **32** | **30** |
| False Positives (FP) | **18** | **20** |
| False Negatives (FN) | **1** | **2** |
| **Precision** | **0.7313 (73.13%)** | **0.7059 (70.59%)** |
| **Recall** | **0.9800 (98.00%)** | **0.9600 (96.00%)** |
| **F1-Score** | **0.8376 (83.76%)** | **0.8136 (81.36%)** |
| **False Positive Rate (FPR)** | **0.3600 (36.00%)** | **0.4000 (40.00%)** |
| **Accuracy** | **0.8100 (81.00%)** | **0.7800 (78.00%)** |
| Average engine runtime | ~0.129 ms per URL | ~0.044 ms per URL |

**Sample Breakdown of the Held-Out Metric Discrepancy:**
- 2 subdomain spoofing FNs: `https://paypal.com.customer-service-dept.net/login` and `https://amazon.com.order-fulfillment-hub.net/update` (edit distance 0 on subdomain marked `is_typosquat_candidate: false`).
- 1 punycode homograph TP: `https://xn--eb-2ia.com/signin` (correctly flagged by current classifier).
- 2 benign IDN FPs: `https://xn--bcher-kva.ch/katalog` (German `bücher.ch`) and `https://xn--mller-kva.de/filialen` (German `müller.de`) trigger FP due to unnormalized punycode heuristic.
- Confusion matrix sum holds exactly: $48 + 30 + 20 + 2 = 100$.

**Key Generalization Finding:**
When evaluated against legitimate portals not present in a hardcoded domain allowlist (e.g. `canvas.brown.edu/login`, `portal.tufts.edu/signin`, `banking.becu.org/auth`), the absence of domain reputation feeds causes a **36% to 40% false-positive rate** on authentication paths. This demonstrates that pure lexical and edit-distance analysis without domain reputation cannot reliably differentiate unfamiliar benign login pages from phishing lures.

### 10.3 Metric Evaluation Definitions & Zero-Handling

All metrics computed in `evaluation/run_evaluation.py` and validated in `test_evaluation_tools.py` follow standard binary classification definitions where Class 1 is Phishing and Class 0 is Legitimate:

$$\text{Accuracy} = \frac{\text{TP} + \text{TN}}{\text{TP} + \text{TN} + \text{FP} + \text{FN}}$$

$$\text{Precision} = \frac{\text{TP}}{\text{TP} + \text{FP}} \quad (\text{returns } 0.0 \text{ if } \text{TP} + \text{FP} = 0)$$

$$\text{Recall} = \frac{\text{TP}}{\text{TP} + \text{FN}} \quad (\text{returns } 0.0 \text{ if } \text{TP} + \text{FN} = 0)$$

$$\text{F1-Score} = \frac{2 \cdot \text{Precision} \cdot \text{Recall}}{\text{Precision} + \text{Recall}} \quad (\text{returns } 0.0 \text{ if } \text{Precision} + \text{Recall} = 0)$$

$$\text{False Positive Rate (FPR)} = \frac{\text{FP}}{\text{FP} + \text{TN}} \quad (\text{returns } 0.0 \text{ if } \text{FP} + \text{TN} = 0)$$

Every division by zero is safely handled without raising `ZeroDivisionError` or returning `NaN`.

### 10.4 Test Count Reconciliation & Suite Architecture

The repository contains **329 Python unit tests** and **5 compiled C++ test suites** (containing **24 individual C++ unit tests**), giving **353 total test cases**:

1. **Python Backend Test Suite (`PhishTrace_Backend/backend/tests`): 257 tests**
   - `test_api.py`: 61 tests (REST API endpoints, error handling, rate limiting)
   - `test_dsa_engine_bridge.py`: 175 tests (IPC child-process bridge, timeouts, malformed output fallback)
   - `test_url_validator.py`: 21 tests (passive RFC 3986 URL parsing and validation)
2. **Python Dataset Processing Test Suite (`scripts/data/tests`): 63 tests**
   - `test_inspect_dataset.py`: 13 tests (dataset schema validation and distribution checks)
   - `test_prepare_evaluation_corpus.py`: 15 tests (corpus ingestion and deduplication)
   - `test_split_evaluation_corpus.py`: 10 tests (stratified train/test splitting)
   - `test_validate_synthetic_data.py`: 25 tests (synthetic fixtures RFC namespace checks)
3. **Python Evaluation Tools Test Suite (`engine/tests/test_evaluation_tools.py`): 9 tests**
   - Evaluation metric correctness, confusion matrix edge cases, division-by-zero protection.
   - **Subtotal of Python Unit Tests:** $257 + 63 + 9 = \mathbf{329\text{ tests}}$.
4. **C++ DSA Engine Test Suites (`engine/tests/`): 5 suites, 24 individual unit tests**
   - `test_trie`: 4 unit tests (basic insertion, repeated/empty, overlapping prefixes, substring tracking)
   - `test_hash_lookup`: 7 unit tests (basic lookup, normalization, hierarchical subdomains, duplicates, missing files, error handling, synthetic contract)
   - `test_edit_distance`: 4 unit tests (pairwise Levenshtein, similarity ratio, brand lookalikes, OSA transpositions)
   - `test_integration`: 3 unit tests (full pipeline typosquatting, blacklist hit, malformed input error handling)
   - `test_percent_decoding`: 6 unit tests (hex decoding, mixed encoding, case insensitivity, malformed sequences, reserved characters, Trie interaction)
   - **Total Individual Test Cases Across System:** $329 + 24 = \mathbf{353\text{ test cases}}$.

### 10.5 Synthetic Test Fixture Policy (`data/synthetic/`)

All canonical development fixtures under `data/synthetic/` (`detector_cases.csv`, `hash_indicators.csv`, `reference_domains.csv`, `trie_vocabulary.csv`) are authored strictly within RFC 2606 / RFC 6761 reserved namespaces (`.test`, `.invalid`). They exist **exclusively as deterministic software unit-test fixtures** to verify C++ algorithmic execution and Python bridge contracts. They do NOT represent live malicious infrastructure and cannot measure real-world detection accuracy.

### 10.6 Version Comparison (88-URL labeled dataset)

Evaluated with `evaluation/evaluate.py` on `data/labeled_urls.csv`:

| Version | Algorithms active | Precision | Recall | F1-Score | FPR | Avg runtime |
|---------|-------------------|-----------|--------|----------|-----|-------------|
| 1 | Trie only | 0.9286 | 0.9070 | 0.9176 | 0.0638 | ~0.042 ms |
| 2 | Hash table only | 1.0000 | 0.6279 | 0.7714 | 0.0000 | ~0.042 ms |
| 3 | Trie + Hash table | 1.0000 | 1.0000 | 1.0000 | 0.0000 | ~0.059 ms |
| **4** | **Trie + Hash + Levenshtein** | **1.0000** | **1.0000** | **1.0000** | **0.0000** | **~0.135 ms** |

**Key observations:**
- Version 1 (Trie only) has the highest false positive rate (6.38%) — keywords like `login` appear on legitimate domains too.
- Version 2 (Hash only) has perfect precision but poor recall (62.79%) — misses typosquatters not yet in the blacklist.
- Versions 3 and 4 achieve perfect scores on this dataset by combining evidence.
- Version 4 adds only ~0.076 ms per URL versus Version 3 for the Levenshtein computation — well within real-time budgets.

### 10.3 Robustness Testing (15 adversarial cases)

All 15 cases pass with `comprehensive_robustness.py`.

| Category | Cases | Passed | Technique catching it |
|----------|-------|--------|----------------------|
| URL encoding | 2 | 2 | Trie on decoded path |
| Misleading subdomains | 2 | 2 | Lookalike detector (brand in subdomain) |
| Typosquatting | 2 | 2 | Levenshtein distance ≤ 2 |
| IP-address hosts | 2 | 2 | Trie on path keywords |
| Unusual ports | 2 | 2 | Trie on path keywords |
| Punycode (IDN) | 1 | 1 | Trie on path / hash lookup |
| Legitimate with keywords | 4 | 4 | Allowlist exemption (no FP) |

---

## 11. Robustness Testing

### 11.1 What was tested

`evaluation/comprehensive_robustness.py` exercises seven adversarial URL transformation categories:

1. **URL percent-encoding** — phishing keywords hidden in hex-encoded paths (e.g., `%6c%6f%67%69%6e` for `login`). Caught by the URL parser's percent-decoding stage before Trie scanning.
2. **Misleading subdomains** — legitimate brand names embedded as subdomains on attacker-controlled root domains (e.g., `paypal.com.attacker-domain.com`). Caught by Levenshtein subdomain scanning.
3. **Typosquatting** — single-character visual substitutions (e.g., `1` for `l`, `0` for `o`). Caught by Levenshtein distance = 1 against brand tokens.
4. **IP-address hosts** — raw IPv4 numeric hosts serving phishing paths. Caught because IP-format hostnames produce no brand match but Trie detects path keywords.
5. **Unusual ports** — non-standard ports (:8080, :9090, :2082) combined with phishing paths. Caught by Trie on path.
6. **Punycode (IDN homographs)** — ASCII-compatible encoding of visually similar Unicode domains (e.g., `xn--pypal-4ve.com`). Caught by Trie on path or blacklist hit.
7. **Legitimate URLs containing suspicious keywords** — authentic login pages (`accounts.google.com/signin`, `github.com/login`, `paypal.com/signin`, `chase.com/banking/login`). Correctly classified as legitimate via the allowlist exemption.

### 11.2 Percent-decoding defect and fix

An earlier version of the engine did not percent-decode URL paths before Trie scanning. A URL such as `https://attacker-domain.com/%6c%6f%67%69%6e` produced zero Trie matches because the raw path `/%6c%6f%67%69%6e` does not contain the word `login`.

**Fix implemented in `url_parser.cpp`:** `URLParser::percent_decode()` is called on the path and query components after they are isolated from the host, storing results in `ParsedURL::decoded_path` and `ParsedURL::decoded_query`. `Trie::scan_url()` scans both the raw and decoded forms, then de-duplicates matched patterns.

This fix is covered by the `test_percent_decoding.exe` test suite (6 test cases).

---

## 12. Known Limitations

### 12.1 Allowlist dependency

The Python decision rule exempts domains in a hardcoded allowlist (~40 entries). Any legitimate domain absent from this list that happens to use paths like `/login` or `/account` will be classified as phishing — a false positive. This is the primary source of FP risk in real deployment.

**Mitigation options (not yet implemented):** WHOIS age check, certificate transparency lookup, or a larger community-maintained allowlist.

### 12.2 Single-keyword encoded-path borderline cases

A plain unknown domain (not on any blacklist, no brand similarity) with a single percent-encoded phishing keyword (e.g., `attacker-domain.com/%6c%6f%67%69%6e`) is caught in the current test set because the Trie fires on the decoded path. However, a more nuanced multi-signal classifier would require at least two independent signals before flagging — this would miss some single-keyword encoded-path cases.

### 12.3 Dataset size and synthetic bias

The 100-URL test set is small. Phishing samples were designed to match the engine's detection capabilities (they use blacklisted domains or patterns the Trie recognises). An independent test set drawn from live URLs (PhishTank, OpenPhish, Tranco top-1M for legitimate) would stress-test the engine more rigorously and would likely reveal both FPs and FNs.

### 12.4 Punycode not fully decoded

The engine records the punycode hostname (e.g., `xn--pypal-4ve.com`) but does not decode it to Unicode (`рaypal.com`) before Levenshtein comparison. The punycode form has sufficient string similarity to trigger Trie pattern matches on the path in the current test case, but homograph attacks that exploit Unicode characters without phishing path keywords could evade the engine.

### 12.5 No HTTPS certificate or WHOIS signals

The engine operates solely on URL text. It does not check certificate transparency logs, domain age (newly registered domains are high-risk), or WHOIS registration data. These would significantly improve real-world detection without false positives.

### 12.6 Process spawn latency

The average total round-trip time (~400 ms per URL) is dominated by Windows process spawning overhead, not by the algorithm itself (which runs in ~0.19 ms). In production, the Flask backend should use a long-lived process or a persistent socket-based protocol rather than spawning a new process per URL.

### 12.7 Label trustworthiness

All legitimate-class labels are `assumed_legitimate` — not verified by an independent threat feed. A URL from a legitimate-looking but not-yet-classified domain could carry the wrong label.

---

## 13. Data File Formats

### `data/suspicious_patterns.txt`
```
# Comments start with '#'
# Format: pattern,category,severity_weight
login,credential,1.0
verify,security,0.9
```

### `data/known_malicious.txt`
```
# Format: indicator[,threat_type,source]
paypal-security-update.com,phishing,local_threat_feed
```

### `data/reference_brands.txt`
```
# Format: brand_token,legitimate_domain
paypal,paypal.com
google,google.com
```

### `data/test_evaluation_dataset.csv`
```
url,hostname,label,label_source,category
https://paypa1.com/login,paypa1.com,1,verified_threat_feed,typosquatting
https://google.com/maps,google.com,0,assumed_legitimate,legitimate_clean
```
- `label`: 1 = phishing, 0 = legitimate
- `label_source`: how the label was assigned (see Section 9.1)
- `category`: test category (see Section 9.2)

---

## 14. Build & Run Instructions

### Prerequisites
- Windows x64
- Visual Studio Build Tools 2019+ (MSVC) — `vcvars64.bat` must be available
- Python 3.x (no external packages required)
- g++ is **not** available on this machine (blocked by Application Control policy)

### Compile

From `dsa_engine/`:
```cmd
build.bat
```

Produces in `bin/`:
- `phishtrace_engine.exe`
- `test_trie.exe`, `test_hash_lookup.exe`, `test_edit_distance.exe`, `test_integration.exe`, `test_percent_decoding.exe`

### Run all automated tests

From the project root (`PhishTrace/`):
```
python dsa_engine\tests\run_all_tests.py
```

### Run primary evaluation

```
python dsa_engine\evaluation\run_evaluation.py
```

Results saved to `dsa_engine/results/test_dataset_evaluation_results.json`.

### Run robustness tests

```
python dsa_engine\evaluation\comprehensive_robustness.py
```

Results saved to `dsa_engine/results/updated_robustness_results.json`.

### Direct engine invocation

```
# JSON stdin mode (primary mode for Flask integration)
echo {"url": "https://paypa1.com/login", "version": 4} | dsa_engine\bin\phishtrace_engine.exe --json --patterns dsa_engine\data\suspicious_patterns.txt --blacklist dsa_engine\data\known_malicious.txt --brands dsa_engine\data\reference_brands.txt

# Single URL CLI mode
dsa_engine\bin\phishtrace_engine.exe --url "https://paypa1.com/login" --version 4
```
