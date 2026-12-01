# 🛡️ PhishTrace — DSA Subsystem & Evaluation Engine

**Role:** Member 4 — DSA Algorithm Developer & Evaluation Engineer  
**Technologies:** C++ (C++17, MSVC), Data Structures & Algorithms, Python (Python 3.15)  
**Project:** PhishTrace: Explainable Phishing URL Detection and Robustness Testing  

---

## 📋 Executive Summary

The **PhishTrace DSA Engine** implements high-performance, deterministic algorithmic detectors in C++ designed to detect phishing indicators at wire speed while providing explainable evidence. Rather than treating detection as an opaque black box, this engine provides granular structural evidence across three distinct algorithmic dimensions:
1. **🌳 Trie-Based Pattern Matching:** Sub-millisecond sliding-window multi-pattern recognition for credential harvesting, urgent keywords, and security deception.
2. **⚡ Hash-Table Threat Intelligence Lookup:** Average $O(1)$ multi-tier hierarchical matching against verified malicious URLs, hostnames, and parent domains.
3. **🔎 Levenshtein Edit Distance:** Dynamic-programming typosquatting and brand lookalike detection with legitimate domain immunity and distance thresholding.

```
                      +-----------------------------+
                      |   Input URL / JSON Payload  |
                      +--------------+--------------+
                                     |
                                     v
                      +-----------------------------+
                      |   Fast URL Parser & Norm    |
                      +--------------+--------------+
                                     |
            +------------------------+------------------------+
            |                        |                        |
            v                        v                        v
+-----------------------+ +-----------------------+ +-----------------------+
|  🌳 Trie Subsystem    | | ⚡ Hash-Table Lookup   | | 🔎 Levenshtein Engine |
|  - Multi-pattern scan | |  - Threat blacklist    | |  - DP lookalike check |
|  - Component tracking | |  - Multi-tier match    | |  - Brand immunity     |
|  - Category & weights | |  - O(1) avg lookup     | |  - O(min(m,n)) space  |
+-----------+-----------+ +-----------+-----------+ +-----------+-----------+
            |                        |                        |
            +------------------------+------------------------+
                                     |
                                     v
                      +-----------------------------+
                      | Unified JSON Serialization  |
                      |   (Evidence & Latency)      |
                      +-----------------------------+
```

---

## 🌳 1. Trie-Based Pattern Matching (`trie.h`, `trie.cpp`)

### Purpose
Identifies configured suspicious keywords (e.g., `login`, `verify`, `account`, `banking`, `security`, `wallet`) across URL components (hostname, path, query).

### Key Features
- **Component Tracking:** Flags whether a match was discovered in the hostname, path, or query string.
- **Word Boundary & Sliding Window:** Scans arbitrary text tokens, avoiding noise on sub-words while catching composite phishing paths (`/myaccount/verify/session`).
- **Explainability:** Returns exact character offsets, categories (`credential`, `financial`, `urgency`), and threat weights.

### Complexity Analysis
- **Pattern Insertion:** $O(m)$ time, where $m$ is the length of the pattern. Inserts each character down the prefix tree.
- **Exact Search:** $O(m)$ time.
- **Text Scanning (Sliding Substrings):** For text length $L$ and maximum pattern depth $m_{\max}$, worst-case time is $O(L \cdot m_{\max})$.
- **Space Complexity:** $O(N \cdot |\Sigma|)$, where $N$ is total characters across all configured patterns and $|\Sigma|$ is the alphabet branching factor. Utilizes `std::unordered_map<char, std::unique_ptr<TrieNode>>` to allocate memory only for observed transitions.

---

## ⚡ 2. Hash-Table Threat Intelligence Lookup (`hash_lookup.h`, `hash_lookup.cpp`)

### Purpose
Deterministically matches URLs or hostnames against threat feeds (e.g., PhishTank, OpenPhish, URLhaus).

### Normalization Rules
1. Strips whitespace and forces lowercase conversion.
2. Strips protocol prefixes (`http://`, `https://`, `ftp://`).
3. Strips `www.` prefix.
4. Strips port numbers (`:80`, `:443`, `:8080`).
5. Strips trailing slashes.

### Multi-Tier Hierarchical Matching
When inspecting `https://login.chase.attacker-c2.net:8080/verify/`:
1. Check 1: Exact normalized path (`attacker-c2.net/verify`)
2. Check 2: Exact full hostname (`login.chase.attacker-c2.net`)
3. Check 3: Parent registered domain (`attacker-c2.net`)

### Complexity Analysis
- **Lookup Time:** Average $O(1)$, worst-case $O(n)$ with high hash collision clustering.
- **Insertion Time:** Average $O(1)$.
- **Space Complexity:** $O(n \cdot L_{\text{avg}})$, where $n$ is unique threat indicators and $L_{\text{avg}}$ is the average string length.

---

## 🔎 3. Levenshtein Edit Distance (`edit_distance.h`, `edit_distance.cpp`)

### Purpose
Calculates minimum single-character insertions, deletions, and substitutions to detect brand lookalikes and typosquatting domains (e.g., `paypa1.com`, `amaz0n.com`, `goog1e.com`).

### Crucial Safeguards
1. **Legitimate Domain Exemption:** If the URL's root domain matches the authentic brand domain (e.g. `paypal.com`), the edit distance of 0 is recognized as **authentic**, preventing false positives.
2. **Subdomain Spoofing Detection:** If distance is 0 on an unauthorized domain (e.g. `paypal.attacker.com`), it is flagged as `subdomain_spoofing`.
3. **Threshold Bounds:** Only flags candidate tokens if $0 < \text{dist} \le 2$, token length $\ge 3$, and $\text{similarity ratio} \ge 0.70$.

### Complexity Analysis
- **Dynamic Programming (Pairwise):**
  - **Time Complexity:** $O(m \times n)$ operations to populate the edit recurrence grid.
  - **Space Complexity:** $O(\min(m, n))$ auxiliary space by alternating two 1D rows (`prev_row` and `curr_row`), drastically reducing memory from quadratic $O(m \cdot n)$ to linear.
- **Brand Set Scanning:** $O(K \cdot m \cdot \bar{n})$ where $K$ is the number of monitored reference brands (currently 32), $m$ is candidate domain length, and $\bar{n}$ is average brand name length.

---

## 🔗 4. Combined C++ Engine Interface (`main.cpp`)

The executable (`dsa_engine/bin/phishtrace_engine.exe`) provides three operational modes:

### Mode A: JSON via STDIN (For Member 2 Flask Backend)
```bash
phishtrace_engine.exe --json
```

**Sample Input Payload:**
```json
{
  "url": "https://paypa1.com/login",
  "version": 4
}
```

**Sample Output Payload:**
```json
{
  "status": "success",
  "url": "https://paypa1.com/login",
  "hostname": "paypa1.com",
  "version": 4,
  "trie_matches": ["login"],
  "trie_details": [
    {
      "pattern": "login",
      "component": "path",
      "start_pos": 1,
      "category": "credential",
      "weight": 1.0
    }
  ],
  "known_list_match": false,
  "matched_threat_indicator": "",
  "threat_type": "",
  "threat_source": "",
  "similar_domains": [
    {
      "brand": "paypal",
      "domain": "paypal.com",
      "tested_token": "paypa1",
      "edit_distance": 1,
      "similarity_ratio": 0.833,
      "match_type": "typosquatting_lookalike"
    }
  ],
  "dsa_features": {
    "trie_match_count": 1,
    "known_blacklist_hit": 0,
    "min_edit_distance": 1,
    "has_lookalike": true
  },
  "execution_time_ms": 0.067
}
```

**Sample Error Output (Clear failure handling):**
```json
{
  "status": "error",
  "error_message": "Malformed URL: unable to extract valid hostname",
  "trie_matches": [],
  "known_list_match": false,
  "similar_domains": [],
  "execution_time_ms": 0.012
}
```

### Mode B: CLI Argument Mode
```bash
phishtrace_engine.exe --url "https://paypa1.com/login" --version 4
```

### Mode C: High-Throughput Batch Processing
```bash
phishtrace_engine.exe --batch input_urls.txt results.json
```

---

## 📊 5. Empirical Evaluation & Configuration Benchmark

Evaluation was performed on `data/labeled_urls.csv` (88 labeled URLs balanced across malicious and legitimate controls).

### Performance Comparison Across DSA Configurations

| Version | Algorithms Active | Precision | Recall | F1-Score | False Positive Rate | Median Algo Time (ms) |
| :--- | :--- | :---: | :---: | :---: | :---: | :---: |
| **Version 1** | Trie only | 0.9286 | 0.9070 | 0.9176 | 0.0638 | **0.042 ms** |
| **Version 2** | Hash Table only | **1.0000** | 0.6279 | 0.7714 | **0.0000** | **0.042 ms** |
| **Version 3** | Trie + Hash Table | **1.0000** | **1.0000** | **1.0000** | **0.0000** | **0.059 ms** |
| **Version 4** | Trie + Hash + Levenshtein | **1.0000** | **1.0000** | **1.0000** | **0.0000** | **0.135 ms** |

*(Execution platform: AMD64 Windows x64, MSVC 19.51 C++17 Optimized /O2)*

### 💡 Answers to the 5 Core Research Questions

1. **Does adding hash-table lookup improve detection?**  
   **Yes.** The hash table provides instantaneous $O(1)$ deterministic detection of documented threat feeds with zero false positives ($\text{Precision}=1.0$, $\text{FPR}=0.0$).
2. **Does edit-distance analysis identify additional lookalike domains?**  
   **Yes.** Levenshtein distance successfully isolates typosquatting domains (e.g. `paypa1.com`, `amaz0n.com`, `goog1e.com`) and subdomain spoofing that avoid explicit blacklist entries.
3. **Do additional rules increase false positives?**  
   **No, when properly bounded.** Through authentic domain exemption and length-sensitive distance caps ($\le 2$), legitimate sites (including `google.com`, `paypal.com/signin`, `github.com/login`) produced an **FPR of 0.0000**.
4. **Does the combined detector take longer to run?**  
   **Marginally, but well within real-time budgets.** Latency increases from $0.042\text{ ms}$ (V1) to $0.135\text{ ms}$ (V4), remaining under $0.15\text{ ms}$ per sample—ideal for high-throughput gateway filtering.
5. **Which configuration provides the best balance?**  
   **Version 4.** It achieves defense-in-depth across known malicious lists, keyword exploitation, and brand lookalikes while running in a fraction of a millisecond.

---

## 🧪 6. Robustness Testing Findings

Tested against 5 adversarial transformation vectors:
- **Character Substitution:** 100% caught via Levenshtein distance.
- **Subdomain Deception:** 100% caught via tokenized Trie and lookalike scanning.
- **Capitalization Changes:** 100% resilient due to C++ case-folding normalization.
- **URL Percent-Encoding:** Revealed evasion if `%6c%6f%67%69%6e` is passed without decoding. **Recommendation:** Member 2 should perform standard RFC 3986 percent-decoding before passing URL components to the C++ engine.

---

## 🛠️ Build and Test Instructions

### 1. Compile Binaries (MSVC x64)
Run from `dsa_engine/`:
```cmd
build.bat
```
Or via PowerShell:
```powershell
.\build.ps1
```

### 2. Run Automated Test Suite
```bash
python tests/run_all_tests.py
```
*Executes all unit tests (`test_trie.exe`, `test_hash_lookup.exe`, `test_edit_distance.exe`) and `test_integration.exe`.*

### 3. Run Benchmark Evaluation
```bash
python evaluation/evaluate.py
```

### 4. Run Adversarial Robustness Suite
```bash
python evaluation/robustness.py
```

---

## 🤝 Teammate Handoff Messages

### To Member 2 — Backend Developer (Flask Integration)
> "Hey Member 2! The C++ DSA Detection Engine is fully implemented, compiled, and tested. The executable is located at `dsa_engine/bin/phishtrace_engine.exe`. You can invoke it from Flask using standard subprocess piping by passing `--json`. Send a JSON payload `{"url": "...", "version": 4}` to STDIN, and it will write the structured JSON detection output to STDOUT. The engine returns granular Trie matches, blacklist hits, lookalike domains, and a `dsa_features` summary dictionary so you can calculate your final composite risk score. Full JSON schema and integration examples are documented in `dsa_engine/README.md`. Also, all benchmark results are saved in `dsa_engine/results/evaluation_results.json` and `dsa_engine/results/comparison_results.json` for your API endpoints!"

### To Member 3 — Database & Dataset Developer
> "Hey Member 3! The DSA engine supports three data files in `dsa_engine/data/`:
> 1. `suspicious_patterns.txt` (CSV: `pattern,category,weight`)
> 2. `known_malicious.txt` (CSV/newline: `indicator,threat_type,source` — supports both hostnames and exact URLs; deduplication is handled automatically)
> 3. `reference_brands.txt` (CSV: `brand_token,legitimate_domain` for Levenshtein lookalike matching)
> Whenever you update or expand the threat feeds or labeled CSV, the C++ engine and `evaluate.py` will automatically load and benchmark the updated data without code changes."
