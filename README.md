# PhishTrace

### Explainable Passive URL Forensics & Threat Investigation

PhishTrace is a full-stack cybersecurity and data-structures application that inspects suspicious URLs **without ever visiting the target website**. It combines a Python/Flask API, an isolated C++17 detection engine, and a Vanilla JavaScript + Three.js frontend to explain *why* a link was flagged, what warning signs were found, and what limitations apply.

---

## Key Capabilities

- **Zero-Egress Passive Analysis:** Validates and inspects links purely from their text and structure—never making outbound HTTP requests, socket connections, or DNS lookups to submitted URLs.
- **Native C++17 Detection Engine (`engine/`):**
  - **Trie Prefix Matcher:** Scans hostname, path, and query tokens for suspicious keywords in `O(k)` lookup time per token.
  - **Hash Table Lookup (`std::unordered_map`):** Checks exact URL, hostname, and parent domain against local reference lists in `O(1)` average time.
  - **Lookalike Name Detection (OSA):** Computes Restricted Damerau–Levenshtein / Optimal String Alignment distance (`k <= 2`, minimum similarity ratio `>= 0.60`) against reference brand names.
- **Conservative 4-State Assessment Policy:** Classifies every link strictly as `Phishing`, `Suspicious`, `No Threat Indicators Found`, or `Not Assessed`. Absence of indicators never claims a website is "safe."
- **Explainable Scan Details & History:**
  - Plain-English **Why was this link flagged?**, **What you should do next**, structured **Warning signs**, **Link Information** grid, and collapsible **Advanced Technical Details**.
  - Local browser **Previous Scans** table with **View Details**, **Scan Again**, **Delete**, and **2-scan Side-by-Side Comparison** (stored only in `localStorage`).
- **Interactive Algorithm Laboratory:** Browser-based step-by-step visualizers for OSA edit distance, Trie prefix matching, 64-bit FNV-1a (`BigInt`) hashing, and a 5-question Spot-the-Phishing quiz.
- **Light Mode & Dark Mode:** Persistent theme switching (`phishtrace_theme`) with pre-paint initialization (`theme-init.js`) and theme-aware Three.js visualization.
- **Guest Allowance & Account Auth:** 2 free guest checks per browser session (`pt_guest` cookie) with optional account registration/login using salted PBKDF2/scrypt password hashes and `HttpOnly`, `SameSite=Lax` session cookies.

---

## Technology Stack

| Layer | Technology |
| --- | --- |
| **Frontend** | Vanilla JavaScript (ES Modules), HTML5, CSS3, Three.js, Vite |
| **Backend API** | Python 3, Flask, SQLite, `pytest` |
| **Detection Engine** | C++17, CMake (`Trie`, `std::unordered_map`, OSA DP) |
| **Data Exchange** | JSON over `/api/*` |

---

## Project Structure

```text
PhishTrace/
├── PhishTrace_Backend/          # Flask API, auth, SQLite models, C++ subprocess bridge, pytest suite
│   ├── backend/
│   │   ├── routes/              # /api/health, /api/scan, /api/auth/*, /api/assistant
│   │   ├── services/            # url_validator, feature_extractor, dsa_engine_bridge, assessment_service
│   │   └── tests/               # 350+ pytest unit, integration, auth, and security tests
│   ├── docs/
│   ├── requirements.txt
│   └── .env.example
├── engine/                      # Native C++17 DSA detection engine
│   ├── src/                     # main.cpp, url_parser, trie, hash_lookup, edit_distance
│   ├── tests/                   # C++ unit & integration tests + run_all_tests.py
│   └── CMakeLists.txt
├── frontend/                    # Vite + Vanilla JS + Three.js web application
│   ├── public/                  # favicon.png, theme-init.js
│   ├── src/
│   │   ├── assets/              # PhishTrace brand logo
│   │   ├── css/                 # Light/Dark design tokens, responsive layouts
│   │   └── js/                  # scanner, scanReport, history, auth, navigation, theme, visualization/, algorithms/
│   ├── tests/                   # Node unit tests (frontend, visualization, algorithms)
│   ├── index.html
│   └── package.json
├── data/                        # Local reference fixtures (including synthetic .test datasets)
├── scripts/data/                # Dataset inspection and validation scripts
└── README.md
```

---

## Getting Started

### Prerequisites

- **Python 3.10+** and `pip`
- **C++17 compiler** (`clang++` or `g++`) and **CMake**
- **Node.js 18+** and `npm`

### 1. Build & Test the C++17 Detection Engine

```bash
cmake -S engine -B engine/build
cmake --build engine/build
python3 engine/tests/run_all_tests.py
```

### 2. Set Up & Start the Flask Backend

```bash
cd PhishTrace_Backend
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt

# Run backend tests
.venv/bin/pytest -q

# Start backend server (default http://127.0.0.1:5055)
.venv/bin/python3 -m backend.app
```

Review `PhishTrace_Backend/.env.example` before configuring environment variables. Never commit `.env` files, secrets, or local SQLite databases.

### 3. Set Up, Test & Run the Frontend

```bash
cd frontend
npm install

# Run frontend unit tests
node tests/test_frontend.js
node tests/test_visualization.js
node tests/test_algorithms.js

# Build production bundle
npx vite build

# Start development server (http://127.0.0.1:3000)
npx vite --port 3000 --host 127.0.0.1
```

---

## Measured Benchmarks & Known Limitations

- **Evaluation Metrics:** `92.4%` accuracy (`12.0%` FPR) on the 100-sample primary corpus; `78.0%` accuracy (`40.1%` FPR) on the held-out corpus. Complex legitimate URLs (corporate SSO portals, cloud links, tracking URLs) frequently trigger heuristic warnings, which is why heuristic-only matches are classified as `Suspicious` rather than `Phishing`.
- **Passive Scope:** PhishTrace inspects only the URL string and local reference lists. It cannot inspect live webpage HTML, JavaScript behavior, TLS certificates, or newly registered domains absent from local lists.
- **Local Reference Fixtures:** Default runtime data in `data/synthetic/` uses reserved `.test` domains to validate algorithmic behavior and is not a live global threat-intelligence feed.

---

## Disclaimer

PhishTrace is an educational and research URL forensics tool. Its results are not a security guarantee and should not replace browser protections or independent verification before trusting a link.

---

## License

This project is licensed under the MIT License. See the [LICENSE](LICENSE) file for details.
