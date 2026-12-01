# PhishTrace Backend & API Contract

Backend service for **PhishTrace: Explainable Phishing URL Detection and Robustness Testing**.

The PhishTrace backend pairs a **Python/Flask REST API** with an isolated, high-performance **C++17 Data Structures and Algorithms (DSA) Engine** via a secure, passive subprocess IPC bridge.

---

## 1. System Architecture

```text
┌────────────────────────────────────────────────────────────────────────┐
│                        Python / Flask Backend                          │
│  - Receives client HTTP POST /api/scan requests                        │
│  - Enforces sliding-window rate limiting per client IP                 │
│  - Validates and normalizes URL syntax strictly without network I/O    │
│  - Extracts 15 passive lexical / structural features                   │
│  - Invokes C++ engine as an isolated child process (shell=False)       │
│  - Validates C++ JSON output against phish_response_v1 schema          │
│  - Correlates findings into explainable evidence for client response   │
└───────────────────────────────────┬────────────────────────────────────┘
                                    │ stdin: 1 JSON request (phish_request_v1)
                                    │ stdout: 1 JSON response (phish_response_v1)
                                    ▼
┌────────────────────────────────────────────────────────────────────────┐
│                        C++17 DSA Detection Engine                      │
│  - Binary: phishtrace_engine (compiled from engine/src/)               │
│  - Prefix Tree (Trie): Suspicious pattern & keyword token matching    │
│  - Hash Table: Exact lookup of known domains & URL fingerprints        │
│  - Damerau–Levenshtein (OSA): Typosquatting against reference brands   │
│  - Emits diagnostics exclusively to stderr; returns JSON to stdout    │
└────────────────────────────────────────────────────────────────────────┘
```

### Core Security & Privacy Mandates
- **Passive Inspection Guarantee:** Scanning is strictly passive and lexical. PhishTrace **never** connects to, fetches, crawls, or performs DNS resolution against submitted URLs.
- **Data Minimization:** Raw submitted URLs are never retained in persistent storage or server logs. Only cryptographic SHA-256 fingerprints and structural feature dictionaries are stored if optional history storage is enabled.
- **Assessment Honesty:** A match in the local reference dataset indicates dataset presence; it is reference evidence and does not independently prove that a live destination is malicious. Conversely, zero matches does not guarantee safety. The backend assessment label remains `"not_assessed"` (never `"safe"`).

---

## 2. API Endpoints

### 2.1 Health Check: `GET /api/health`

Verifies that the backend Flask service is running and responsive.

- **Methods:** `GET`, `OPTIONS`
- **Response Status:** `200 OK`
- **Response Schema:**
  ```json
  {
    "service": "PhishTrace API",
    "status": "ok"
  }
  ```

---

### 2.2 Link Analysis: `POST /api/scan`

Analyzes a submitted URL, extracting 15 lexical features and querying the C++ DSA engine for algorithmic evidence.

- **Methods:** `POST`, `OPTIONS`
- **Request Headers:**
  - `Content-Type: application/json`
  - `X-Forwarded-For` (optional, used for client rate-limiting)
- **Request Body Schema:**
  ```json
  {
    "url": "https://example.com/login",
    "request_id": "req-optional-correlation-id"
  }
  ```
  - `url` (string, required): Untrusted URL string. Scheme defaults to `https://` if omitted. Max length: 2048 characters (configurable). Only HTTP and HTTPS schemes supported. Control characters, whitespace, backslashes, and embedded credentials (`user:pass@host`) are rejected.
  - `request_id` (string, optional): Client correlation identifier (max 128 characters, no control characters). Echoed in the response and database records if provided.

#### Success Response (`200 OK`) — Engine Integrated:
```json
{
  "status": "features_extracted",
  "url": "https://example.com/login",
  "request_id": "req-optional-correlation-id",
  "features": {
    "url_length": 25,
    "hostname_length": 11,
    "dot_count": 1,
    "hyphen_count": 0,
    "digit_count": 0,
    "subdomain_count": 0,
    "uses_https": true,
    "hostname_is_ip_address": false,
    "has_at_symbol": false,
    "has_punycode_label": false,
    "uses_nonstandard_port": false,
    "query_parameter_count": 0,
    "path_segment_count": 1,
    "has_percent_encoding": false,
    "has_fragment": false
  },
  "detection_engine": {
    "integrated": true,
    "name": "PhishTrace-DSA-Core",
    "version": "1.0.0",
    "build": "c++17-darwin-arm64",
    "execution_time_ms": 0.035,
    "warnings": []
  },
  "evidence": {
    "trie_matches": [
      {
        "pattern": "login",
        "category": "credential_action",
        "matched_in": "path",
        "start_index": 1,
        "length": 5
      }
    ],
    "hash_table_lookup": {
      "matched": false,
      "target_type": null,
      "dataset_category": null,
      "matched_key": null
    },
    "levenshtein_analysis": {
      "analyzed_domain": "example.com",
      "closest_candidate": null,
      "edit_distance": null,
      "similarity_ratio": null,
      "threshold_used": 2,
      "is_typosquat_candidate": false
    }
  },
  "assessment": {
    "label": "not_assessed",
    "message": "URL structure features and engine evidence were extracted, but no automated assessment policy is enabled. This is not a safety verdict."
  }
}
```

#### Fallback Response (`200 OK`) — Engine Unavailable / Uncompiled:
If the C++ engine binary is missing, crashes, or times out, the backend gracefully provides feature extraction without failing the request:
```json
{
  "status": "features_extracted",
  "url": "https://example.com/login",
  "features": { ... },
  "detection_engine": {
    "integrated": false
  },
  "assessment": {
    "label": "not_assessed",
    "message": "URL structure features were extracted, but the phishing detection engine is not integrated. This is not a safety verdict."
  }
}
```

#### Error Responses:
All error responses adhere to a consistent JSON format:
```json
{
  "error": "Error description message."
}
```
- `400 Bad Request`: Empty body, invalid JSON, missing `url`, unexpected fields, invalid URL syntax, unsupported scheme, or credentials in URL.
- `404 Not Found`: Request to unknown API path.
- `405 Method Not Allowed`: Invalid HTTP method (e.g., `GET /api/scan`).
- `413 Payload Too Large`: Request body exceeds 16 KB.
- `429 Too Many Requests`: Rate limit exceeded. Response includes `Retry-After: <seconds>` header and `"retry_after": <int>` in body.
- `500 Internal Server Error`: Unhandled server exception.

---

## 3. Configuration Reference

Configuration is managed via environment variables (or `.env` in development):

| Variable | Default | Description |
| :--- | :--- | :--- |
| `PHISHTRACE_HOST` | `127.0.0.1` | Bind host address for local dev server |
| `PHISHTRACE_PORT` | `5055` | HTTP port for backend API |
| `PHISHTRACE_ENV` | `development` | Environment mode (`development` or `production`) |
| `PHISHTRACE_DEBUG` | `false` | Enable Flask debug mode (must be false in production) |
| `PHISHTRACE_SECRET_KEY` | None | Session/security key (>= 32 chars required in production) |
| `PHISHTRACE_MAX_URL_LENGTH`| `2048` | Maximum URL length accepted by validator |
| `PHISHTRACE_ENGINE_PATH` | None | Path to `phishtrace_engine` binary (auto-discovered if unset) |
| `PHISHTRACE_ENGINE_TIMEOUT_SECONDS` | `1.5` | Subprocess execution deadline in seconds |
| `PHISHTRACE_RATE_LIMIT_ENABLED` | `true` | Enable in-memory sliding-window request throttling |
| `PHISHTRACE_RATE_LIMIT_REQUESTS` | `60` | Max requests per IP in sliding window |
| `PHISHTRACE_RATE_LIMIT_WINDOW_SECONDS` | `60` | Duration of rate limiting window in seconds |
| `PHISHTRACE_STORE_SCAN_HISTORY` | `false` | Opt-in persistence of SHA-256 fingerprint & features |
| `PHISHTRACE_DATABASE_PATH` | `instance/phishtrace.sqlite3` | SQLite database file location |
| `PHISHTRACE_CORS_ALLOWED_ORIGINS` | Standard ports | Comma-separated list of allowed CORS origins |

---

## 4. Running the Backend & Tests

### 4.1 Running the Backend
From `PhishTrace/PhishTrace_Backend`:
```bash
# Using the active virtualenv:
.venv/bin/python -m backend.app
```
Server starts on `http://127.0.0.1:5055`.

### 4.2 Running the Test Suite
From `PhishTrace/PhishTrace_Backend`:
```bash
.venv/bin/python -m pytest
```
All unit tests run in < 0.5s with zero external dependencies.

### 4.3 Building & Testing the C++ Engine
From `PhishTrace/engine`:
```bash
mkdir -p build && cd build
cmake ..
make -j$(sysctl -n hw.ncpu)
ctest --output-on-failure
```

---

## 5. Frontend Integration Guide

When creating or connecting a frontend UI in later phases:

1. **Proxy Setup:** Configure your dev server (e.g. Vite or Next.js) to proxy `/api` requests to `http://127.0.0.1:5055` (or set `VITE_API_BASE_URL=http://127.0.0.1:5055`).
2. **Payload Submission:** Submit JSON `{ "url": "<target_url>" }` to `POST /api/scan`.
3. **Handle 429 Status:** Read `Retry-After` header when user submits requests too quickly.
4. **Honest Wording:**
   - Display `evidence.hash_table_lookup.matched` as reference evidence from the project's local dataset; never state that the live destination is independently confirmed malicious.
   - Display `evidence.levenshtein_analysis.is_typosquat_candidate` as a possible lookalike domain against protected reference brands.
   - Display `evidence.trie_matches` as observed lexical patterns in the URL structure.
   - When no indicators match, state that no known threat indicators were detected, reminding the user that novel or uncataloged phishing cannot be ruled out.
