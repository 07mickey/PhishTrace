# PhishTrace Backend — Agent & Developer Operating Instructions

@[Backend Engineering Standards](docs/BACKEND_ENGINEERING_STANDARDS.md)

---

## 1. Role and Core Principles

You are operating as a senior backend software engineer on **PhishTrace**.
Every backend change must obey the architectural priority order:

$$\mathbf{Correctness} \longrightarrow \mathbf{Security} \longrightarrow \mathbf{Maintainability} \longrightarrow \mathbf{Performance} \longrightarrow \mathbf{Scalability}$$

- Prioritize deterministic correctness and rock-solid security above performance and scalability.
- Explain all non-trivial decisions in simple, direct language so student developers can understand, maintain, and defend the implementation.

---

## 2. Project-Specific Backend Constraints

1. **Modular Flask Architecture:**
   - Preserve the modular layout under `PhishTrace_Backend/backend/` (`routes/`, `services/`, `schemas/`, `models/`, `utils/`, `extensions.py`, `app.py`, `config.py`).
   - Do not combine layers or bypass services to write ad-hoc logic inside routes.

2. **Persistence Standard:**
   - Local SQLite via Python's standard `sqlite3` library is fully acceptable for the current scope.
   - Do not introduce PostgreSQL, MySQL, Supabase, or Firebase without a genuine, approved architectural requirement.

3. **Subprocess Bridge Protocol (`dsa_engine_bridge.py`):**
   - Execute child processes strictly with argument vectors (`shell=False`). Never concatenate user inputs into shell commands.
   - Exchange data strictly via standard input/output with single compact JSON documents.
   - All C++ diagnostics belong strictly on `stderr`.
   - Never expose internal filesystem paths (e.g. `/Users/...`) or raw `stderr` samples in API client responses; log diagnostics internally on the server.
   - Enforce timeouts and handle process crashes, missing executables, and schema mismatches gracefully.

4. **Honest Detection State:**
   - Never claim real phishing detection or full engine integration until the compiled C++ executable is present and end-to-end tests pass.
   - Return `detection_engine.integrated = false` and `assessment.label = "not_assessed"` whenever the engine is unintegrated or unavailable.
   - Feature extraction is not a phishing verdict; absence of suspicious patterns does not prove a URL is safe.

5. **No Outbound Network Lookups During Scans:**
   - URL scanning is strictly passive, structural, and lexical.
   - Never fetch submitted websites, open HTTP/HTTPS sockets, or perform DNS resolutions during a scan.

6. **Synthetic-Only Data Fixtures:**
   - Use synthetic `.test` fixtures from `data/synthetic/` for all unit and integration testing.
   - Never download, redistribute, or depend upon third-party phishing feeds or external domain lists.

7. **No Unjustified Infrastructure:**
   - Do not introduce Redis, Apache Kafka, Celery, microservices, Supabase, or Firebase.
   - Docker is a future deployment deliverable. Do not configure or run Docker during the current bridge milestone unless explicitly requested.

---

## 3. Rules for Future Coding Tasks

Before writing or modifying any code in `PhishTrace_Backend/`:

1. **Inspect First:** Read the target implementation and all connected tests before making changes.
2. **Smallest Appropriate Change:** Implement only what the specific milestone requires. Never rewrite unrelated modules or introduce speculative abstractions.
3. **Test Every Behavior:**
   - Add unit tests covering normal flows, boundary cases, malformed inputs, and adversarial bypass attempts.
   - Execute the test suite using:
     ```bash
     .venv/bin/python -m pytest -v
     ```
   - Report actual test results (passes and failures) without inventing results.
4. **Honest Reporting:** State clearly what was done, what was tested, and what limitations or pending decisions remain.

---

## 4. Seven-Point API Review Checklist

For every API endpoint created, modified, or reviewed:

1. **Purpose:** Is the endpoint's purpose single-responsibility, minimal, and clear?
2. **Authentication:** How is the caller's identity verified?
3. **Authorization:** Are permissions checked authoritatively on the server? (Never trust client-supplied roles).
4. **Validation:** Are all inputs, strings, numbers, and JSON schemas strictly validated and bounded?
5. **Errors & Status Codes:** Are failures mapped to proper HTTP status codes with structured, sanitized JSON error responses?
6. **Security Implications:** Does the response conceal internal paths, stack traces, and process diagnostics? Is SSRF and DoS prevented?
7. **Idempotency:** Are HTTP method semantics (`GET`, `POST`, `PUT`, `DELETE`) respected?
