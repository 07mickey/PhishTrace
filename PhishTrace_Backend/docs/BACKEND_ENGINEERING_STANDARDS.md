# PhishTrace Backend Engineering Standards & Architecture Rulebook

**Document Version:** 1.0.0
**Status:** Permanent Active Standard
**Scope:** `PhishTrace_Backend/` (Flask API, Services, Models, Bridge, and Tests)
**Target Audience:** Backend Developers, Maintainers, Code Reviewers, and AI Agents

---

## 1. Foundational Architecture Principle

All backend engineering in PhishTrace adheres strictly to this hierarchy of priorities:

$$\mathbf{Correctness} \longrightarrow \mathbf{Security} \longrightarrow \mathbf{Maintainability} \longrightarrow \mathbf{Performance} \longrightarrow \mathbf{Scalability}$$

1. **Correctness:** Code must produce deterministic, verified outcomes. A fast or scalable endpoint that computes incorrect results or accepts invalid inputs is fundamentally broken.
2. **Security:** Systems must enforce defense-in-depth, least privilege, and complete isolation. No security control may be sacrificed for development convenience.
3. **Maintainability:** Code must be clear, idiomatic, well-structured, and documented in plain English. A student or junior teammate must be able to understand, maintain, test, and defend every design decision.
4. **Performance:** Optimize based on empirical measurements and profiling, never premature guesswork. Fast code must build on correct and secure foundations.
5. **Scalability:** Scale horizontally and introduce distributed systems (queues, caches, clusters) only when proven necessary by concrete operational requirements.

---

## 2. API Design & Review Mandate

For **every** API endpoint created, modified, or reviewed in PhishTrace, the engineer must explicitly address and verify the following seven dimensions:

1. **Purpose:** What exact business capability does this endpoint serve? Is it minimal, single-responsibility, and well-scoped?
2. **Authentication:** Who is calling? How is identity established and verified?
3. **Authorization:** Does the caller have explicit permission to access or mutate this resource? (Reject client-asserted roles).
4. **Input Validation:** Are all request headers, query parameters, and JSON payloads strictly validated and sanitized server-side before execution?
5. **Possible Errors & Status Codes:** Are all failure modes mapped to standard HTTP status codes (400, 401, 403, 404, 405, 413, 429, 500) with sanitized JSON error messages?
6. **Security Implications:** Does this endpoint expose server paths, process diagnostics, or internal state? Could it be abused for SSRF, denial-of-service, or injection?
7. **Idempotency & State Effects:** Is the endpoint safe to retry? Do GET/PUT/DELETE operations adhere to RFC semantics?

---

## 3. Backend Fundamentals & REST Protocols

### HTTP/HTTPS and Semantic REST
- **Transport Security:** All communication in staging and production must mandate HTTPS. Schemes must default to HTTPS during URL normalization unless explicitly overridden.
- **Method Semantics:**
  - `GET`: Safe, idempotent, no side effects. Never use GET to mutate data or trigger actions.
  - `POST`: Create a resource or execute an operation. Non-idempotent by default.
  - `PUT`: Complete idempotent replacement of a target resource.
  - `PATCH`: Partial modification of a resource.
  - `DELETE`: Idempotent removal of a resource.
- **Status Code Discipline:**
  - `200 OK`: Request succeeded; response payload contains requested entity.
  - `201 Created`: Resource successfully created (include `Location` header or created identifier).
  - `204 No Content`: Action succeeded with no response body.
  - `400 Bad Request`: Malformed syntax, invalid JSON, or schema validation failure.
  - `401 Unauthorized`: Authentication required or credentials invalid.
  - `403 Forbidden`: Authenticated caller lacks permissions for the target resource.
  - `404 Not Found`: Target route or entity does not exist.
  - `405 Method Not Allowed`: HTTP method not supported on this route.
  - `413 Payload Too Large`: Request body exceeds size limit.
  - `422 Unprocessable Entity`: Syntactically valid JSON that violates domain business rules.
  - `429 Too Many Requests`: Rate limit exceeded.
  - `500 Internal Server Error`: Unexpected unhandled application error.
- **Idempotency:** State-mutating operations prone to client retry must utilize idempotency keys or unique constraint checks to prevent duplicate executions.
- **Content-Type Enforcement:** All API endpoints must explicitly parse and emit `application/json` with appropriate character encoding (`utf-8`).

---

## 4. Input Validation, Serialization & File Security

### Server-Side Validation
- **Never Trust Client Input:** Client-side validation is a UX feature, not a security boundary. Every input must be validated on the backend.
- **Strict Whitelisting:** Enforce expected types, formats, value ranges, and enumeration memberships. Reject unexpected fields in strict schemas.
- **Payload Limits:** The server must enforce maximum request payload sizes (`MAX_CONTENT_LENGTH = 16 * 1024` default) to prevent memory exhaustion and DoS attacks.
- **String Bounds:** Enforce min/max length constraints on all strings (e.g., URL maximum 2048 characters).
- **Control Characters:** Explicitly reject whitespace, control characters (`\x00-\x20`, `\x7f`), and escape characters in inputs where they are disallowed.

### File and Upload Security (When Applicable)
- **Safe Filename Generation:** Never use client-provided filenames directly on the filesystem. Use secure identifiers (UUIDs, SHA-256 hashes) or sanitize using `secure_filename`.
- **Path Traversal Prevention:** Never concatenate user input into filesystem paths. Verify resolved paths remain strictly within the intended storage directory (`Path.resolve().is_relative_to(base_dir)`).
- **MIME & Content Verification:** Do not rely on file extensions or client-sent `Content-Type` headers. Validate file magic bytes.
- **Storage Isolation:** Store uploaded assets outside the web root, on dedicated storage, with execute permissions stripped.

---

## 5. Secrets, Configuration & Data Protection

### 12-Factor Configuration
- **No Hardcoded Secrets:** Passwords, API tokens, encryption keys, and environment-specific settings must **never** be committed to version control.
- **Environment Precedence:** Load configurations via environment variables (`os.getenv`), falling back to local non-committed `.env` files only during development. Real OS environment variables must take precedence.
- **Production Secret Validation:** The application factory must assert the existence and entropy of required secrets (e.g., `PHISHTRACE_SECRET_KEY` $\ge 32$ chars) on startup in production, failing fast if absent.
- **Debug Mode Lockdown:** Debug mode (`DEBUG=True`) must be strictly forbidden in production configurations.

### Sensitive Data Masking & Information Leakage Prevention
- **No Plaintext Passwords:** Store passwords using modern, adaptive hashing algorithms (Argon2id, bcrypt) with high work factors.
- **No Internal Diagnostics in API Responses:**
  - Never return stack traces, internal exception strings, or database error messages in API responses.
  - Never expose server filesystem paths (e.g. `/Users/...` or `/var/app/...`) in API error JSON.
  - Never return raw subprocess `stderr` outputs to API clients. Process diagnostics belong exclusively in internal server-side log files.
- **Sensitive Parameter Redaction:** URL query strings, authorization tokens, cookies, and credentials must be filtered from logs.

---

## 6. Database Engineering & Persistence

### Scope and Strategy
- **Pragmatic Persistence:** SQLite using Python's standard `sqlite3` library is fully acceptable and optimal for the current MVP scope. Do not introduce PostgreSQL, MySQL, Supabase, or external DBMS until concrete multi-instance or high-concurrency needs require it.
- **Explicit Schema Design:**
  - Primary keys must be explicitly declared on every table (`INTEGER PRIMARY KEY AUTOINCREMENT` or UUID).
  - Explicit column types, `NOT NULL` constraints, and foreign key relationships must be defined.
  - Indexes must be justified by specific query patterns (e.g. `CREATE INDEX IF NOT EXISTS ix_scan_results_created_at`). Avoid unindexed lookups on frequently queried columns.
- **ACID & Transactions:**
  - Database mutations must execute inside explicit transactions (`BEGIN TRANSACTION ... COMMIT`).
  - On exception or failure, rollback immediately (`ROLLBACK`) to preserve data integrity.
  - Minimize lock-holding time: execute external computations, feature extraction, and child processes **outside** the database transaction boundary.
- **N+1 Query Prevention & Pooling:**
  - When transitioning to ORMs (SQLAlchemy), use eager loading (`joinedload`, `selectinload`) to eliminate N+1 query patterns.
  - Maintain controlled connection lifecycles: open connections per-request via Flask `g` context and ensure teardown on context exit (`teardown_appcontext`).
- **Migration Discipline:**
  - Do not scaffold automated migrations prematurely before the persistence architecture is settled.
  - Once persistence evolves beyond the starter schema, select a single migration framework (Alembic or Flask-Migrate) and maintain versioned migration scripts.

---

## 7. Authentication, Authorization & Access Control

### Principles of Identity and Privilege
- **Centralized Protection:** Enforce authentication globally or via declarative route decorators before request processing starts.
- **Deny by Default:** All routes must be private by default; public endpoints (e.g. `/api/health`, `/api/scan`) must be explicitly declared as such.
- **Role & Permission Verification:** Never trust client-supplied roles, claims, or scopes from request bodies. Always resolve caller permissions from the authoritative session or cryptographically verified token.
- **Insecure Direct Object Reference (IDOR) Prevention:**
  - When accessing an entity by ID (e.g., `/api/scans/<id>`), verify that the entity belongs to or is authorized for the authenticated user:
    $$\text{WHERE entity.id = :id AND entity.user_id = :current_user_id}$$
  - Prevent cross-user enumeration, viewing, or mutation.

---

## 8. Abuse Protection & Rate Limiting

### Defense Against Automated Abuse
- **Public Endpoints:** Implement rate limiting on unauthenticated public routes to mitigate automated scraping, credential stuffing, and denial-of-service.
- **Resource-Intensive Operations:** Apply stricter rate limits and concurrency caps on computationally expensive operations (e.g. child process invocations, string distance matrix evaluations).
- **Graceful Throttling:** When limits are exceeded, emit `HTTP 429 Too Many Requests` with a clear `Retry-After` header.

---

## 9. Performance, Caching & Scalability

### Evidence-Based Scalability
- **No Premature Complexity:** Do **not** introduce Redis, Apache Kafka, Celery, microservices, or distributed message brokers without a demonstrated, measured requirement.
- **In-Memory & Process Boundaries:** For local algorithmic detection, execute subprocesses with strict timeouts and bounded argument vectors.
- **Concurrency & Race Conditions:** Ensure that shared state updates are atomic. Avoid check-then-act race conditions by using atomic database statements or proper row-level isolation.
- **Caching Hygiene:** Cache only deterministic, pure computations. Invalidate caches deterministically upon underlying data mutations.

---

## 10. Deployment, Containers & Production Readiness

### Operational Readiness
- **Production Server:** Never run the built-in Flask development server (`app.run()`) in production. Mandate a battle-tested WSGI/ASGI server (e.g. Gunicorn, uWSGI) with worker process management.
- **Containerization Strategy:** Docker setup is a future deployment-readiness milestone. When containerizing:
  - Multi-stage builds: compile C++ binaries and Python wheels in build stages; produce minimal, unprivileged runtime images.
  - Run as non-root user (`USER nonroot`).
  - Never copy `.env`, secrets, git directories, or temporary databases into container images.
- **Health Probing:** Provide lightweight, non-blocking health check endpoints (`GET /api/health`) for container orchestrators (Kubernetes, Cloud Run).

---

## 11. Logging, Monitoring & Observability

### Standardized Logging Practices
- **Structured Logging:** Use standard Python `logging` with consistent levels:
  - `DEBUG`: Detailed diagnostic information for local debugging.
  - `INFO`: Normal lifecycle events (startup, graceful shutdown).
  - `WARNING`: Handled unexpected events (timeouts, engine missing, client validation rejection).
  - `ERROR`: Recoverable system faults affecting request execution.
  - `CRITICAL`: System-halting errors requiring immediate intervention.
- **Zero Sensitive Data in Logs:** Never log raw credentials, authorization tokens, full user secrets, or unhashed sensitive submission data.
- **Correlation Identifiers:** When a client supplies `request_id` or an internal correlation ID is created, carry it across logs and child processes for end-to-end traceability.

---

## 12. Testing & Adversarial Quality Assurance

### Testing Hierarchy
- **Unit Testing:** Validate individual services, validators, and transformers in complete isolation.
- **Component Testing:** Verify Flask routes, error handlers, and database interactions using Flask test clients.
- **Integration & Bridge Testing:** Verify child process invocations, timeout handlers, return-code handlers, and schema validators using robust mocking or real binaries when available.
- **Adversarial Testing Mandate:**
  - Intentionally inject malformed, edge-case, and malicious inputs:
    - Unicode homoglyphs, non-ASCII characters, Punycode exploits.
    - Path traversal strings (`../../etc/passwd`), null bytes (`\x00`).
    - Numeric boundary violations: negative lengths, float infinity, NaN, booleans in place of integers.
    - Schema violations: missing required fields, unexpected keys, invalid enum values.
    - Large payloads: strings exceeding maximum length caps (e.g. $>$ 2048 chars).
    - Subprocess failures: process crashes (SIGSEGV, non-zero exit), hung processes (timeouts), permission denial.
  - Verify that the application fails cleanly with structured JSON responses and never crashes unhandled.

---

## 13. PhishTrace Project-Specific Constraints & Guardrails

The following permanent constraints govern the PhishTrace repository:

1. **Modular Flask Architecture:** Maintain the established architecture in `PhishTrace_Backend/`:
   - `backend/app.py`: Flask factory.
   - `backend/config.py`: Environment-based settings.
   - `backend/routes/`: Modular Blueprint endpoints (`health.py`, `scan.py`).
   - `backend/services/`: Independent domain logic (`url_validator.py`, `feature_extractor.py`, `dsa_engine_bridge.py`).
   - `backend/schemas/`: Payload and schema validation (`scan_schema.py`).
   - `backend/models/`: Typed domain data structures (`scan_result.py`).
   - `backend/extensions.py`: Database and lifecycle management.
2. **SQLite MVP Standard:** SQLite remains the standard datastore for local development and historical scans. Do not introduce external database services without approval.
3. **Python-to-C++ Subprocess Bridge Protocol:**
   - Execute C++ binary as a child process with `shell=False` and argument vectors. Never interpolate URLs into shell commands.
   - Communicate strictly via JSON over standard I/O (1 JSON request on `stdin`, 1 JSON response on `stdout`).
   - All C++ debug logs belong strictly on `stderr`.
   - Never expose internal paths (`executable.resolve()`) or raw `stderr` samples in API responses.
   - Enforce cooperative timeouts (default 1.5s).
4. **No Real Detection Claims Without Engine:**
   - The scan endpoint must report `detection_engine.integrated = false` and `assessment.label = "not_assessed"` until the real C++ binary is compiled and passing end-to-end integration tests.
   - Algorithmic feature extraction is **not** a phishing verdict. Absence of evidence is not proof of safety.
5. **No Network Fetching During Scans:**
   - URL scanning is strictly passive, structural, and lexical.
   - The backend must **never** make outbound HTTP requests, fetch remote pages, or perform live DNS lookups on submitted URLs.
6. **Synthetic-Only Data Fixtures:**
   - All testing and development must use synthetic `.test` fixtures from `data/synthetic/`.
   - Do not download, redistribute, or import third-party phishing datasets, live feeds, or external Public Suffix Lists.
7. **No Unjustified Infrastructure:**
   - Do not configure Redis, Kafka, microservices, Supabase, or Firebase.
   - Docker is deferred to future deployment milestones; do not run or configure Docker during bridge development.
8. **Student-Accessible Explanations:**
   - Keep code readable and design rationale clear so student developers can maintain, explain, and defend the system in academic and project evaluations.
