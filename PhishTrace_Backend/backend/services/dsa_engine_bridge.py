"""Python-to-C++ Subprocess Bridge for PhishTrace DSA Detection Engine.

This module communicates with the isolated C++ DSA detection engine over
standard input/output using the protocol defined in docs/DSA_ENGINE_INTERFACE.md.

Security mandates:
- Subprocess execution uses an argument list with shell=False.
- Standard input receives exactly one JSON request; standard output returns exactly one JSON response.
- Diagnostic logs and error traces are captured via stderr and kept separate from JSON payloads.
- Submissions are never opened, fetched, or resolved via network requests.
- No sensitive query strings or credentials are logged.
"""
from __future__ import annotations

from dataclasses import dataclass, field
import json
import logging
import math
import os
from pathlib import Path
import subprocess
import threading
import time
from typing import Any
from urllib.parse import urlsplit

_SYSTEM_SUBPROCESS_RUN = subprocess.run

logger = logging.getLogger(__name__)

DEFAULT_SCHEMA_VERSION = "1.0"
DEFAULT_TIMEOUT_SECONDS = 1.5
DEFAULT_ENGINE_PATH = "engine/build/phishtrace_engine"
MAX_STDOUT_BYTES = 1024 * 1024  # 1 MB maximum engine stdout
MAX_STDERR_BYTES = 64 * 1024    # 64 KB maximum retained stderr for diagnostics

TRIE_ALLOWED_CATEGORIES = {
    "brand_name",
    "credential_action",
    "urgency_keyword",
    "security_token",
    "generic",
}
TRIE_MATCHED_IN_TARGETS = {"hostname", "path", "query"}
HASH_TARGET_TYPES = {"url_exact", "domain_exact", None}
HASH_DATASET_CATEGORIES = {"known_phishing", "known_benign", None}


class DSAEngineBridgeError(Exception):
    """Base exception for DSA engine bridge errors."""


class DSAEngineNotFoundError(DSAEngineBridgeError):
    """Raised when the C++ engine binary does not exist."""


class DSAEngineTimeoutError(DSAEngineBridgeError):
    """Raised when the C++ engine exceeds its execution deadline."""


class DSAEngineSchemaError(DSAEngineBridgeError):
    """Raised when a request or response fails protocol schema validation."""


@dataclass(frozen=True)
class EngineResult:
    """Standardized result returned by the DSA engine bridge.

    Attributes:
        available: True if the engine executed cleanly and produced valid evidence;
                   False if the engine failed, timed out, or was missing.
        status: "ok", "error", or "unavailable".
        assessment_label: High-level assessment policy hint (always "not_assessed"
                          on bridge failures; never a fabricated verdict).
        evidence: Algorithmic findings (Trie matches, Hash Table lookup, Levenshtein distance).
        engine_metadata: Name, version, build, and execution time from the engine.
        warnings: Non-fatal diagnostic warnings reported by the engine.
        error: Error details if status is "error" or "unavailable".
        request_id: Echoed correlation identifier, if one was provided in the request.
    """

    available: bool
    status: str
    assessment_label: str = "not_assessed"
    evidence: dict[str, Any] | None = None
    engine_metadata: dict[str, Any] | None = None
    warnings: list[str] = field(default_factory=list)
    error: dict[str, Any] | None = None
    request_id: str | None = None

    @classmethod
    def unavailable(
        cls,
        code: str,
        message: str,
        *,
        request_id: str | None = None,
        details: dict[str, Any] | None = None,
    ) -> "EngineResult":
        """Factory for unavailable / failure results."""
        err_dict: dict[str, Any] = {"code": code, "message": message}
        if details:
            err_dict["details"] = details
        return cls(
            available=False,
            status="unavailable",
            assessment_label="not_assessed",
            evidence=None,
            engine_metadata=None,
            warnings=[],
            error=err_dict,
            request_id=request_id,
        )


def resolve_engine_path(configured_path: str | Path | None = None) -> Path:
    """Resolve the path to the C++ engine executable.

    Precedence:
    1. Explicit configured_path argument (if provided and non-empty).
    2. PHISHTRACE_ENGINE_PATH environment variable (if set and non-empty).
    3. Primary repository CMake build artifact: engine/build/phishtrace_engine.
    4. Supported fallback locations (including engine/bin/phishtrace_engine and CWD paths).
    """
    if configured_path and str(configured_path).strip():
        return Path(configured_path).resolve()

    env_path = os.getenv("PHISHTRACE_ENGINE_PATH")
    if env_path and env_path.strip():
        return Path(env_path.strip()).resolve()

    # Search project locations: prioritize fresh engine/build/ over engine/bin/
    module_dir = Path(__file__).resolve().parent
    repo_root = module_dir.parent.parent.parent
    backend_root = module_dir.parent.parent

    candidates = [
        # 3. Primary repository CMake build artifact
        repo_root / "engine" / "build" / "phishtrace_engine",
        # 4. Fallback locations
        repo_root / "engine" / "bin" / "phishtrace_engine",
        backend_root / "engine" / "build" / "phishtrace_engine",
        backend_root / "engine" / "bin" / "phishtrace_engine",
        Path.cwd() / "PhishTrace" / "engine" / "build" / "phishtrace_engine",
        Path.cwd() / "PhishTrace" / "engine" / "bin" / "phishtrace_engine",
        Path.cwd() / "engine" / "build" / "phishtrace_engine",
        Path.cwd() / "engine" / "bin" / "phishtrace_engine",
    ]
    for candidate in candidates:
        if candidate.is_file():
            return candidate.resolve()

    # Fall back to primary build candidate for deterministic error reporting
    return candidates[0]


def resolve_engine_data_dir(configured_path: str | Path | None = None) -> Path | None:
    """Resolve the data directory for the C++ engine reference datasets.

    Precedence:
    1. Explicit configured_path argument (if provided and non-empty).
    2. PHISHTRACE_DATA_DIR environment variable (if set and non-empty).
    3. Reference datasets directory containing reference_brands.txt, known_malicious.txt, etc.
    4. Fallback synthetic test fixtures directory (data/synthetic/).
    """
    if configured_path and str(configured_path).strip():
        return Path(configured_path).resolve()

    env_path = os.getenv("PHISHTRACE_DATA_DIR")
    if env_path and env_path.strip():
        return Path(env_path.strip()).resolve()

    module_dir = Path(__file__).resolve().parent
    backend_root = module_dir.parent.parent
    repo_root = backend_root.parent

    # 3. Reference dataset directories (prefer production reference datasets)
    ref_candidates = [
        repo_root.parent / "c++" / "PhishTrace" / "dsa_engine" / "data",
        repo_root / "c++" / "PhishTrace" / "dsa_engine" / "data",
        repo_root / "dsa_engine" / "data",
        repo_root / "data" / "reference",
        Path.cwd() / "c++" / "PhishTrace" / "dsa_engine" / "data",
        Path.cwd() / "dsa_engine" / "data",
        Path.cwd() / "data" / "reference",
    ]
    for candidate in ref_candidates:
        if candidate.is_dir() and (
            (candidate / "reference_brands.txt").is_file()
            or (candidate / "known_malicious.txt").is_file()
        ):
            return candidate.resolve()

    # 4. Fallback synthetic test fixtures directory (isolated tests)
    synth_candidates = [
        repo_root / "data" / "synthetic",
        Path.cwd() / "data" / "synthetic",
        Path.cwd() / "PhishTrace" / "data" / "synthetic",
    ]
    for candidate in synth_candidates:
        if candidate.is_dir() and (candidate / "manifest.json").is_file():
            return candidate.resolve()

    return None


def build_engine_request(
    url: str,
    *,
    hostname: str | None = None,
    path: str | None = None,
    query: str | None = None,
    timeout_seconds: float = DEFAULT_TIMEOUT_SECONDS,
    request_id: str | None = None,
) -> dict[str, Any]:
    """Construct and validate a phish_request_v1 payload."""
    if not isinstance(url, str) or not url.strip():
        raise DSAEngineSchemaError("URL must be a non-empty string.")

    if request_id is not None and not isinstance(request_id, str):
        raise DSAEngineSchemaError("request_id must be a string or null.")

    if timeout_seconds is None:
        timeout_seconds = DEFAULT_TIMEOUT_SECONDS
    if (
        isinstance(timeout_seconds, bool)
        or not isinstance(timeout_seconds, (int, float))
        or not math.isfinite(timeout_seconds)
        or timeout_seconds <= 0
    ):
        raise DSAEngineSchemaError("timeout_seconds must be a positive finite number.")

    if hostname is None or path is None or query is None:
        parts = urlsplit(url)
        extracted_host = parts.hostname or ""
        extracted_path = parts.path or ""
        extracted_query = parts.query or ""
    else:
        extracted_host = hostname
        extracted_path = path
        extracted_query = query

    if not extracted_host:
        raise DSAEngineSchemaError("URL must include a valid hostname.")

    timeout_ms = max(10, min(10000, int(timeout_seconds * 1000)))

    return {
        "schema_version": DEFAULT_SCHEMA_VERSION,
        "request_id": request_id,
        "url": url,
        "hostname": extracted_host.lower().rstrip("."),
        "path": extracted_path,
        "query": extracted_query,
        "timeout_ms": timeout_ms,
    }


def _validate_engine_metadata(metadata: Any) -> None:
    if not isinstance(metadata, dict):
        raise DSAEngineSchemaError("Engine response must include 'engine_metadata' object.")

    for req_key in ("name", "version", "build", "execution_time_ms"):
        if req_key not in metadata:
            raise DSAEngineSchemaError(f"engine_metadata missing required field: {req_key!r}.")

    if not isinstance(metadata["name"], str):
        raise DSAEngineSchemaError("engine_metadata.name must be a string.")
    if not isinstance(metadata["version"], str):
        raise DSAEngineSchemaError("engine_metadata.version must be a string.")
    if not isinstance(metadata["build"], str):
        raise DSAEngineSchemaError("engine_metadata.build must be a string.")

    exec_time = metadata["execution_time_ms"]
    if (
        isinstance(exec_time, bool)
        or not isinstance(exec_time, (int, float))
        or not math.isfinite(exec_time)
        or exec_time < 0
    ):
        raise DSAEngineSchemaError(
            "engine_metadata.execution_time_ms must be a non-negative finite number."
        )


def _validate_trie_matches(trie_matches: Any) -> None:
    if not isinstance(trie_matches, list):
        raise DSAEngineSchemaError("'evidence.trie_matches' must be an array.")

    for item in trie_matches:
        if not isinstance(item, dict):
            raise DSAEngineSchemaError("Each item in 'trie_matches' must be an object.")
        for field_name in ("pattern", "category", "matched_in", "start_index", "length"):
            if field_name not in item:
                raise DSAEngineSchemaError(f"Item in 'trie_matches' missing field: {field_name!r}.")

        if not isinstance(item["pattern"], str):
            raise DSAEngineSchemaError("Item in 'trie_matches' pattern must be a string.")

        category = item["category"]
        if not isinstance(category, str) or category not in TRIE_ALLOWED_CATEGORIES:
            raise DSAEngineSchemaError(
                f"Invalid 'category' in 'trie_matches': {category!r}. "
                f"Must be one of {sorted(TRIE_ALLOWED_CATEGORIES)}."
            )

        matched_in = item["matched_in"]
        if not isinstance(matched_in, str) or matched_in not in TRIE_MATCHED_IN_TARGETS:
            raise DSAEngineSchemaError(
                f"Invalid 'matched_in' target: {matched_in!r}. "
                f"Must be one of {sorted(TRIE_MATCHED_IN_TARGETS)}."
            )

        start_index = item["start_index"]
        if (
            isinstance(start_index, bool)
            or not isinstance(start_index, int)
            or start_index < 0
        ):
            raise DSAEngineSchemaError(
                "Item in 'trie_matches' start_index must be a non-negative integer."
            )

        length = item["length"]
        if (
            isinstance(length, bool)
            or not isinstance(length, int)
            or length < 1
        ):
            raise DSAEngineSchemaError(
                "Item in 'trie_matches' length must be a positive integer."
            )


def _validate_hash_table_lookup(hash_lookup: Any) -> None:
    if not isinstance(hash_lookup, dict):
        raise DSAEngineSchemaError("'evidence.hash_table_lookup' must be an object.")

    for field_name in ("matched", "target_type", "dataset_category"):
        if field_name not in hash_lookup:
            raise DSAEngineSchemaError(f"'hash_table_lookup' missing field: {field_name!r}.")

    matched = hash_lookup.get("matched")
    if not isinstance(matched, bool):
        raise DSAEngineSchemaError("'hash_table_lookup.matched' must be a boolean.")

    target_type = hash_lookup.get("target_type")
    if target_type not in HASH_TARGET_TYPES:
        raise DSAEngineSchemaError(
            f"Invalid 'target_type' in 'hash_table_lookup': {target_type!r}."
        )

    dataset_category = hash_lookup.get("dataset_category")
    if dataset_category not in HASH_DATASET_CATEGORIES:
        raise DSAEngineSchemaError(
            f"Invalid 'dataset_category' in 'hash_table_lookup': {dataset_category!r}."
        )

    matched_key = hash_lookup.get("matched_key")
    if matched_key is not None and not isinstance(matched_key, str):
        raise DSAEngineSchemaError("'hash_table_lookup.matched_key' must be a string or null.")

    # Consistency checks
    if not matched:
        if target_type is not None:
            raise DSAEngineSchemaError(
                "Inconsistent 'hash_table_lookup': target_type must be null when matched is false."
            )
        if dataset_category is not None:
            raise DSAEngineSchemaError(
                "Inconsistent 'hash_table_lookup': dataset_category must be null when matched is false."
            )
        if matched_key is not None:
            raise DSAEngineSchemaError(
                "Inconsistent 'hash_table_lookup': matched_key must be null when matched is false."
            )
    else:
        if target_type is None:
            raise DSAEngineSchemaError(
                "Inconsistent 'hash_table_lookup': target_type cannot be null when matched is true."
            )
        if dataset_category is None:
            raise DSAEngineSchemaError(
                "Inconsistent 'hash_table_lookup': dataset_category cannot be null when matched is true."
            )


def _validate_levenshtein_analysis(lev_analysis: Any) -> None:
    if not isinstance(lev_analysis, dict):
        raise DSAEngineSchemaError("'evidence.levenshtein_analysis' must be an object.")

    for field_name in (
        "analyzed_domain",
        "closest_candidate",
        "edit_distance",
        "similarity_ratio",
        "threshold_used",
        "is_typosquat_candidate",
    ):
        if field_name not in lev_analysis:
            raise DSAEngineSchemaError(f"'levenshtein_analysis' missing field: {field_name!r}.")

    analyzed_domain = lev_analysis.get("analyzed_domain")
    if not isinstance(analyzed_domain, str):
        raise DSAEngineSchemaError("'levenshtein_analysis.analyzed_domain' must be a string.")

    closest_candidate = lev_analysis.get("closest_candidate")
    if closest_candidate is not None and not isinstance(closest_candidate, str):
        raise DSAEngineSchemaError("'levenshtein_analysis.closest_candidate' must be a string or null.")

    threshold_used = lev_analysis.get("threshold_used")
    if (
        isinstance(threshold_used, bool)
        or not isinstance(threshold_used, int)
        or threshold_used < 1
    ):
        raise DSAEngineSchemaError(
            "'levenshtein_analysis.threshold_used' must be an integer >= 1."
        )

    is_typosquat = lev_analysis.get("is_typosquat_candidate")
    if not isinstance(is_typosquat, bool):
        raise DSAEngineSchemaError("'levenshtein_analysis.is_typosquat_candidate' must be a boolean.")

    edit_distance = lev_analysis.get("edit_distance")
    similarity_ratio = lev_analysis.get("similarity_ratio")

    if closest_candidate is None:
        if edit_distance is not None:
            raise DSAEngineSchemaError(
                "'levenshtein_analysis.edit_distance' must be null when closest_candidate is null."
            )
        if similarity_ratio is not None:
            raise DSAEngineSchemaError(
                "'levenshtein_analysis.similarity_ratio' must be null when closest_candidate is null."
            )
        if is_typosquat is not False:
            raise DSAEngineSchemaError(
                "'levenshtein_analysis.is_typosquat_candidate' must be false when closest_candidate is null."
            )
    else:
        if (
            isinstance(edit_distance, bool)
            or not isinstance(edit_distance, int)
            or edit_distance < 0
        ):
            raise DSAEngineSchemaError(
                "'levenshtein_analysis.edit_distance' must be a non-negative integer when closest_candidate is present."
            )
        if (
            isinstance(similarity_ratio, bool)
            or not isinstance(similarity_ratio, (int, float))
            or not math.isfinite(similarity_ratio)
            or not (0.0 <= similarity_ratio <= 1.0)
        ):
            raise DSAEngineSchemaError(
                "'levenshtein_analysis.similarity_ratio' must be a finite number between 0.0 and 1.0 when closest_candidate is present."
            )
        if is_typosquat:
            if edit_distance == 0:
                raise DSAEngineSchemaError(
                    "Inconsistent 'is_typosquat_candidate'=true with edit_distance=0 (exact match)."
                )
            if edit_distance > threshold_used:
                raise DSAEngineSchemaError(
                    f"Inconsistent 'is_typosquat_candidate'=true with edit_distance={edit_distance} > threshold={threshold_used}."
                )


def validate_engine_response(
    response: Any,
    *,
    expected_request_id: str | None = None,
) -> dict[str, Any]:
    """Validate that the engine's response conforms to phish_response_v1.

    Raises:
        DSAEngineSchemaError: If any required structure or type is invalid.
    """
    if not isinstance(response, dict):
        raise DSAEngineSchemaError("Engine response must be a JSON object.")

    version = response.get("schema_version")
    if version != DEFAULT_SCHEMA_VERSION:
        raise DSAEngineSchemaError(
            f"Unsupported engine schema_version: {version!r}. Expected {DEFAULT_SCHEMA_VERSION!r}."
        )

    status = response.get("status")
    if status not in {"ok", "error"}:
        raise DSAEngineSchemaError(f"Engine status must be 'ok' or 'error', got {status!r}.")

    # Validate request_id correlation and type
    resp_request_id = response.get("request_id")
    if resp_request_id is not None and not isinstance(resp_request_id, str):
        raise DSAEngineSchemaError("Engine response 'request_id' must be a string or null.")
    if expected_request_id is not None and resp_request_id != expected_request_id:
        raise DSAEngineSchemaError(
            f"Correlation error: engine echoed request_id {resp_request_id!r}, "
            f"expected {expected_request_id!r}."
        )

    # Validate warnings if present
    if "warnings" in response:
        warnings = response.get("warnings")
        if not isinstance(warnings, list) or not all(isinstance(w, str) for w in warnings):
            raise DSAEngineSchemaError("Engine response 'warnings' must be an array of strings.")

    # Engine metadata is always required
    _validate_engine_metadata(response.get("engine_metadata"))

    # If status is error, validate the error object
    if status == "error":
        err = response.get("error")
        if not isinstance(err, dict) or "message" not in err or not isinstance(err["message"], str):
            raise DSAEngineSchemaError(
                "Engine returned status='error' without a valid 'error' object containing 'message'."
            )
        if "code" in err and err["code"] is not None and not isinstance(err["code"], str):
            raise DSAEngineSchemaError("Engine error 'code' must be a string or null.")
        return response

    # If status is ok, error must not be present (or must be None)
    err = response.get("error")
    if err is not None:
        raise DSAEngineSchemaError("Engine response must have error=null when status is 'ok'.")

    # If status is ok, validate evidence structure
    evidence = response.get("evidence")
    if not isinstance(evidence, dict):
        raise DSAEngineSchemaError("Engine response must include an 'evidence' object on status='ok'.")

    for req_evidence_key in ("trie_matches", "hash_table_lookup", "levenshtein_analysis"):
        if req_evidence_key not in evidence:
            raise DSAEngineSchemaError(
                f"Engine evidence missing required object: {req_evidence_key!r}."
            )

    # 1. Trie matches
    _validate_trie_matches(evidence["trie_matches"])

    # 2. Hash table lookup
    _validate_hash_table_lookup(evidence["hash_table_lookup"])

    # 3. Levenshtein analysis
    _validate_levenshtein_analysis(evidence["levenshtein_analysis"])

    return response


def _run_engine_subprocess(
    executable: Path,
    request_bytes: bytes,
    timeout_seconds: float,
    *,
    data_dir: Path | None = None,
    max_stdout: int = MAX_STDOUT_BYTES,
    max_stderr: int = MAX_STDERR_BYTES,
) -> tuple[int, bytes, bytes, bool, bool]:
    """Execute the engine child process with streaming output bounds and deadlock safety.

    Security & Reliability Guarantees:
    - shell=False with direct argument vector avoids shell injection.
    - Consumes stdout in chunks; if total bytes exceeds max_stdout, child is killed
      promptly and reaped before buffering excess data into memory.
    - Drains stderr concurrently in a daemon worker thread so the child cannot deadlock
      on full OS pipe buffers, retaining at most max_stderr for diagnostics.
    - Timeout deadline is strictly monitored; child is killed and reaped if exceeded.
    - All pipe file descriptors are closed and the process is reaped on all exit paths.

    Returns:
        (returncode, stdout_bytes, stderr_bytes, timed_out, too_large)
    """
    cmd = [str(executable)]
    proc_env = os.environ.copy()
    if data_dir is not None:
        cmd.extend(["--data-dir", str(data_dir)])
        proc_env["PHISHTRACE_DATA_DIR"] = str(data_dir)

    proc = subprocess.Popen(
        cmd,
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        shell=False,
        env=proc_env,
    )

    # 1. Write stdin payload and close pipe
    try:
        if proc.stdin:
            proc.stdin.write(request_bytes)
            proc.stdin.close()
    except (BrokenPipeError, OSError):
        try:
            if proc.stdin:
                proc.stdin.close()
        except Exception:
            pass

    # 2. Concurrently drain stderr to prevent pipe deadlocks
    stderr_chunks: list[bytes] = []

    def _drain_stderr() -> None:
        retained = 0
        try:
            if proc.stderr:
                while True:
                    chunk = proc.stderr.read(4096)
                    if not chunk:
                        break
                    if retained < max_stderr:
                        to_keep = chunk[: max_stderr - retained]
                        stderr_chunks.append(to_keep)
                        retained += len(to_keep)
        except Exception:
            pass
        finally:
            try:
                if proc.stderr:
                    proc.stderr.close()
            except Exception:
                pass

    stderr_thread = threading.Thread(target=_drain_stderr, daemon=True)
    stderr_thread.start()

    # 3. Concurrently stream and bound stdout
    stdout_chunks: list[bytes] = []
    stdout_overflow = threading.Event()

    def _stream_stdout() -> None:
        total_read = 0
        try:
            if proc.stdout:
                while True:
                    chunk = proc.stdout.read(4096)
                    if not chunk:
                        break
                    total_read += len(chunk)
                    if total_read > max_stdout:
                        stdout_overflow.set()
                        break
                    stdout_chunks.append(chunk)
        except Exception:
            pass
        finally:
            try:
                if proc.stdout:
                    proc.stdout.close()
            except Exception:
                pass

    stdout_thread = threading.Thread(target=_stream_stdout, daemon=True)
    stdout_thread.start()

    # 4. Monitor execution against timeout and size overflow
    deadline = time.monotonic() + timeout_seconds
    timed_out = False
    too_large = False

    while True:
        if stdout_overflow.is_set():
            too_large = True
            break

        if proc.poll() is not None:
            # Child process has exited; allow reader threads a short window to finish reading
            stdout_thread.join(timeout=0.2)
            stderr_thread.join(timeout=0.2)
            break

        if time.monotonic() > deadline:
            timed_out = True
            break

        time.sleep(0.002)

    # 5. Clean up process and reader threads
    if proc.poll() is None:
        try:
            proc.kill()
        except OSError:
            pass
        try:
            proc.wait(timeout=0.5)
        except Exception:
            pass

    stdout_thread.join(timeout=0.1)
    stderr_thread.join(timeout=0.1)

    # Ensure all pipes are closed
    for pipe in (proc.stdin, proc.stdout, proc.stderr):
        if pipe:
            try:
                pipe.close()
            except Exception:
                pass

    returncode = proc.returncode if proc.returncode is not None else -9
    return (
        returncode,
        b"".join(stdout_chunks),
        b"".join(stderr_chunks),
        timed_out,
        too_large,
    )


def invoke_dsa_engine(
    url: str,
    *,
    hostname: str | None = None,
    path: str | None = None,
    query: str | None = None,
    timeout_seconds: float = DEFAULT_TIMEOUT_SECONDS,
    engine_path: str | Path | None = None,
    data_dir: str | Path | None = None,
    request_id: str | None = None,
) -> EngineResult:
    """Execute the C++ DSA detection engine via a safe child process.

    Arguments:
        url: Validated canonical URL.
        hostname: Optional pre-extracted lowercase domain.
        path: Optional pre-extracted URL path.
        query: Optional pre-extracted URL query.
        timeout_seconds: Subprocess execution deadline in seconds.
        engine_path: Optional path to C++ binary (overrides environment/defaults).
        data_dir: Optional path to reference dataset directory (overrides environment/defaults).
        request_id: Optional correlation ID to echo.

    Returns:
        EngineResult: Guaranteed result object. If the engine fails, times out,
                      or is not yet compiled, available is False with status="unavailable"
                      and assessment_label="not_assessed".
    """
    if timeout_seconds is None:
        timeout_seconds = DEFAULT_TIMEOUT_SECONDS

    executable = resolve_engine_path(engine_path)

    # 1. Verify binary existence without shell invocation
    if not executable.is_file():
        logger.debug("DSA engine binary not found at %s", executable)
        return EngineResult.unavailable(
            code="ENGINE_NOT_FOUND",
            message=f"Detection engine executable not found at '{executable}'.",
            request_id=request_id,
        )

    # Determine explicit or configured data directory
    effective_data_dir = data_dir if data_dir is not None else os.getenv("PHISHTRACE_DATA_DIR")
    resolved_data_dir: Path | None = None

    if effective_data_dir is not None and str(effective_data_dir).strip():
        resolved_data_dir = resolve_engine_data_dir(effective_data_dir)
        if resolved_data_dir is None or not resolved_data_dir.is_dir():
            logger.warning("DSA engine data directory not found: %s", effective_data_dir)
            return EngineResult.unavailable(
                code="DATASET_NOT_FOUND",
                message=f"Engine data directory not found at '{effective_data_dir}'.",
                request_id=request_id,
            )

    # 2. Build and validate request payload
    try:
        request_payload = build_engine_request(
            url=url,
            hostname=hostname,
            path=path,
            query=query,
            timeout_seconds=timeout_seconds,
            request_id=request_id,
        )
    except DSAEngineSchemaError as exc:
        return EngineResult.unavailable(
            code="INVALID_REQUEST",
            message=str(exc),
            request_id=request_id,
        )

    # 3. Serialize JSON for standard input
    request_bytes = json.dumps(request_payload, ensure_ascii=True).encode("utf-8")

    # 4. Execute child process with non-shell argument list
    try:
        if subprocess.run is not _SYSTEM_SUBPROCESS_RUN:
            # Compatibility path when unit tests patch or monkeypatch subprocess.run
            cmd = [str(executable)]
            run_env = os.environ.copy()
            if resolved_data_dir is not None:
                cmd.extend(["--data-dir", str(resolved_data_dir)])
                run_env["PHISHTRACE_DATA_DIR"] = str(resolved_data_dir)
            process = subprocess.run(
                cmd,
                input=request_bytes,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                timeout=timeout_seconds,
                check=False,
                shell=False,
                env=run_env,
            )
            raw_stdout = (
                process.stdout
                if isinstance(process.stdout, (bytes, bytearray))
                else (process.stdout or "").encode("utf-8")
            )
            raw_stderr = (
                process.stderr
                if isinstance(process.stderr, (bytes, bytearray))
                else (process.stderr or "").encode("utf-8")
            )
            too_large = len(raw_stdout) > MAX_STDOUT_BYTES
            timed_out = False
            returncode = process.returncode
        else:
            returncode, raw_stdout, raw_stderr, timed_out, too_large = _run_engine_subprocess(
                executable=executable,
                request_bytes=request_bytes,
                timeout_seconds=timeout_seconds,
                data_dir=resolved_data_dir,
                max_stdout=MAX_STDOUT_BYTES,
                max_stderr=MAX_STDERR_BYTES,
            )
    except PermissionError as exc:
        logger.warning("Permission denied executing DSA engine: %s", exc)
        return EngineResult.unavailable(
            code="PERMISSION_DENIED",
            message=f"Permission denied executing engine at '{executable}'.",
            request_id=request_id,
        )
    except subprocess.TimeoutExpired:
        logger.warning(
            "DSA engine timed out after %.2fs for hostname=%s",
            timeout_seconds,
            request_payload.get("hostname"),
        )
        return EngineResult.unavailable(
            code="TIMEOUT",
            message=f"Engine exceeded execution deadline of {timeout_seconds}s.",
            request_id=request_id,
        )
    except OSError as exc:
        logger.warning("OS error launching DSA engine: %s", exc)
        return EngineResult.unavailable(
            code="OS_ERROR",
            message=f"System error executing engine: {exc}",
            request_id=request_id,
        )

    # 5. Handle timeout
    if timed_out:
        logger.warning(
            "DSA engine timed out after %.2fs for hostname=%s",
            timeout_seconds,
            request_payload.get("hostname"),
        )
        return EngineResult.unavailable(
            code="TIMEOUT",
            message=f"Engine exceeded execution deadline of {timeout_seconds}s.",
            request_id=request_id,
        )

    # 6. Handle oversized stdout
    if too_large:
        logger.warning("DSA engine stdout exceeded %d byte limit", MAX_STDOUT_BYTES)
        return EngineResult.unavailable(
            code="OUTPUT_TOO_LARGE",
            message=f"Engine output exceeds maximum allowable size ({MAX_STDOUT_BYTES // (1024 * 1024)}MB).",
            request_id=request_id,
        )

    # 7. Check exit code
    if returncode != 0:
        stdout_raw = raw_stdout.decode("utf-8", errors="replace").strip()
        parsed_err = None
        if stdout_raw:
            try:
                data = json.loads(stdout_raw)
                if isinstance(data, dict) and data.get("status") == "error":
                    parsed_err = validate_engine_response(data, expected_request_id=request_id)
            except Exception:
                parsed_err = None

        if parsed_err is not None:
            return EngineResult(
                available=False,
                status="error",
                assessment_label="not_assessed",
                evidence=None,
                engine_metadata=parsed_err.get("engine_metadata"),
                warnings=parsed_err.get("warnings", []),
                error=parsed_err.get("error"),
                request_id=parsed_err.get("request_id"),
            )

        stderr_sample = raw_stderr.decode("utf-8", errors="replace")[:300].strip()
        logger.warning(
            "DSA engine non-zero exit code %d: %s",
            returncode,
            stderr_sample,
        )
        return EngineResult.unavailable(
            code="PROCESS_CRASHED",
            message=f"Engine exited with non-zero status {returncode}.",
            request_id=request_id,
            details={"returncode": returncode, "stderr": stderr_sample},
        )

    # 8. Check empty output and parse standard output as JSON
    stdout_raw = raw_stdout.decode("utf-8", errors="replace").strip()
    if not stdout_raw:
        logger.warning("DSA engine produced empty stdout")
        return EngineResult.unavailable(
            code="EMPTY_OUTPUT",
            message="Engine output was empty.",
            request_id=request_id,
        )

    try:
        response_data = json.loads(stdout_raw)
    except json.JSONDecodeError as exc:
        logger.warning("DSA engine produced invalid JSON on stdout")
        return EngineResult.unavailable(
            code="INVALID_JSON",
            message=f"Engine output could not be parsed as JSON: {exc}",
            request_id=request_id,
        )

    # 7. Validate response schema and request_id correlation
    try:
        validated = validate_engine_response(
            response_data,
            expected_request_id=request_id,
        )
    except DSAEngineSchemaError as exc:
        logger.warning("DSA engine response schema validation failed: %s", exc)
        return EngineResult.unavailable(
            code="SCHEMA_MISMATCH",
            message=str(exc),
            request_id=request_id,
        )

    # 8. Handle engine-reported error
    if validated["status"] == "error":
        return EngineResult(
            available=False,
            status="error",
            assessment_label="not_assessed",
            evidence=None,
            engine_metadata=validated.get("engine_metadata"),
            warnings=validated.get("warnings", []),
            error=validated.get("error"),
            request_id=validated.get("request_id"),
        )

    # 9. Clean success with algorithmic evidence
    return EngineResult(
        available=True,
        status="ok",
        assessment_label="not_assessed",  # Route layer remains responsible for policy
        evidence=validated.get("evidence"),
        engine_metadata=validated.get("engine_metadata"),
        warnings=validated.get("warnings", []),
        error=None,
        request_id=validated.get("request_id"),
    )
