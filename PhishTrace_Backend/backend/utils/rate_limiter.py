"""In-memory sliding-window rate limiter for PhishTrace API endpoints.

Architecture & Scope Note:
--------------------------
This limiter provides deterministic in-memory request throttling within a single Python process.
It protects local development servers and standalone instances against automated request bursts
and denial-of-service without adding external infrastructure dependencies (such as Redis).

Note: In a multi-worker or distributed production deployment, an external shared-state limiter
(such as Redis or an API gateway) should be used instead.
"""
from __future__ import annotations

import threading
import time
from typing import Dict, List, Tuple


MAX_TRACKED_KEYS = 10000


class InMemoryRateLimiter:
    """Thread-safe sliding-window in-memory rate limiter with bounded memory."""

    def __init__(self, max_keys: int = MAX_TRACKED_KEYS) -> None:
        self._lock = threading.Lock()
        self._requests: Dict[str, List[float]] = {}
        self._max_keys = max_keys

    def is_allowed(
        self, key: str, *, limit: int, window_seconds: int, current_time: float | None = None
    ) -> Tuple[bool, int]:
        """Check whether a request for `key` is permitted under the rate limit.

        Parameters:
            key: Client identifier (e.g. remote IP address).
            limit: Maximum allowed requests within the sliding window.
            window_seconds: Window duration in seconds.
            current_time: Optional timestamp override for deterministic testing.

        Returns:
            (is_allowed: bool, retry_after: int)
            If allowed, returns (True, 0).
            If throttled, returns (False, retry_after_seconds).
        """
        if limit <= 0 or window_seconds <= 0:
            return True, 0

        now = current_time if current_time is not None else time.time()
        window_start = now - window_seconds

        with self._lock:
            # Memory protection: prevent unbounded dictionary growth under IP spoofing
            if key not in self._requests and len(self._requests) >= self._max_keys:
                # Prune completely expired keys
                expired = [k for k, ts in self._requests.items() if not ts or ts[-1] <= window_start]
                for exp_k in expired:
                    del self._requests[exp_k]
                # If still over capacity, remove an arbitrary oldest item
                if len(self._requests) >= self._max_keys:
                    first_k = next(iter(self._requests))
                    del self._requests[first_k]

            timestamps = self._requests.get(key, [])
            # Prune timestamps older than window_start
            valid_timestamps = [t for t in timestamps if t > window_start]

            if len(valid_timestamps) < limit:
                valid_timestamps.append(now)
                self._requests[key] = valid_timestamps
                return True, 0

            # Rate limit exceeded: calculate retry-after duration
            oldest_request = valid_timestamps[0]
            retry_after = max(1, int(window_seconds - (now - oldest_request)))
            self._requests[key] = valid_timestamps
            return False, retry_after

    def reset(self) -> None:
        """Reset all tracked client request history. Used for clean test isolation."""
        with self._lock:
            self._requests.clear()

    def get_tracked_count(self) -> int:
        """Return the number of currently tracked client keys."""
        with self._lock:
            return len(self._requests)


# Process-wide shared singleton instance
rate_limiter = InMemoryRateLimiter()


def get_client_ip() -> str:
    """Resolve client IP safely for rate limiting.

    Only trusts X-Forwarded-For when TRUST_PROXY_HEADERS is explicitly enabled,
    preventing clients from spoofing rate-limit keys in direct/local deployments.
    """
    from flask import current_app, request

    if current_app.config.get("TRUST_PROXY_HEADERS", False):
        forwarded_for = request.headers.get("X-Forwarded-For")
        if forwarded_for:
            first_entry = forwarded_for.split(",")[0].strip()
            if first_entry:
                return first_entry
    return request.remote_addr or "127.0.0.1"
