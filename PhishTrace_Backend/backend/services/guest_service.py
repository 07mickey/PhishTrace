"""Server-managed anonymous guest session tracking and two-scan enforcement.

Security & Integrity Notes:
- Uses an HMAC-signed, HttpOnly, SameSite=Lax cookie (`pt_guest`) storing an opaque
  random guest_id. Client-provided counters are never trusted.
- Persists `scans_used` in SQLite (`guest_sessions` table) so page refreshes do not
  reset the allowance.
- Uses an atomic conditional SQL UPDATE (`WHERE scans_used < limit`) so concurrent
  requests cannot exceed the allowance.
- Expired guest sessions are pruned and rotated cleanly.
"""
from __future__ import annotations

import datetime
import secrets
import sqlite3
from typing import Any, Dict, Optional, Tuple

from flask import current_app, request
from itsdangerous import BadSignature, URLSafeSerializer

from backend.extensions import get_db

GUEST_COOKIE_NAME = "pt_guest"


class GuestStorageError(RuntimeError):
    """Raised when persistent guest session storage is unavailable."""
    pass


def _get_serializer() -> URLSafeSerializer:
    secret = current_app.config.get("SECRET_KEY") or "local-development-only-not-for-production"
    return URLSafeSerializer(secret, salt="phishtrace-guest-session-v1")


def _now_utc() -> datetime.datetime:
    return datetime.datetime.now(datetime.timezone.utc)


def _prune_expired_sessions(conn: sqlite3.Connection, now_iso: str) -> None:
    conn.execute("DELETE FROM guest_sessions WHERE expires_at <= ?", (now_iso,))


def _sign_guest_id(guest_id: str) -> str:
    return _get_serializer().dumps({"gid": guest_id})


def _unsign_guest_id(token: str) -> Optional[str]:
    if not token or not isinstance(token, str):
        return None
    try:
        data = _get_serializer().loads(token)
        gid = data.get("gid") if isinstance(data, dict) else None
        return gid if isinstance(gid, str) and len(gid) >= 16 else None
    except BadSignature:
        return None


def get_or_create_guest_session() -> Tuple[Dict[str, Any], bool]:
    """Resolve the current anonymous guest session from the signed cookie, or create one.

    Returns:
        (session_dict, should_set_cookie)
    """
    limit = int(current_app.config.get("GUEST_SCAN_LIMIT", 2))
    ttl_seconds = int(current_app.config.get("GUEST_SESSION_TTL_SECONDS", 7 * 24 * 60 * 60))
    now = _now_utc()
    now_iso = now.isoformat()
    raw_cookie = request.cookies.get(GUEST_COOKIE_NAME)
    guest_id = _unsign_guest_id(raw_cookie) if raw_cookie else None

    try:
        conn = get_db()
        if guest_id:
            row = conn.execute(
                """SELECT guest_id, scans_used, created_at, updated_at, expires_at
                   FROM guest_sessions
                   WHERE guest_id = ? AND expires_at > ?
                   LIMIT 1""",
                (guest_id, now_iso),
            ).fetchone()
            if row:
                used = int(row["scans_used"])
                remaining = max(0, limit - used)
                return {
                    "guest_id": row["guest_id"],
                    "used": used,
                    "limit": limit,
                    "remaining": remaining,
                    "exhausted": used >= limit,
                    "expires_at": row["expires_at"],
                }, False

        # Create a new persistent guest session
        _prune_expired_sessions(conn, now_iso)
        new_gid = secrets.token_urlsafe(24)
        expires_iso = (now + datetime.timedelta(seconds=ttl_seconds)).isoformat()
        conn.execute(
            """INSERT INTO guest_sessions (guest_id, scans_used, created_at, updated_at, expires_at)
               VALUES (?, 0, ?, ?, ?)""",
            (new_gid, now_iso, now_iso, expires_iso),
        )
        conn.commit()

        return {
            "guest_id": new_gid,
            "used": 0,
            "limit": limit,
            "remaining": limit,
            "exhausted": False,
            "expires_at": expires_iso,
        }, True
    except (sqlite3.Error, OSError) as exc:
        current_app.logger.warning("Guest session storage unavailable: %s", exc)
        raise GuestStorageError("Guest session storage is temporarily unavailable.") from exc


def consume_guest_scan(guest_id: Optional[str]) -> Tuple[bool, Dict[str, Any]]:
    """Atomically increment scans_used if below the configured limit.

    Returns:
        (allowed, updated_usage_dict)
    """
    limit = int(current_app.config.get("GUEST_SCAN_LIMIT", 2))
    if not guest_id:
        return True, {"used": 0, "limit": limit, "remaining": limit, "exhausted": False}

    now_iso = _now_utc().isoformat()
    try:
        conn = get_db()

        # Atomic conditional update prevents concurrent requests from exceeding the limit
        cursor = conn.execute(
            """UPDATE guest_sessions
               SET scans_used = scans_used + 1, updated_at = ?
               WHERE guest_id = ? AND scans_used < ? AND expires_at > ?""",
            (now_iso, guest_id, limit, now_iso),
        )
        conn.commit()

        row = conn.execute(
            "SELECT scans_used, expires_at FROM guest_sessions WHERE guest_id = ? LIMIT 1",
            (guest_id,),
        ).fetchone()

        used = int(row["scans_used"]) if row else limit
        remaining = max(0, limit - used)
        allowed = cursor.rowcount == 1

        return allowed, {
            "used": used,
            "limit": limit,
            "remaining": remaining,
            "exhausted": used >= limit,
        }
    except (sqlite3.Error, OSError) as exc:
        current_app.logger.warning("Failed to update guest session count: %s", exc)
        raise GuestStorageError("Guest session storage is temporarily unavailable.") from exc


def attach_guest_cookie(response, guest_id: str) -> None:
    """Attach the signed HttpOnly guest session cookie to an HTTP response."""
    ttl_seconds = int(current_app.config.get("GUEST_SESSION_TTL_SECONDS", 7 * 24 * 60 * 60))
    is_secure = bool(
        current_app.config.get("SESSION_COOKIE_SECURE", False)
        or current_app.config.get("ENV") == "production"
    )
    response.set_cookie(
        GUEST_COOKIE_NAME,
        _sign_guest_id(guest_id),
        max_age=ttl_seconds,
        httponly=True,
        samesite="Lax",
        secure=is_secure,
        path="/",
    )
