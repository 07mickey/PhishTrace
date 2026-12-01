"""URL scan endpoint.

Privacy & Security Mandate:
- Scanning is strictly passive and lexical: never fetches or resolves the submitted URL.
- Submitted URLs are never logged to prevent leakage of credentials or sensitive tokens.
- Raw URLs are never retained in persistent storage (only cryptographic SHA-256 digests).
- Enforces configurable rate limiting on public POST submissions to mitigate denial-of-service.
"""
from __future__ import annotations

from typing import Any
from urllib.parse import urlsplit

from flask import Blueprint, current_app, jsonify, request, session

from backend.extensions import save_scan_result
from backend.models import ScanResult
from backend.schemas.scan_schema import validate_scan_payload
from backend.services.assessment_service import assess_url
from backend.services.dsa_engine_bridge import EngineResult, invoke_dsa_engine
from backend.services.feature_extractor import extract_url_features
from backend.services.guest_service import (
    GuestStorageError,
    attach_guest_cookie,
    consume_guest_scan,
    get_or_create_guest_session,
)
from backend.services.url_validator import validate_and_normalize_url
from backend.services.user_service import get_user_by_id
from backend.utils.rate_limiter import get_client_ip, rate_limiter

scan_bp = Blueprint("scan", __name__)


@scan_bp.route("/api/scan", methods=["POST", "OPTIONS"])
def scan_url():
    if request.method == "OPTIONS":
        return "", 204

    if current_app.config.get("RATE_LIMIT_ENABLED", True):
        client_ip = get_client_ip()
        limit = current_app.config.get("RATE_LIMIT_REQUESTS", 60)
        window = current_app.config.get("RATE_LIMIT_WINDOW_SECONDS", 60)
        allowed, retry_after = rate_limiter.is_allowed(client_ip, limit=limit, window_seconds=window)
        if not allowed:
            resp = jsonify({
                "error": "Rate limit exceeded. Please try again later.",
                "retry_after": retry_after,
            })
            resp.status_code = 429
            resp.headers["Retry-After"] = str(retry_after)
            return resp

    payload = request.get_json(silent=True)
    try:
        raw_url, request_id = validate_scan_payload(payload)
        normalized_url = validate_and_normalize_url(
            raw_url, max_length=current_app.config["MAX_URL_LENGTH"]
        )
    except ValueError as exc:
        return jsonify({"error": str(exc)}), 400

    # Determine authenticated vs anonymous guest status
    user_id = session.get("user_id")
    authenticated_user = get_user_by_id(user_id) if user_id else None
    if user_id and not authenticated_user:
        session.clear()

    guest_session = None
    should_set_guest_cookie = False
    if authenticated_user is None:
        try:
            guest_session, should_set_guest_cookie = get_or_create_guest_session()
        except GuestStorageError:
            return jsonify({
                "error": "Guest session verification is temporarily unavailable. Please try again or sign in.",
                "code": "GUEST_STORAGE_UNAVAILABLE",
            }), 503
        if guest_session["exhausted"]:
            resp = jsonify({
                "error": "Your two free investigations are complete. Sign in or create an account to continue investigating suspicious URLs.",
                "code": "GUEST_LIMIT_REACHED",
                "auth_required": True,
                "guest_usage": {
                    "used": guest_session["used"],
                    "limit": guest_session["limit"],
                    "remaining": 0,
                    "exhausted": True,
                },
            })
            resp.status_code = 403
            if should_set_guest_cookie:
                attach_guest_cookie(resp, guest_session["guest_id"])
            return resp

    try:
        features = extract_url_features(normalized_url)

        # Extract URL components for the engine interface contract
        parts = urlsplit(normalized_url)
        hostname = parts.hostname or ""
        path = parts.path or ""
        query = parts.query or ""

        # Invoke isolated C++ DSA detection engine via bridge
        try:
            engine_result = invoke_dsa_engine(
                url=normalized_url,
                hostname=hostname,
                path=path,
                query=query,
                timeout_seconds=current_app.config.get("ENGINE_TIMEOUT_SECONDS") or 1.5,
                engine_path=current_app.config.get("ENGINE_PATH"),
                data_dir=current_app.config.get("ENGINE_DATA_DIR"),
                request_id=request_id,
            )
        except Exception as exc:
            current_app.logger.warning("DSA engine bridge error: %s", exc)
            engine_result = EngineResult.unavailable(
                code="BRIDGE_ERROR",
                message="Internal bridge error during engine invocation.",
                request_id=request_id,
            )

        # Conservative assessment integration: strictly separates observed facts from inferred verdicts
        assessment = assess_url(
            url=normalized_url,
            features=features,
            engine_available=engine_result.available,
            evidence=engine_result.evidence,
        )

        # Count only genuinely completed investigations (not failed/unavailable engine runs)
        guest_usage_info = None
        if authenticated_user is None and guest_session is not None:
            completed_successfully = (
                engine_result.available and assessment.label != "not_assessed"
            )
            if completed_successfully:
                try:
                    allowed, guest_usage_info = consume_guest_scan(guest_session["guest_id"])
                except GuestStorageError:
                    return jsonify({
                        "error": "Guest session verification is temporarily unavailable. Please try again or sign in.",
                        "code": "GUEST_STORAGE_UNAVAILABLE",
                    }), 503
                if not allowed:
                    resp = jsonify({
                        "error": "Your two free investigations are complete. Sign in or create an account to continue investigating suspicious URLs.",
                        "code": "GUEST_LIMIT_REACHED",
                        "auth_required": True,
                        "guest_usage": guest_usage_info,
                    })
                    resp.status_code = 403
                    if should_set_guest_cookie:
                        attach_guest_cookie(resp, guest_session["guest_id"])
                    return resp
            else:
                guest_usage_info = {
                    "used": guest_session["used"],
                    "limit": guest_session["limit"],
                    "remaining": guest_session["remaining"],
                    "exhausted": guest_session["exhausted"],
                }

        if current_app.config.get("STORE_SCAN_HISTORY", False):
            result = ScanResult.from_url(
                normalized_url,
                features,
                assessment=assessment.label,
                request_id=request_id,
            )
            save_scan_result(result)

        response_data: dict[str, Any] = {
            "status": "features_extracted",
            "url": normalized_url,
            "features": features,
        }

        if guest_usage_info is not None:
            response_data["guest_usage"] = guest_usage_info

        if request_id is not None:
            response_data["request_id"] = request_id

        if engine_result.available and engine_result.evidence is not None:
            detection_engine_info: dict[str, Any] = {
                "integrated": True,
            }
            if engine_result.engine_metadata:
                detection_engine_info.update(engine_result.engine_metadata)
            if engine_result.warnings:
                detection_engine_info["warnings"] = engine_result.warnings

            response_data["detection_engine"] = detection_engine_info
            response_data["evidence"] = engine_result.evidence
        else:
            # Engine unavailable, unintegrated, crashed, timed out, or returned invalid data.
            # Diagnostics are logged internally; never leak internal details to clients.
            response_data["detection_engine"] = {"integrated": False}

        response_data["assessment"] = assessment.to_dict()

        resp = jsonify(response_data)
        resp.status_code = 200
        if should_set_guest_cookie and guest_session is not None:
            attach_guest_cookie(resp, guest_session["guest_id"])
        return resp
    except Exception as exc:
        current_app.logger.exception("Unexpected error in scan route: %s", exc)
        return jsonify({"error": "An internal server error occurred while scanning the URL."}), 500
