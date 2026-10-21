"""URL scan endpoint. This route never fetches the submitted URL."""
from __future__ import annotations

from typing import Any
from urllib.parse import urlsplit

from flask import Blueprint, current_app, jsonify, request

from backend.extensions import save_scan_result
from backend.models import ScanResult
from backend.schemas.scan_schema import validate_scan_payload
from backend.services.dsa_engine_bridge import EngineResult, invoke_dsa_engine
from backend.services.feature_extractor import extract_url_features
from backend.services.url_validator import validate_and_normalize_url

scan_bp = Blueprint("scan", __name__)


@scan_bp.post("/api/scan")
def scan_url():
    payload = request.get_json(silent=True)
    try:
        raw_url, request_id = validate_scan_payload(payload)
        normalized_url = validate_and_normalize_url(
            raw_url, max_length=current_app.config["MAX_URL_LENGTH"]
        )
    except ValueError as exc:
        return jsonify({"error": str(exc)}), 400

    features = extract_url_features(normalized_url)
    result = ScanResult.from_url(normalized_url, features)

    if current_app.config.get("STORE_SCAN_HISTORY", False):
        save_scan_result(result)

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
            request_id=request_id,
        )
    except Exception as exc:
        current_app.logger.warning("DSA engine bridge error: %s", exc)
        engine_result = EngineResult.unavailable(
            code="BRIDGE_ERROR",
            message="Internal bridge error during engine invocation.",
            request_id=request_id,
        )

    response_data: dict[str, Any] = {
        "status": "features_extracted",
        "url": normalized_url,
        "features": features,
    }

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
        response_data["assessment"] = {
            "label": "not_assessed",
            "message": (
                "URL structure features and engine evidence were extracted, but no "
                "automated assessment policy is enabled. This is not a safety verdict."
            ),
        }
    else:
        # Engine unavailable, unintegrated, crashed, timed out, or returned invalid data.
        # Diagnostics are logged internally; never leak internal details to clients.
        response_data["detection_engine"] = {"integrated": False}
        response_data["assessment"] = {
            "label": result.assessment,
            "message": (
                "URL structure features were extracted, but the phishing detection "
                "engine is not integrated. This is not a safety verdict."
            ),
        }

    return jsonify(response_data), 200
