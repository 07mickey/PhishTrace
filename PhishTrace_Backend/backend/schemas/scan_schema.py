"""Minimal request schema validation without external dependencies."""
from __future__ import annotations

import re
from typing import Any

MAX_REQUEST_ID_LENGTH = 128
_CONTROL_CHARS = re.compile(r"[\x00-\x1f\x7f]")
ALLOWED_PAYLOAD_KEYS = {"url", "request_id"}


def validate_scan_payload(payload: Any) -> tuple[str, str | None]:
    """Validate the incoming JSON payload for /api/scan.

    Ensures payload is an object, 'url' is a non-empty string, and 'request_id'
    (if present) is a bounded string or null without control characters.
    Rejects unrecognized payload fields.
    """
    if not isinstance(payload, dict):
        raise ValueError("Send a JSON object containing a 'url' field.")
    if "url" not in payload:
        raise ValueError("The required 'url' field is missing.")
    url_value = payload["url"]
    if not isinstance(url_value, str):
        raise ValueError("The 'url' field must be a string.")

    unexpected_keys = set(payload.keys()) - ALLOWED_PAYLOAD_KEYS
    if unexpected_keys:
        raise ValueError(
            f"Unexpected field(s) in request payload: {', '.join(sorted(unexpected_keys))}."
        )

    request_id: str | None = None
    if "request_id" in payload:
        raw_req_id = payload["request_id"]
        if raw_req_id is not None:
            if not isinstance(raw_req_id, str):
                raise ValueError("The 'request_id' field must be a string or null.")
            cleaned_req_id = raw_req_id.strip()
            if cleaned_req_id:
                if len(cleaned_req_id) > MAX_REQUEST_ID_LENGTH:
                    raise ValueError(
                        f"The 'request_id' field must be {MAX_REQUEST_ID_LENGTH} characters or fewer."
                    )
                if _CONTROL_CHARS.search(cleaned_req_id):
                    raise ValueError(
                        "The 'request_id' field must not contain control characters."
                    )
                request_id = cleaned_req_id

    return url_value, request_id
