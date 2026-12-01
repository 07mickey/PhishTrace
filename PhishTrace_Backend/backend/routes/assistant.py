"""PhishTrace AI Cyber Forensics Assistant Endpoint.

Security & Grounding Mandate:
- Provider credentials (PHISHTRACE_AI_API_KEY / GEMINI_API_KEY / OPENAI_API_KEY) are server-side only.
- Strict zero-egress to target URLs: the assistant never executes HTTP, DNS, or socket requests to scanned URLs.
- Never overrides 'not_assessed' classification or declares target URLs 'safe'.
- Responses are strictly grounded in provided 15 lexical features and C++ DSA engine evidence.
- Truthful reporting: returns structured unconfigured status when no API key is provided.
"""
from __future__ import annotations

import json
import os
import re
import urllib.error
import urllib.request
from typing import Any
from urllib.parse import parse_qsl, urlsplit, urlunsplit

from flask import Blueprint, current_app, jsonify, request

from backend.utils.rate_limiter import rate_limiter

assistant_bp = Blueprint("assistant", __name__)

# Patterns for sensitive tokens, UUIDs, and secrets in URL paths
SENSITIVE_TOKEN_PATH_PATTERN = re.compile(
    r"(^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$)|"  # UUID
    r"(^[0-9a-fA-F]{16,}$)|"  # Hex token / digest
    r"(^[A-Za-z0-9_-]{24,}$)",  # Base64-like token
)

SENSITIVE_PREV_SEGMENTS = {
    "token", "session", "auth", "reset", "user", "password", "id", "key",
    "secret", "code", "ticket", "cred", "credentials", "verify",
}


def sanitize_url_for_telemetry(raw_url: str) -> str:
    """Sanitize URL to remove sensitive credentials, tokens, session IDs, and emails.

    Ensures that raw user credentials, session identifiers, query parameters,
    and sensitive path tokens are NEVER transmitted to third-party AI providers.
    """
    if not raw_url or not isinstance(raw_url, str):
        return "N/A"

    try:
        parts = urlsplit(raw_url)
    except Exception:
        return "[UNPARSABLE_URL]"

    scheme = parts.scheme or "https"
    hostname = parts.hostname or ""
    port_str = f":{parts.port}" if parts.port and parts.port not in (80, 443) else ""
    netloc = f"{hostname}{port_str}"

    # Sanitize path segments
    path_segments = parts.path.split("/")
    sanitized_segments: list[str] = []
    prev_seg = ""
    for seg in path_segments:
        if not seg:
            sanitized_segments.append("")
            continue
        lower_seg = seg.lower()
        if SENSITIVE_TOKEN_PATH_PATTERN.match(seg):
            sanitized_segments.append("[REDACTED_TOKEN]")
        elif prev_seg in SENSITIVE_PREV_SEGMENTS:
            sanitized_segments.append("[REDACTED_VALUE]")
        else:
            sanitized_segments.append(seg)
        prev_seg = lower_seg

    sanitized_path = "/".join(sanitized_segments)

    # Redact query parameter values while preserving parameter keys for structural analysis
    if parts.query:
        query_pairs = parse_qsl(parts.query, keep_blank_values=True)
        sanitized_query_pairs = []
        for key, _ in query_pairs:
            sanitized_query_pairs.append(f"{key}=[REDACTED]")
        sanitized_query = "&".join(sanitized_query_pairs)
    else:
        sanitized_query = ""

    sanitized_fragment = "[REDACTED]" if parts.fragment else ""

    return urlunsplit((scheme, netloc, sanitized_path, sanitized_query, sanitized_fragment))


def _get_ai_config() -> dict[str, Any]:
    """Retrieve AI configuration from server environment."""
    gemini_key = os.getenv("GEMINI_API_KEY")
    openai_key = os.getenv("OPENAI_API_KEY")
    generic_key = os.getenv("PHISHTRACE_AI_API_KEY")

    if generic_key:
        provider = os.getenv("PHISHTRACE_AI_PROVIDER", "gemini").lower()
        key = generic_key
    elif gemini_key:
        provider = "gemini"
        key = gemini_key
    elif openai_key:
        provider = "openai"
        key = openai_key
    else:
        return {"configured": False, "provider": None, "key": None, "model": None}

    model = os.getenv("PHISHTRACE_AI_MODEL")
    if not model:
        model = "gemini-1.5-flash" if provider == "gemini" else "gpt-4o-mini"

    return {
        "configured": True,
        "provider": provider,
        "key": key,
        "model": model,
    }


def _call_gemini(key: str, model: str, system_instruction: str, user_prompt: str) -> str:
    """Call Gemini REST API using standard library."""
    url = f"https://generativelanguage.googleapis.com/v1beta/models/{model}:generateContent?key={key}"
    payload = {
        "system_instruction": {
            "parts": [{"text": system_instruction}]
        },
        "contents": [
            {
                "parts": [{"text": user_prompt}]
            }
        ],
        "generationConfig": {
            "temperature": 0.2,
            "maxOutputTokens": 1024,
        }
    }
    req = urllib.request.Request(
        url,
        data=json.dumps(payload).encode("utf-8"),
        headers={"Content-Type": "application/json"},
        method="POST",
    )
    with urllib.request.urlopen(req, timeout=10.0) as resp:
        data = json.loads(resp.read().decode("utf-8"))
        candidates = data.get("candidates", [])
        if candidates and "content" in candidates[0]:
            parts = candidates[0]["content"].get("parts", [])
            if parts and "text" in parts[0]:
                return parts[0]["text"]
        return "No textual response generated by the provider."


def _call_openai(key: str, model: str, system_instruction: str, user_prompt: str) -> str:
    """Call OpenAI REST API using standard library."""
    url = "https://api.openai.com/v1/chat/completions"
    payload = {
        "model": model,
        "messages": [
            {"role": "system", "content": system_instruction},
            {"role": "user", "content": user_prompt},
        ],
        "temperature": 0.2,
        "max_tokens": 1024,
    }
    req = urllib.request.Request(
        url,
        data=json.dumps(payload).encode("utf-8"),
        headers={
            "Content-Type": "application/json",
            "Authorization": f"Bearer {key}",
        },
        method="POST",
    )
    with urllib.request.urlopen(req, timeout=10.0) as resp:
        data = json.loads(resp.read().decode("utf-8"))
        choices = data.get("choices", [])
        if choices and "message" in choices[0]:
            return choices[0]["message"].get("content", "")
        return "No textual response generated by the provider."


@assistant_bp.route("/api/assistant/status", methods=["GET", "OPTIONS"])
def assistant_status():
    """Report whether the server has an AI provider configured."""
    if request.method == "OPTIONS":
        return "", 204

    cfg = _get_ai_config()
    return jsonify({
        "service": "PhishTrace AI Forensics Assistant",
        "configured": cfg["configured"],
        "provider": cfg["provider"],
        "model": cfg["model"],
        "security_boundaries": {
            "zero_egress_target_urls": True,
            "no_target_url_fetching": True,
            "honest_assessment_preservation": True,
            "strict_telemetry_grounding": True,
        },
        "message": (
            "AI Assistant is ready."
            if cfg["configured"]
            else "AI Assistant is not configured on this server. Set PHISHTRACE_AI_API_KEY in the environment."
        ),
    }), 200


@assistant_bp.route("/api/assistant/chat", methods=["POST", "OPTIONS"])
def assistant_chat():
    """Provide grounded cybersecurity explanations based on scan evidence."""
    if request.method == "OPTIONS":
        return "", 204

    # Rate limiting check
    if current_app.config.get("RATE_LIMIT_ENABLED", True):
        forwarded_for = request.headers.get("X-Forwarded-For")
        client_ip = ""
        if forwarded_for:
            first_entry = forwarded_for.split(",")[0].strip()
            if first_entry:
                client_ip = first_entry
        if not client_ip:
            client_ip = request.remote_addr or "127.0.0.1"
        limit = current_app.config.get("RATE_LIMIT_REQUESTS", 60)
        window = current_app.config.get("RATE_LIMIT_WINDOW_SECONDS", 60)
        allowed, retry_after = rate_limiter.is_allowed(
            f"assistant:{client_ip}", limit=limit, window_seconds=window
        )
        if not allowed:
            resp = jsonify({
                "error": "Rate limit exceeded for AI Assistant queries.",
                "retry_after": retry_after,
            })
            resp.status_code = 429
            resp.headers["Retry-After"] = str(retry_after)
            return resp

    payload = request.get_json(silent=True) or {}
    message = str(payload.get("message", "")).strip()

    if not message:
        return jsonify({"error": "Query message cannot be empty."}), 400
    if len(message) > 1000:
        return jsonify({"error": "Query message exceeds maximum permitted length of 1000 characters."}), 400

    cfg = _get_ai_config()
    if not cfg["configured"]:
        return jsonify({
            "configured": False,
            "error": "AI Assistant is not configured on this server. Please configure PHISHTRACE_AI_API_KEY in the backend environment.",
            "reply": None,
        }), 200

    include_scan = bool(payload.get("include_scan_context", False))
    scan_context = payload.get("scan_context") if include_scan else None

    # Construct strict grounding system instruction
    system_instruction = (
        "You are the PhishTrace AI Cybersecurity Forensics Assistant. "
        "Your role is to explain URL lexical features, Data Structures & Algorithms (Trie matching, "
        "hierarchical hash lookup, Restricted Damerau-Levenshtein / OSA edit distance), and defensive best practices.\n"
        "STRICT GROUNDING RULES:\n"
        "1. NEVER declare any URL safe, benign, or harmless. Absence of matched indicators does not prove safety.\n"
        "2. Strictly uphold the verified assessment label ('phishing', 'suspicious', 'no_threat_indicators_found', or 'not_assessed'). Do NOT override the classification banner.\n"
        "3. NEVER attempt to fetch, ping, or resolve target URLs. You have zero network access to targets.\n"
        "4. Rely ONLY on the provided scan telemetry and verified DSA algorithms. Do not hallucinate threat intelligence feeds.\n"
        "5. Keep explanations direct, technically precise, and actionable for security analysts."
    )

    user_prompt = f"User Question: {message}\n"
    if scan_context and isinstance(scan_context, dict):
        raw_target_url = str(scan_context.get("url", ""))
        sanitized_target = sanitize_url_for_telemetry(raw_target_url)

        assessment_data = scan_context.get("assessment", {})
        label = (
            assessment_data.get("label", "not_assessed")
            if isinstance(assessment_data, dict)
            else "not_assessed"
        )

        user_prompt += (
            "\n--- VERIFIED SCAN TELEMETRY (PRIVACY SANITIZED) ---\n"
            f"Sanitized Target: {sanitized_target}\n"
            f"15 Lexical Features: {json.dumps(scan_context.get('features', {}), indent=2)}\n"
            f"Engine Evidence: {json.dumps(scan_context.get('evidence', {}), indent=2)}\n"
            f"Assessment Label: {label}\n"
            "----------------------------------------------------\n"
        )

    try:
        if cfg["provider"] == "gemini":
            reply_text = _call_gemini(cfg["key"], cfg["model"], system_instruction, user_prompt)
        elif cfg["provider"] == "openai":
            reply_text = _call_openai(cfg["key"], cfg["model"], system_instruction, user_prompt)
        else:
            reply_text = f"Unsupported provider {cfg['provider']}."

        return jsonify({
            "configured": True,
            "provider": cfg["provider"],
            "model": cfg["model"],
            "reply": reply_text,
            "grounded": bool(scan_context),
        }), 200
    except urllib.error.HTTPError as exc:
        current_app.logger.warning("AI Provider returned HTTP error: %s", exc.code)
        err_msg = f"AI Provider HTTP Error: {exc.code} {exc.reason}"
        return jsonify({"error": err_msg, "configured": True}), 502
    except urllib.error.URLError as exc:
        current_app.logger.warning("Network connection to AI Provider failed")
        err_msg = f"Network connection to AI Provider failed: {exc.reason}"
        return jsonify({"error": err_msg, "configured": True}), 502
    except Exception as exc:
        current_app.logger.warning("Assistant generation exception encountered")
        return jsonify({"error": "Assistant generation error occurred. Details suppressed for security.", "configured": True}), 500

