"""Unit and Privacy Tests for the AI Forensics Assistant endpoints."""
from __future__ import annotations

import os
from unittest.mock import MagicMock, patch
import urllib.error
import pytest

from backend.app import create_app
from backend.routes.assistant import sanitize_url_for_telemetry


@pytest.fixture
def client():
    app = create_app({"ENV": "testing", "TESTING": True, "RATE_LIMIT_ENABLED": False})
    with app.test_client() as test_client:
        yield test_client


def test_assistant_status_unconfigured(client, monkeypatch):
    monkeypatch.delenv("PHISHTRACE_AI_API_KEY", raising=False)
    monkeypatch.delenv("GEMINI_API_KEY", raising=False)
    monkeypatch.delenv("OPENAI_API_KEY", raising=False)

    resp = client.get("/api/assistant/status")
    assert resp.status_code == 200
    data = resp.get_json()
    assert data["configured"] is False
    assert data["provider"] is None
    assert data["security_boundaries"]["zero_egress_target_urls"] is True
    assert data["security_boundaries"]["honest_assessment_preservation"] is True


def test_assistant_status_configured(client, monkeypatch):
    monkeypatch.setenv("PHISHTRACE_AI_API_KEY", "test-secret-key-123")
    monkeypatch.setenv("PHISHTRACE_AI_PROVIDER", "gemini")

    resp = client.get("/api/assistant/status")
    assert resp.status_code == 200
    data = resp.get_json()
    assert data["configured"] is True
    assert data["provider"] == "gemini"


def test_assistant_chat_validation_empty(client):
    resp = client.post("/api/assistant/chat", json={"message": "   "})
    assert resp.status_code == 400
    assert "Query message cannot be empty" in resp.get_json()["error"]


def test_assistant_chat_validation_too_long(client):
    resp = client.post("/api/assistant/chat", json={"message": "A" * 1001})
    assert resp.status_code == 400
    assert "exceeds maximum permitted length" in resp.get_json()["error"]


def test_assistant_chat_unconfigured_response(client, monkeypatch):
    monkeypatch.delenv("PHISHTRACE_AI_API_KEY", raising=False)
    monkeypatch.delenv("GEMINI_API_KEY", raising=False)
    monkeypatch.delenv("OPENAI_API_KEY", raising=False)

    resp = client.post("/api/assistant/chat", json={"message": "Explain Trie matches."})
    assert resp.status_code == 200
    data = resp.get_json()
    assert data["configured"] is False
    assert "AI Assistant is not configured" in data["error"]
    assert data["reply"] is None


def test_assistant_chat_configured_mocked(client, monkeypatch):
    monkeypatch.setenv("PHISHTRACE_AI_API_KEY", "test-mock-key")
    monkeypatch.setenv("PHISHTRACE_AI_PROVIDER", "gemini")

    with patch("backend.routes.assistant._call_gemini", return_value="The Trie matched 'login' in the path."):
        resp = client.post("/api/assistant/chat", json={
            "message": "Explain the Trie findings.",
            "include_scan_context": True,
            "scan_context": {
                "url": "https://paypa1.com/login",
                "features": {"url_length": 24},
                "evidence": {"trie_matches": [{"pattern": "login"}]},
                "assessment": {"label": "phishing"}
            }
        })
        assert resp.status_code == 200
        data = resp.get_json()
        assert data["configured"] is True
        assert data["provider"] == "gemini"
        assert "login" in data["reply"]
        assert data["grounded"] is True


# =============================================================================
# Task 4 Privacy & Redaction Tests
# =============================================================================


def test_assistant_chat_redacts_sensitive_url_tokens_before_provider_call(client, monkeypatch):
    """Target URL tokens, passwords, sessions, and emails are redacted before sending to LLM."""
    monkeypatch.setenv("PHISHTRACE_AI_API_KEY", "test-privacy-key")
    monkeypatch.setenv("PHISHTRACE_AI_PROVIDER", "gemini")

    raw_sensitive_url = (
        "https://admin:superSecretPassword@auth.targetbank.com/reset/password/"
        "c9a8f12d-45b6-7890-abcd-ef1234567890"
        "?token=secretToken998877&email=victim%40personal.org&session_id=sid1234567890abcdef"
        "#secretFragmentToken"
    )

    with patch("backend.routes.assistant._call_gemini", return_value="Analyzed safely.") as mock_call:
        resp = client.post("/api/assistant/chat", json={
            "message": "Explain risks in this URL.",
            "include_scan_context": True,
            "scan_context": {
                "url": raw_sensitive_url,
                "features": {"url_length": len(raw_sensitive_url)},
                "evidence": {"trie_matches": [{"pattern": "reset"}]},
                "assessment": {"label": "suspicious"}
            }
        })
        assert resp.status_code == 200

        mock_call.assert_called_once()
        _, _, _, user_prompt = mock_call.call_args[0]

        # Privacy checks: None of the sensitive values should be in the prompt sent to the LLM
        assert "superSecretPassword" not in user_prompt
        assert "admin:" not in user_prompt
        assert "secretToken998877" not in user_prompt
        assert "victim%40personal.org" not in user_prompt
        assert "victim@personal.org" not in user_prompt
        assert "sid1234567890abcdef" not in user_prompt
        assert "secretFragmentToken" not in user_prompt
        assert "c9a8f12d-45b6-7890-abcd-ef1234567890" not in user_prompt

        # Redacted placeholders must be present
        assert "[REDACTED" in user_prompt
        assert "token=[REDACTED]" in user_prompt
        assert "email=[REDACTED]" in user_prompt
        assert "session_id=[REDACTED]" in user_prompt


def test_assistant_chat_with_openai_provider(client, monkeypatch):
    """OpenAI provider calling works and transmits redacted context."""
    monkeypatch.setenv("OPENAI_API_KEY", "test-openai-key")
    monkeypatch.setenv("PHISHTRACE_AI_PROVIDER", "openai")

    with patch("backend.routes.assistant._call_openai", return_value="OpenAI safety analysis.") as mock_openai:
        resp = client.post("/api/assistant/chat", json={
            "message": "Is this lookalike suspicious?",
            "include_scan_context": True,
            "scan_context": {
                "url": "https://g00gle.com/auth?token=confidential123",
                "features": {"url_length": 45},
                "evidence": {"levenshtein_analysis": {"closest_candidate": "google"}},
                "assessment": {"label": "phishing"}
            }
        })
        assert resp.status_code == 200
        data = resp.get_json()
        assert data["provider"] == "openai"
        assert "OpenAI safety analysis" in data["reply"]

        _, _, _, prompt = mock_openai.call_args[0]
        assert "confidential123" not in prompt
        assert "token=[REDACTED]" in prompt


def test_sanitize_url_for_telemetry_unit_cases():
    """Unit tests for URL telemetry sanitization."""
    # 1. Query parameters all redacted
    sanitized = sanitize_url_for_telemetry("https://example.com/login?token=abc&session=123&user=john")
    assert "abc" not in sanitized
    assert "123" not in sanitized
    assert "john" not in sanitized
    assert sanitized == "https://example.com/login?token=[REDACTED]&session=[REDACTED]&user=[REDACTED]"

    # 2. Embedded credentials stripped
    sanitized_creds = sanitize_url_for_telemetry("https://user:password@target.org/path")
    assert "password" not in sanitized_creds
    assert "user:" not in sanitized_creds
    assert sanitized_creds == "https://target.org/path"

    # 3. UUID path segment redacted
    uuid_url = "https://service.com/verify/12345678-1234-5678-1234-567812345678"
    assert "12345678-1234-5678-1234-567812345678" not in sanitize_url_for_telemetry(uuid_url)
    assert "[REDACTED_TOKEN]" in sanitize_url_for_telemetry(uuid_url)

    # 4. Empty and unparsable inputs
    assert sanitize_url_for_telemetry("") == "N/A"
    assert sanitize_url_for_telemetry(None) == "N/A"


def test_assistant_chat_provider_http_error_does_not_leak_key(client, monkeypatch):
    """HTTP errors from AI providers do not leak API keys in the response."""
    test_key = "super-secret-production-ai-key-999"
    monkeypatch.setenv("PHISHTRACE_AI_API_KEY", test_key)
    monkeypatch.setenv("PHISHTRACE_AI_PROVIDER", "gemini")

    http_err = urllib.error.HTTPError(
        url="https://generativelanguage.googleapis.com",
        code=403,
        msg="Forbidden",
        hdrs={},
        fp=None,
    )
    with patch("backend.routes.assistant._call_gemini", side_effect=http_err):
        resp = client.post("/api/assistant/chat", json={"message": "Test question."})
        assert resp.status_code == 502
        body = resp.get_json()
        assert "AI Provider HTTP Error: 403 Forbidden" in body["error"]
        assert test_key not in resp.get_data(as_text=True)


def test_assistant_chat_provider_generic_exception_does_not_leak_details(client, monkeypatch):
    """Internal provider exceptions suppress tracebacks and keys."""
    test_key = "super-secret-key-internal"
    monkeypatch.setenv("PHISHTRACE_AI_API_KEY", test_key)
    monkeypatch.setenv("PHISHTRACE_AI_PROVIDER", "gemini")

    with patch("backend.routes.assistant._call_gemini", side_effect=RuntimeError("Internal OS SSL Failure")):
        resp = client.post("/api/assistant/chat", json={"message": "Test question."})
        assert resp.status_code == 500
        body = resp.get_json()
        assert "Suppressed for security" in body["error"].lower() or "error occurred" in body["error"].lower()
        assert "Internal OS SSL Failure" not in resp.get_data(as_text=True)
        assert test_key not in resp.get_data(as_text=True)
