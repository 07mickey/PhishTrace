"""Authentication routes for PhishTrace.

Implements real account registration, login, logout, and session inspection.
- Password hashes stored securely via werkzeug.security (never plaintext).
- Server-managed HttpOnly sessions via Flask signed cookies.
- Brute-force protection on login and registration via sliding-window rate limiter.
- Full server-side input validation.
- No sensitive error leakage.
"""
from __future__ import annotations

from flask import Blueprint, current_app, jsonify, request, session

from backend.services.user_service import (
    UserConflictError,
    ValidationError,
    authenticate_user,
    create_user,
    get_user_by_id,
)
from backend.services.guest_service import (
    GuestStorageError,
    attach_guest_cookie,
    get_or_create_guest_session,
)
from backend.utils.rate_limiter import get_client_ip, rate_limiter

auth_bp = Blueprint("auth", __name__)


@auth_bp.route("/api/auth/register", methods=["POST", "OPTIONS"])
def register():
    if request.method == "OPTIONS":
        return "", 204

    # Rate limiting: 10 registrations per 60 seconds per IP
    if current_app.config.get("RATE_LIMIT_ENABLED", True):
        client_ip = get_client_ip()
        allowed, retry_after = rate_limiter.is_allowed(
            f"auth_reg_{client_ip}", limit=10, window_seconds=60
        )
        if not allowed:
            resp = jsonify({
                "error": "Too many registration attempts. Please try again later.",
                "retry_after": retry_after,
            })
            resp.status_code = 429
            return resp

    payload = request.get_json(silent=True)
    if not isinstance(payload, dict):
        return jsonify({"error": "Request body must be a valid JSON object."}), 400

    username = payload.get("username")
    password = payload.get("password")
    email = payload.get("email")

    if not username or not password:
        return jsonify({"error": "Username and password are required."}), 400

    try:
        user = create_user(username=username, password=password, email=email)
        # Establish session
        session.clear()
        session["user_id"] = user["id"]
        session["username"] = user["username"]
        return jsonify({
            "status": "ok",
            "message": "Account created successfully.",
            "user": {
                "id": user["id"],
                "username": user["username"],
                "email": user["email"],
            },
        }), 201
    except ValidationError as exc:
        return jsonify({"error": str(exc)}), 400
    except UserConflictError as exc:
        return jsonify({"error": str(exc)}), 409
    except Exception as exc:
        current_app.logger.error("Registration error: %s", exc)
        return jsonify({"error": "Failed to create account. Please try again."}), 500


@auth_bp.route("/api/auth/login", methods=["POST", "OPTIONS"])
def login():
    if request.method == "OPTIONS":
        return "", 204

    # Rate limiting: 10 login attempts per 60 seconds per IP to mitigate brute force
    if current_app.config.get("RATE_LIMIT_ENABLED", True):
        client_ip = get_client_ip()
        allowed, retry_after = rate_limiter.is_allowed(
            f"auth_login_{client_ip}", limit=10, window_seconds=60
        )
        if not allowed:
            resp = jsonify({
                "error": "Too many failed login attempts. Please try again later.",
                "retry_after": retry_after,
            })
            resp.status_code = 429
            return resp

    payload = request.get_json(silent=True)
    if not isinstance(payload, dict):
        return jsonify({"error": "Request body must be a valid JSON object."}), 400

    identifier = payload.get("username") or payload.get("email")
    password = payload.get("password")

    if not identifier or not password:
        return jsonify({"error": "Username/email and password are required."}), 400

    user = authenticate_user(identifier, password)
    if not user:
        return jsonify({"error": "Invalid username or password."}), 401

    session.clear()
    session["user_id"] = user["id"]
    session["username"] = user["username"]

    return jsonify({
        "status": "ok",
        "message": "Signed in successfully.",
        "user": {
            "id": user["id"],
            "username": user["username"],
            "email": user["email"],
        },
    }), 200


@auth_bp.route("/api/auth/logout", methods=["POST", "OPTIONS"])
def logout():
    if request.method == "OPTIONS":
        return "", 204

    session.clear()
    return jsonify({
        "status": "ok",
        "message": "Signed out successfully.",
    }), 200


@auth_bp.route("/api/auth/me", methods=["GET", "OPTIONS"])
def get_current_user():
    if request.method == "OPTIONS":
        return "", 204

    user_id = session.get("user_id")
    user = get_user_by_id(user_id) if user_id else None
    if user_id and not user:
        session.clear()

    if not user:
        try:
            guest_session, should_set_cookie = get_or_create_guest_session()
            resp = jsonify({
                "authenticated": False,
                "user": None,
                "guest_usage": {
                    "used": guest_session["used"],
                    "limit": guest_session["limit"],
                    "remaining": guest_session["remaining"],
                    "exhausted": guest_session["exhausted"],
                },
            })
            resp.status_code = 200
            if should_set_cookie:
                attach_guest_cookie(resp, guest_session["guest_id"])
            return resp
        except GuestStorageError:
            return jsonify({
                "authenticated": False,
                "user": None,
                "guest_usage": None,
                "storage_unavailable": True,
            }), 200

    return jsonify({
        "authenticated": True,
        "user": {
            "id": user["id"],
            "username": user["username"],
            "email": user["email"],
        },
        "guest_usage": None,
    }), 200

