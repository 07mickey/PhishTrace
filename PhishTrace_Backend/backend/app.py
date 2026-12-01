"""PhishTrace Flask application factory and local entry point."""
from __future__ import annotations

import os

from flask import Flask, request

from backend.config import Config
from backend.extensions import init_app as init_extensions
from backend.routes.health import health_bp
from backend.routes.scan import scan_bp
from backend.routes.assistant import assistant_bp
from backend.routes.auth import auth_bp
from backend.utils.error_handlers import register_error_handlers
from backend.utils.logger import configure_logging


def create_app(test_config: dict | None = None) -> Flask:
    app = Flask(__name__)
    app.config.from_object(Config)
    if "PHISHTRACE_DATA_DIR" in os.environ:
        app.config["ENGINE_DATA_DIR"] = os.environ["PHISHTRACE_DATA_DIR"]
    if test_config:
        app.config.update(test_config)

    if not test_config or "SESSION_COOKIE_HTTPONLY" not in test_config:
        app.config["SESSION_COOKIE_HTTPONLY"] = True
    if not test_config or "SESSION_COOKIE_SAMESITE" not in test_config:
        app.config["SESSION_COOKIE_SAMESITE"] = "Lax"

    if app.config.get("ENV") == "production":
        secret_key = app.config.get("SECRET_KEY")
        if not secret_key or len(secret_key) < 32:
            raise RuntimeError(
                "PHISHTRACE_SECRET_KEY must be set to a high-entropy value of at least 32 characters in production."
            )
        if app.config.get("DEBUG"):
            raise RuntimeError("DEBUG mode must be disabled in production.")
        if not test_config or "SESSION_COOKIE_SECURE" not in test_config:
            app.config["SESSION_COOKIE_SECURE"] = True

    configure_logging(app)
    init_extensions(app)

    @app.after_request
    def add_security_and_cors_headers(response):
        # Standard defensive HTTP headers
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
        response.headers["Permissions-Policy"] = "camera=(), microphone=(), geolocation=()"
        response.headers["Content-Security-Policy"] = "default-src 'none'; frame-ancestors 'none';"

        # CORS policy
        origin = request.headers.get("Origin")
        allowed = app.config.get("CORS_ALLOWED_ORIGINS", [])
        if origin and (origin in allowed or (origin == "null" and "null" in allowed)):
            response.headers["Access-Control-Allow-Origin"] = origin
            response.headers["Access-Control-Allow-Methods"] = "POST, GET, OPTIONS"
            response.headers["Access-Control-Allow-Headers"] = "Content-Type, X-Requested-With, Accept, Authorization"
            response.headers["Access-Control-Allow-Credentials"] = "true"
            response.headers["Access-Control-Max-Age"] = "86400"
            response.headers["Vary"] = "Origin"
        return response

    app.register_blueprint(health_bp)
    app.register_blueprint(scan_bp)
    app.register_blueprint(assistant_bp)
    app.register_blueprint(auth_bp)
    register_error_handlers(app)
    return app


app = create_app()


if __name__ == "__main__":
    app.run(
        host=app.config["HOST"],
        port=app.config["PORT"],
        debug=app.config["DEBUG"],
    )
