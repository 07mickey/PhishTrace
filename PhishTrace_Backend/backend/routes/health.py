"""Health-check endpoint."""
from flask import Blueprint, jsonify, request

health_bp = Blueprint("health", __name__)


@health_bp.route("/api/health", methods=["GET", "OPTIONS"])
def health_check():
    if request.method == "OPTIONS":
        return "", 204
    return jsonify({"service": "PhishTrace API", "status": "ok"}), 200
