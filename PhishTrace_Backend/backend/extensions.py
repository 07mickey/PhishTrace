"""Small standard-library SQLite extension; history is opt-in."""
from __future__ import annotations

import json
import sqlite3
from pathlib import Path
from typing import Any

from flask import current_app, g


def init_app(app) -> None:
    """Prepare database and close request-scoped connections."""
    app.teardown_appcontext(close_db)
    try:
        init_db(app.config["DATABASE_PATH"])
    except (sqlite3.Error, OSError) as exc:
        app.logger.warning(
            "Could not initialize database at %s: %s",
            app.config.get("DATABASE_PATH"),
            exc,
        )


def init_db(database_path: str) -> None:
    path = Path(database_path)
    path.parent.mkdir(parents=True, exist_ok=True)
    connection = sqlite3.connect(str(path), timeout=5)
    try:
        connection.execute(
            """
            CREATE TABLE IF NOT EXISTS scan_results (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                url_sha256 TEXT NOT NULL,
                created_at TEXT NOT NULL,
                features_json TEXT NOT NULL,
                assessment TEXT NOT NULL,
                request_id TEXT
            )
            """
        )
        connection.execute(
            """
            CREATE TABLE IF NOT EXISTS users (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                username TEXT UNIQUE NOT NULL COLLATE NOCASE,
                email TEXT,
                password_hash TEXT NOT NULL,
                created_at TEXT NOT NULL
            )
            """
        )
        connection.execute(
            """
            CREATE TABLE IF NOT EXISTS guest_sessions (
                guest_id TEXT PRIMARY KEY,
                scans_used INTEGER NOT NULL DEFAULT 0,
                created_at TEXT NOT NULL,
                updated_at TEXT NOT NULL,
                expires_at TEXT NOT NULL
            )
            """
        )
        # Non-destructive migration for existing databases created before request_id was added
        cursor = connection.execute("PRAGMA table_info(scan_results)")
        columns = {row[1] for row in cursor.fetchall()}
        if "request_id" not in columns:
            connection.execute("ALTER TABLE scan_results ADD COLUMN request_id TEXT")

        connection.execute(
            "CREATE INDEX IF NOT EXISTS ix_scan_results_created_at "
            "ON scan_results (created_at)"
        )
        connection.execute(
            "CREATE INDEX IF NOT EXISTS ix_scan_results_request_id "
            "ON scan_results (request_id)"
        )
        connection.execute(
            "CREATE UNIQUE INDEX IF NOT EXISTS ix_users_username "
            "ON users (username)"
        )
        connection.execute(
            "CREATE INDEX IF NOT EXISTS ix_guest_sessions_expires_at "
            "ON guest_sessions (expires_at)"
        )
        connection.commit()
    finally:
        connection.close()


def get_db() -> sqlite3.Connection:
    if "phishtrace_db" not in g:
        database_path = current_app.config["DATABASE_PATH"]
        Path(database_path).parent.mkdir(parents=True, exist_ok=True)
        connection = sqlite3.connect(database_path, timeout=5)
        connection.row_factory = sqlite3.Row
        g.phishtrace_db = connection
    return g.phishtrace_db


def close_db(_error: BaseException | None = None) -> None:
    connection = g.pop("phishtrace_db", None)
    if connection is not None:
        connection.close()


def save_scan_result(result: Any) -> bool:
    """Persist only a URL fingerprint and features; never retain the raw URL.

    Returns True if successfully written, or False if the database is unavailable.
    """
    try:
        connection = get_db()
        connection.execute(
            """INSERT INTO scan_results
               (url_sha256, created_at, features_json, assessment, request_id)
               VALUES (?, ?, ?, ?, ?)""",
            (
                result.url_sha256,
                result.created_at,
                json.dumps(result.features, sort_keys=True),
                result.assessment,
                getattr(result, "request_id", None),
            ),
        )
        connection.commit()
        return True
    except (sqlite3.Error, OSError) as exc:
        current_app.logger.warning(
            "Database unavailable; scan history entry could not be written: %s",
            exc,
        )
        return False
