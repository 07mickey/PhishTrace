"""User service providing database persistence and password security."""
from __future__ import annotations

import datetime
import re
import sqlite3
from typing import Any, Dict, Optional

from werkzeug.security import check_password_hash, generate_password_hash

from backend.extensions import get_db

USERNAME_REGEX = re.compile(r"^[a-zA-Z0-9_-]{3,30}$")
EMAIL_REGEX = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")


class UserServiceError(Exception):
    """Base exception for user service errors."""
    pass


class ValidationError(UserServiceError):
    """Raised when user input fails validation."""
    pass


class UserConflictError(UserServiceError):
    """Raised when a username or email is already taken."""
    pass


def validate_username(username: str) -> str:
    if not isinstance(username, str):
        raise ValidationError("Username must be a string.")
    cleaned = username.strip()
    if not USERNAME_REGEX.match(cleaned):
        raise ValidationError(
            "Username must be 3-30 characters long and contain only letters, numbers, hyphens, or underscores."
        )
    return cleaned


def validate_email(email: Optional[str]) -> Optional[str]:
    if not email:
        return None
    if not isinstance(email, str):
        raise ValidationError("Email must be a string.")
    cleaned = email.strip().lower()
    if len(cleaned) > 254 or not EMAIL_REGEX.match(cleaned):
        raise ValidationError("Invalid email address format.")
    return cleaned


def validate_password(password: str) -> str:
    if not isinstance(password, str):
        raise ValidationError("Password must be a string.")
    if len(password) < 8:
        raise ValidationError("Password must be at least 8 characters long.")
    if len(password) > 128:
        raise ValidationError("Password must not exceed 128 characters.")
    return password


def create_user(username: str, password: str, email: Optional[str] = None) -> Dict[str, Any]:
    """Validate, hash password, and persist a new user record."""
    clean_username = validate_username(username)
    clean_password = validate_password(password)
    clean_email = validate_email(email)

    password_hash = generate_password_hash(clean_password)
    created_at = datetime.datetime.now(datetime.timezone.utc).isoformat()

    conn = get_db()
    try:
        cursor = conn.execute(
            """INSERT INTO users (username, email, password_hash, created_at)
               VALUES (?, ?, ?, ?)""",
            (clean_username, clean_email, password_hash, created_at),
        )
        conn.commit()
        user_id = cursor.lastrowid
        return {
            "id": user_id,
            "username": clean_username,
            "email": clean_email,
            "created_at": created_at,
        }
    except sqlite3.IntegrityError:
        raise UserConflictError("A user with this username already exists.")


def authenticate_user(identifier: str, password: str) -> Optional[Dict[str, Any]]:
    """Verify credentials and return user info, or None on mismatch."""
    if not identifier or not password or not isinstance(identifier, str) or not isinstance(password, str):
        return None

    clean_id = identifier.strip()
    conn = get_db()
    cursor = conn.execute(
        """SELECT id, username, email, password_hash, created_at
           FROM users
           WHERE username = ? OR (email IS NOT NULL AND email = ?)
           LIMIT 1""",
        (clean_id, clean_id.lower()),
    )
    row = cursor.fetchone()
    if not row:
        return None

    if not check_password_hash(row["password_hash"], password):
        return None

    return {
        "id": row["id"],
        "username": row["username"],
        "email": row["email"],
        "created_at": row["created_at"],
    }


def get_user_by_id(user_id: int) -> Optional[Dict[str, Any]]:
    """Retrieve user by ID."""
    if not user_id:
        return None
    conn = get_db()
    cursor = conn.execute(
        """SELECT id, username, email, created_at
           FROM users WHERE id = ? LIMIT 1""",
        (user_id,),
    )
    row = cursor.fetchone()
    if not row:
        return None
    return {
        "id": row["id"],
        "username": row["username"],
        "email": row["email"],
        "created_at": row["created_at"],
    }

