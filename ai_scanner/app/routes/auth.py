"""
Authentication routes: register, login, logout, current user.
"""

from __future__ import annotations

import re
import sqlite3
from typing import Callable

from app.core.database import ScanDatabase
from app.routes import get_current_user
from app.security.auth import (
    DEFAULT_SESSION_TTL_SECONDS,
    SESSION_COOKIE_NAME,
    create_session_token,
    hash_password,
    verify_password,
)
from app.security.rate_limit import get_rate_limiter
from app.web import Request, Response, SentinelASGIApp, json_response

_USERNAME_RE = re.compile(r"^[A-Za-z0-9_.-]{3,32}$")


def register_auth_routes(app: SentinelASGIApp, db_getter: Callable[[], ScanDatabase]) -> None:
    limiter = get_rate_limiter()

    @app.route("/api/auth/register", methods=["POST"])
    def register(request: Request) -> Response:
        allowed, retry_after = limiter.check(f"auth:register:{request.client_ip}", limit=20, window_seconds=60)
        if not allowed:
            return json_response(
                {"error": "Too many registration attempts. Please try again shortly."},
                status_code=429,
                headers={"Retry-After": str(retry_after)},
            )

        body = request.json()
        username = str(body.get("username") or "").strip()
        email = str(body.get("email") or "").strip().lower()
        password = str(body.get("password") or "")
        display_name = str(body.get("display_name") or "").strip() or username

        if not _USERNAME_RE.match(username):
            return json_response(
                {"error": "Username must be 3-32 characters (letters, numbers, _, ., -)."},
                status_code=400,
            )
        if not email or "@" not in email or "." not in email.split("@", 1)[-1]:
            return json_response({"error": "Please enter a valid email address."}, status_code=400)

        try:
            pw_hash = hash_password(password)
        except ValueError as exc:
            return json_response({"error": str(exc)}, status_code=400)

        db = db_getter()
        if db.get_user_by_username(username) is not None:
            return json_response({"error": "Username is already taken."}, status_code=409)
        if db.get_user_by_email(email) is not None:
            return json_response({"error": "An account with that email already exists."}, status_code=409)

        try:
            user = db.create_user_with_password(
                username=username,
                email=email,
                password_hash=pw_hash,
                display_name=display_name,
                role="developer",
            )
        except sqlite3.IntegrityError:
            return json_response({"error": "Username or email is already registered."}, status_code=409)

        token = create_session_token(user_id=user["id"], role=user["role"])
        resp = json_response({"user": user}, status_code=201)
        resp.set_cookie(SESSION_COOKIE_NAME, token, max_age=DEFAULT_SESSION_TTL_SECONDS)
        return resp

    @app.route("/api/auth/login", methods=["POST"])
    def login(request: Request) -> Response:
        allowed, retry_after = limiter.check(f"auth:login:{request.client_ip}", limit=30, window_seconds=60)
        if not allowed:
            return json_response(
                {"error": "Too many login attempts. Please try again shortly."},
                status_code=429,
                headers={"Retry-After": str(retry_after)},
            )

        body = request.json()
        identifier = str(
            body.get("identifier") or body.get("email") or body.get("username") or ""
        ).strip()
        password = str(body.get("password") or "")

        if not identifier or not password:
            return json_response({"error": "Email/username and password are required."}, status_code=400)

        db = db_getter()
        record = db.get_user_by_login(identifier)
        if not record or not verify_password(password, str(record.get("password_hash") or "")):
            return json_response({"error": "Invalid credentials."}, status_code=401)

        user = {
            "id": record["id"],
            "username": record["username"],
            "email": record.get("email"),
            "display_name": record.get("display_name") or record["username"],
            "role": record["role"],
            "created_at": record["created_at"],
        }
        token = create_session_token(user_id=user["id"], role=user["role"])
        resp = json_response({"user": user}, status_code=200)
        resp.set_cookie(SESSION_COOKIE_NAME, token, max_age=DEFAULT_SESSION_TTL_SECONDS)
        return resp

    @app.route("/api/auth/logout", methods=["POST"])
    def logout(request: Request) -> Response:
        resp = json_response({"ok": True}, status_code=200)
        resp.delete_cookie(SESSION_COOKIE_NAME)
        return resp

    @app.route("/api/auth/me", methods=["GET"])
    def me(request: Request) -> Response:
        user = get_current_user(request, db_getter())
        return json_response({"authenticated": user is not None, "user": user}, status_code=200)
