"""
Modular API routes for SentinelCode.
"""

from __future__ import annotations

from typing import Any, Callable, Optional

from app.core.database import ScanDatabase
from app.security.auth import SESSION_COOKIE_NAME, verify_session_token
from app.web import Request, Response, SentinelASGIApp, json_response


def get_current_user(request: Request, db: ScanDatabase) -> Optional[dict[str, Any]]:
    """Resolve authenticated user from signed session cookie, or None."""
    token = request.cookies.get(SESSION_COOKIE_NAME)
    if not token:
        auth_header = request.headers.get("authorization", "")
        if auth_header.lower().startswith("bearer "):
            token = auth_header[7:].strip()
    payload = verify_session_token(token)
    if not payload:
        return None
    try:
        user_id = int(payload["uid"])
    except (KeyError, ValueError, TypeError):
        return None
    return db.get_user_by_id(user_id)


def require_auth(
    db_getter: Callable[[], ScanDatabase],
    handler: Callable[[Request, dict[str, Any]], Response],
) -> Callable[[Request], Response]:
    """Wrap a route handler so it requires a valid authenticated session."""

    def wrapped(request: Request) -> Response:
        user = get_current_user(request, db_getter())
        if user is None:
            return json_response({"error": "Authentication required."}, status_code=401)
        return handler(request, user)

    return wrapped


def register_all_routes(
    app: SentinelASGIApp,
    db_getter: Callable[[], ScanDatabase],
) -> None:
    """Register all SentinelCode REST API route modules onto `app`."""
    from .auth import register_auth_routes
    from .chat import register_chat_routes
    from .dashboard import register_dashboard_routes
    from .health import register_health_routes
    from .scans import register_scan_routes
    from .settings import register_settings_routes

    register_auth_routes(app, db_getter)
    register_health_routes(app, db_getter)
    register_dashboard_routes(app, db_getter)
    register_scan_routes(app, db_getter)
    register_chat_routes(app, db_getter)
    register_settings_routes(app, db_getter)
