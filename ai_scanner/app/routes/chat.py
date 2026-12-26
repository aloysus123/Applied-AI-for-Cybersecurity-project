"""
AI Security Assistant chat routes wired to ChromaDB RAG + local Ollama.
"""

from __future__ import annotations

from typing import Any, Callable, Optional

from app.core.chat_service import OllamaUnavailableError, run_security_chat
from app.core.database import ScanDatabase
from app.routes import require_auth
from app.security.rate_limit import get_rate_limiter
from app.web import Request, Response, SentinelASGIApp, json_response


def _parse_optional_int(val: Any) -> Optional[int]:
    if val is None or val == "":
        return None
    return int(val)


def register_chat_routes(app: SentinelASGIApp, db_getter: Callable[[], ScanDatabase]) -> None:
    limiter = get_rate_limiter()

    def _list_messages(request: Request, user: dict[str, Any]) -> Response:
        try:
            scan_id = _parse_optional_int(request.query_params.get("scan_id"))
            finding_index = _parse_optional_int(request.query_params.get("finding_index"))
        except ValueError:
            return json_response({"error": "scan_id and finding_index must be integers."}, status_code=400)

        msgs = db_getter().get_assistant_messages(
            user_id=int(user["id"]),
            scan_id=scan_id,
            finding_index=finding_index,
        )
        return json_response({"messages": msgs}, status_code=200)

    def _send_message(request: Request, user: dict[str, Any]) -> Response:
        allowed, retry_after = limiter.check(f"chat:send:{user['id']}", limit=30, window_seconds=60)
        if not allowed:
            return json_response(
                {"error": "Chat rate limit exceeded. Please wait before sending another message."},
                status_code=429,
                headers={"Retry-After": str(retry_after)},
            )

        body = request.json()
        message = str(body.get("message") or "").strip()
        if not message:
            return json_response({"error": "Message cannot be empty."}, status_code=400)

        try:
            scan_id = _parse_optional_int(body.get("scan_id"))
            finding_index = _parse_optional_int(body.get("finding_index"))
        except ValueError:
            return json_response({"error": "scan_id and finding_index must be integers."}, status_code=400)

        db = db_getter()
        prefs = db.get_user_preferences(int(user["id"]))
        model = str(body.get("model") or prefs.get("default_model") or "").strip() or None

        try:
            result = run_security_chat(
                user_id=int(user["id"]),
                message=message,
                db=db,
                scan_id=scan_id,
                finding_index=finding_index,
                model=model,
            )
            return json_response(result, status_code=200)
        except OllamaUnavailableError as exc:
            return json_response(
                {
                    "error": str(exc),
                    "ollama_reachable": False,
                    "rag_references": exc.rag_references,
                },
                status_code=503,
            )

    def _clear_messages(request: Request, user: dict[str, Any]) -> Response:
        try:
            scan_id = _parse_optional_int(request.query_params.get("scan_id"))
            finding_index = _parse_optional_int(request.query_params.get("finding_index"))
        except ValueError:
            return json_response({"error": "scan_id and finding_index must be integers."}, status_code=400)

        deleted = db_getter().clear_assistant_messages(
            user_id=int(user["id"]),
            scan_id=scan_id,
            finding_index=finding_index,
        )
        return json_response({"deleted": deleted}, status_code=200)

    app.add_route("GET", "/api/chat/messages", require_auth(db_getter, _list_messages))
    app.add_route("POST", "/api/chat", require_auth(db_getter, _send_message))
    app.add_route("DELETE", "/api/chat/messages", require_auth(db_getter, _clear_messages))
