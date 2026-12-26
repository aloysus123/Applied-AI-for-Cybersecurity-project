"""
User preferences & local Ollama model configuration routes.
"""

from __future__ import annotations

from typing import Any, Callable

from app.core.database import ScanDatabase
from app.core.llm_orchestrator import check_ollama_health
from app.routes import require_auth
from app.web import Request, Response, SentinelASGIApp, json_response


def register_settings_routes(app: SentinelASGIApp, db_getter: Callable[[], ScanDatabase]) -> None:
    def _get_settings(request: Request, user: dict[str, Any]) -> Response:
        prefs = db_getter().get_user_preferences(int(user["id"]))
        ollama_info = check_ollama_health(model=prefs.get("default_model"))
        return json_response(
            {
                "preferences": prefs,
                "ollama": ollama_info,
            },
            status_code=200,
        )

    def _update_settings(request: Request, user: dict[str, Any]) -> Response:
        body = request.json()
        updates = body.get("preferences") if isinstance(body.get("preferences"), dict) else body
        prefs = db_getter().update_user_preferences(int(user["id"]), updates)
        return json_response({"preferences": prefs}, status_code=200)

    app.add_route("GET", "/api/settings", require_auth(db_getter, _get_settings))
    app.add_route("PUT", "/api/settings", require_auth(db_getter, _update_settings))
