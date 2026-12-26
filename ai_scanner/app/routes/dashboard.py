"""
Dashboard metrics route backed by real SQLite scan history.
"""

from __future__ import annotations

from typing import Any, Callable, Optional

from app.core.database import ScanDatabase
from app.routes import require_auth
from app.web import Request, Response, SentinelASGIApp, json_response

_RANGE_TO_DAYS: dict[str, Optional[int]] = {
    "7d": 7,
    "30d": 30,
    "90d": 90,
    "all": None,
}


def register_dashboard_routes(app: SentinelASGIApp, db_getter: Callable[[], ScanDatabase]) -> None:
    def _get_dashboard(request: Request, user: dict[str, Any]) -> Response:
        raw_range = str(request.query_params.get("range") or "30d").strip().lower()
        if raw_range not in _RANGE_TO_DAYS:
            raw_range = "30d"
        days = _RANGE_TO_DAYS[raw_range]
        metrics = db_getter().get_dashboard_metrics(
            user_id=int(user["id"]),
            trend_limit=14,
            recent_limit=10,
            days=days,
        )
        return json_response(metrics, status_code=200)

    app.add_route("GET", "/api/dashboard", require_auth(db_getter, _get_dashboard))
