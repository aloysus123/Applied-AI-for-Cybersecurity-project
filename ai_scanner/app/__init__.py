"""
Application Package for SentinelCode Local AI Vulnerability Scanner.
"""

from __future__ import annotations

from pathlib import Path
from typing import Optional

from app.core.database import ScanDatabase, get_database
from app.routes import register_all_routes
from app.web import SentinelASGIApp

_AI_SCANNER_ROOT = Path(__file__).resolve().parents[1]
DEFAULT_FRONTEND_DIST = _AI_SCANNER_ROOT / "frontend" / "dist"


def create_app(
    db_path: Optional[str | Path] = None,
    static_dist_dir: Optional[str | Path] = None,
) -> SentinelASGIApp:
    """Create and configure the SentinelCode ASGI application."""
    dist_path = Path(static_dist_dir) if static_dist_dir is not None else DEFAULT_FRONTEND_DIST
    app = SentinelASGIApp(static_dist_dir=dist_path)

    def db_getter() -> ScanDatabase:
        return get_database(db_path=db_path)

    # Ensure DB schema is initialized on startup
    db_getter()
    register_all_routes(app, db_getter)
    return app
