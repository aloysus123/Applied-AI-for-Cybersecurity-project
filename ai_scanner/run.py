#!/usr/bin/env python3
"""
SentinelCode Web Server Entrypoint.

Serves both the real REST API (`/api/*`) and the built React SPA from
`ai_scanner/frontend/dist/` using `uvicorn`.

Usage:
    ai_scanner/venv/Scripts/python.exe ai_scanner/run.py
    ai_scanner/venv/Scripts/python.exe ai_scanner/run.py --host 127.0.0.1 --port 5000
"""

from __future__ import annotations

import argparse
import logging
import os
import sys
from pathlib import Path

AI_SCANNER_ROOT = Path(__file__).resolve().parent
if str(AI_SCANNER_ROOT) not in sys.path:
    sys.path.insert(0, str(AI_SCANNER_ROOT))

import uvicorn

from app import create_app

app = create_app()


def main() -> None:
    parser = argparse.ArgumentParser(description="Run SentinelCode Local AI Vulnerability Scanner.")
    parser.add_argument(
        "--host",
        default=os.environ.get("APP_BIND_HOST", "127.0.0.1"),
        help="Host interface to bind (default: 127.0.0.1)",
    )
    parser.add_argument(
        "--port",
        type=int,
        default=int(os.environ.get("APP_PORT", "5000")),
        help="Port to listen on (default: 5000)",
    )
    parser.add_argument(
        "--log-level",
        default=os.environ.get("APP_LOG_LEVEL", "info"),
        help="Uvicorn log level (default: info)",
    )
    args = parser.parse_args()

    logging.basicConfig(
        level=getattr(logging, args.log_level.upper(), logging.INFO),
        format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
    )
    uvicorn.run(
        app,
        host=args.host,
        port=args.port,
        log_level=args.log_level.lower(),
    )


if __name__ == "__main__":
    main()
