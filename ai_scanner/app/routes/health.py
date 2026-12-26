"""
Engine health, ChromaDB RAG statistics, and direct RAG knowledge lookup routes.
"""

from __future__ import annotations

from typing import Any, Callable

from app.core.database import ScanDatabase
from app.core.llm_orchestrator import check_ollama_health
from app.core.rag_engine import get_rag_engine
from app.core.scanner import BanditScanner
from app.web import Request, Response, SentinelASGIApp, json_response


def register_health_routes(app: SentinelASGIApp, db_getter: Callable[[], ScanDatabase]) -> None:
    @app.route("/api/health", methods=["GET"])
    def health(request: Request) -> Response:
        # 1. Bandit check
        scanner = BanditScanner()
        bandit_info: dict[str, Any] = {
            "available": True,
            "command": " ".join(scanner.bandit_command),
        }

        # 2. ChromaDB RAG check
        rag_info: dict[str, Any]
        try:
            stats = get_rag_engine().get_stats()
            rag_info = {
                "available": True,
                "total_chunks": stats.get("total_chunks", 0),
                "cwes_count": len(stats.get("by_cwe") or {}),
                "collection_name": stats.get("collection_name", ""),
                "by_doc_type": stats.get("by_doc_type") or {},
            }
        except Exception as exc:
            rag_info = {"available": False, "error": str(exc), "total_chunks": 0, "cwes_count": 0}

        # 3. Ollama check
        ollama_info = check_ollama_health()

        # 4. SQLite DB check
        try:
            db_getter()
            db_info: dict[str, Any] = {"available": True}
        except Exception as exc:
            db_info = {"available": False, "error": str(exc)}

        overall = (
            "ok"
            if (bandit_info["available"] and rag_info["available"] and db_info["available"] and ollama_info.get("reachable"))
            else "degraded"
        )
        return json_response(
            {
                "status": overall,
                "bandit": bandit_info,
                "rag": rag_info,
                "ollama": ollama_info,
                "database": db_info,
            },
            status_code=200,
        )

    @app.route("/api/rag/stats", methods=["GET"])
    def rag_stats(request: Request) -> Response:
        stats = get_rag_engine().get_stats()
        return json_response(stats, status_code=200)

    @app.route("/api/rag/query", methods=["POST"])
    def rag_query(request: Request) -> Response:
        body = request.json()
        cwe_id = str(body.get("cwe_id") or "CWE-UNKNOWN")
        snippet = str(body.get("code_snippet") or body.get("query") or "")
        top_k = max(1, min(15, int(body.get("top_k") or 5)))
        result = get_rag_engine().retrieve_context(
            cwe_id=cwe_id,
            code_snippet=snippet,
            top_k=top_k,
        )
        return json_response(result, status_code=200)
