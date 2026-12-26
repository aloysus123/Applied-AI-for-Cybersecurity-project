"""
Lightweight, Zero-External-Dependency ASGI Web Framework for SentinelCode.

Runs natively on `uvicorn` (already installed in `ai_scanner/venv`) and is
testable in-process via `httpx.ASGITransport`. Provides:
  - Typed path-parameter routing (`/api/scans/{scan_id}`)
  - JSON & multipart/form-data request parsing
  - Cookie reading & HttpOnly/SameSite cookie setting
  - Local Vite CORS support & defense-in-depth HTTP security headers
  - Static SPA serving from `ai_scanner/frontend/dist/`
"""

from __future__ import annotations

import asyncio
import email.parser
import email.policy
import inspect
import json
import logging
import mimetypes
import re
import urllib.parse
from dataclasses import dataclass, field
from http.cookies import SimpleCookie
from pathlib import Path
from typing import Any, Callable, Optional

logger = logging.getLogger(__name__)

_DEFAULT_ALLOWED_ORIGINS = {
    "http://localhost:5173",
    "http://127.0.0.1:5173",
    "http://localhost:4173",
    "http://127.0.0.1:4173",
    "http://localhost:5000",
    "http://127.0.0.1:5000",
}

MAX_REQUEST_BODY_BYTES = 5 * 1024 * 1024  # 5 MB


@dataclass
class Request:
    method: str
    path: str
    headers: dict[str, str]
    query_params: dict[str, str]
    path_params: dict[str, str]
    cookies: dict[str, str]
    body: bytes
    client_ip: str = "127.0.0.1"
    state: dict[str, Any] = field(default_factory=dict)

    def json(self) -> dict[str, Any]:
        if not self.body:
            return {}
        try:
            data = json.loads(self.body.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise ValueError(f"Invalid JSON body: {exc}") from exc
        if not isinstance(data, dict):
            raise ValueError("JSON body must be an object.")
        return data

    def parse_multipart(self) -> tuple[dict[str, str], dict[str, tuple[str, bytes]]]:
        """Parse multipart/form-data into (fields, files={field: (filename, bytes)})."""
        content_type = self.headers.get("content-type", "")
        if "multipart/form-data" not in content_type.lower():
            return {}, {}

        raw_msg = f"Content-Type: {content_type}\r\nMIME-Version: 1.0\r\n\r\n".encode("utf-8") + self.body
        parsed = email.parser.BytesParser(policy=email.policy.default).parsebytes(raw_msg)
        fields: dict[str, str] = {}
        files: dict[str, tuple[str, bytes]] = {}
        if not parsed.is_multipart():
            return fields, files

        for part in parsed.iter_parts():
            name = part.get_param("name", header="content-disposition")
            if not name:
                continue
            filename = part.get_filename()
            payload = part.get_payload(decode=True) or b""
            if filename:
                files[str(name)] = (str(filename), payload)
            else:
                fields[str(name)] = payload.decode("utf-8", errors="replace")
        return fields, files


class Response:
    def __init__(
        self,
        body: bytes | str = b"",
        status_code: int = 200,
        content_type: str = "application/octet-stream",
        headers: Optional[dict[str, str]] = None,
    ):
        self.body = body.encode("utf-8") if isinstance(body, str) else body
        self.status_code = int(status_code)
        self.headers: list[tuple[str, str]] = [("content-type", content_type)]
        if headers:
            for k, v in headers.items():
                self.headers.append((k.lower(), v))

    def set_cookie(
        self,
        name: str,
        value: str,
        *,
        max_age: Optional[int] = None,
        httponly: bool = True,
        samesite: str = "Lax",
        path: str = "/",
        secure: bool = False,
    ) -> "Response":
        parts = [f"{name}={value}", f"Path={path}", f"SameSite={samesite}"]
        if max_age is not None:
            parts.append(f"Max-Age={int(max_age)}")
        if httponly:
            parts.append("HttpOnly")
        if secure:
            parts.append("Secure")
        self.headers.append(("set-cookie", "; ".join(parts)))
        return self

    def delete_cookie(self, name: str, path: str = "/") -> "Response":
        return self.set_cookie(name, "", max_age=0, path=path)


def json_response(
    data: Any,
    status_code: int = 200,
    headers: Optional[dict[str, str]] = None,
) -> Response:
    payload = json.dumps(data, ensure_ascii=False).encode("utf-8")
    return Response(
        body=payload,
        status_code=status_code,
        content_type="application/json; charset=utf-8",
        headers=headers,
    )


def _compile_route_pattern(path: str) -> re.Pattern[str]:
    escaped = re.sub(r"\{([a-zA-Z_][a-zA-Z0-9_]*)\}", r"(?P<\1>[^/]+)", path)
    return re.compile(f"^{escaped}$")


class SentinelASGIApp:
    """Modular ASGI application with SPA static serving and security headers."""

    def __init__(self, static_dist_dir: Optional[Path] = None):
        self._routes: list[tuple[str, re.Pattern[str], Callable[..., Any]]] = []
        self.static_dist_dir = static_dist_dir

    def add_route(self, method: str, path: str, handler: Callable[..., Any]) -> None:
        self._routes.append((method.upper(), _compile_route_pattern(path), handler))

    def route(self, path: str, methods: Optional[list[str]] = None) -> Callable[[Callable[..., Any]], Callable[..., Any]]:
        allowed = [m.upper() for m in (methods or ["GET"])]

        def decorator(fn: Callable[..., Any]) -> Callable[..., Any]:
            for m in allowed:
                self.add_route(m, path, fn)
            return fn

        return decorator

    def _match_route(self, method: str, path: str) -> tuple[Optional[Callable[..., Any]], dict[str, str], bool]:
        path_matched = False
        for route_method, pattern, handler in self._routes:
            m = pattern.match(path)
            if m:
                path_matched = True
                if route_method == method:
                    return handler, m.groupdict(), True
        return None, {}, path_matched

    def _serve_spa_file(self, path: str) -> Response:
        if not self.static_dist_dir or not self.static_dist_dir.is_dir():
            return json_response(
                {
                    "status": "backend_ready",
                    "message": "SentinelCode API is running. Build frontend into ai_scanner/frontend/dist to serve the UI.",
                },
                status_code=200,
            )

        dist_root = self.static_dist_dir.resolve()
        rel = path.lstrip("/") or "index.html"
        candidate = (dist_root / rel).resolve()
        if candidate.is_relative_to(dist_root) and candidate.is_file():
            ctype, _ = mimetypes.guess_type(str(candidate))
            return Response(
                body=candidate.read_bytes(),
                status_code=200,
                content_type=ctype or "application/octet-stream",
            )

        # SPA fallback to index.html for client-side routes
        index_file = dist_root / "index.html"
        if index_file.is_file():
            return Response(
                body=index_file.read_bytes(),
                status_code=200,
                content_type="text/html; charset=utf-8",
            )
        return json_response({"error": "Not found"}, status_code=404)

    async def __call__(self, scope: dict[str, Any], receive: Callable[..., Any], send: Callable[..., Any]) -> None:
        if scope["type"] != "http":
            return

        method = str(scope.get("method", "GET")).upper()
        raw_path = str(scope.get("path", "/"))
        raw_headers = {
            k.decode("latin-1").lower(): v.decode("latin-1")
            for k, v in (scope.get("headers") or [])
        }
        origin = raw_headers.get("origin", "")

        # CORS preflight
        if method == "OPTIONS":
            resp = Response(b"", status_code=204, content_type="text/plain")
            await self._send_response(send, resp, origin)
            return

        # Read request body with size cap
        chunks: list[bytes] = []
        total_bytes = 0
        more_body = True
        too_large = False
        while more_body:
            event = await receive()
            chunk = event.get("body", b"")
            if chunk:
                total_bytes += len(chunk)
                if total_bytes > MAX_REQUEST_BODY_BYTES:
                    too_large = True
                else:
                    chunks.append(chunk)
            more_body = bool(event.get("more_body", False))

        if too_large:
            await self._send_response(
                send,
                json_response({"error": "Request payload exceeds 5 MB limit."}, status_code=413),
                origin,
            )
            return

        query_bytes = scope.get("query_string") or b""
        query_parsed = urllib.parse.parse_qs(query_bytes.decode("latin-1"), keep_blank_values=True)
        query_params = {k: v[-1] for k, v in query_parsed.items() if v}

        cookie_header = raw_headers.get("cookie", "")
        cookies: dict[str, str] = {}
        if cookie_header:
            jar = SimpleCookie()
            try:
                jar.load(cookie_header)
                cookies = {k: morsel.value for k, morsel in jar.items()}
            except Exception:
                cookies = {}

        client = scope.get("client")
        client_ip = str(client[0]) if isinstance(client, (list, tuple)) and client else "127.0.0.1"

        handler, path_params, path_matched = self._match_route(method, raw_path)
        if handler is None:
            if path_matched:
                resp = json_response({"error": "Method not allowed"}, status_code=405)
            elif raw_path.startswith("/api/"):
                resp = json_response({"error": "API endpoint not found"}, status_code=404)
            else:
                resp = self._serve_spa_file(raw_path)
            await self._send_response(send, resp, origin)
            return

        request = Request(
            method=method,
            path=raw_path,
            headers=raw_headers,
            query_params=query_params,
            path_params=path_params,
            cookies=cookies,
            body=b"".join(chunks),
            client_ip=client_ip,
        )

        try:
            if inspect.iscoroutinefunction(handler):
                result = await handler(request)
            else:
                result = await asyncio.to_thread(handler, request)
            resp = result if isinstance(result, Response) else json_response(result)
        except ValueError as exc:
            resp = json_response({"error": str(exc)}, status_code=400)
        except PermissionError as exc:
            resp = json_response({"error": str(exc)}, status_code=403)
        except Exception as exc:
            logger.exception("Unhandled error on %s %s: %s", method, raw_path, type(exc).__name__)
            resp = json_response({"error": "Internal server error"}, status_code=500)

        await self._send_response(send, resp, origin)

    @staticmethod
    async def _send_response(send: Callable[..., Any], resp: Response, origin: str) -> None:
        headers_out: list[tuple[bytes, bytes]] = [
            (k.encode("latin-1"), v.encode("latin-1")) for k, v in resp.headers
        ]
        headers_out.extend([
            (b"content-length", str(len(resp.body)).encode("latin-1")),
            (b"x-content-type-options", b"nosniff"),
            (b"x-frame-options", b"DENY"),
            (b"referrer-policy", b"strict-origin-when-cross-origin"),
            (b"cache-control", b"no-store" if any(k == "content-type" and "json" in v for k, v in resp.headers) else b"public, max-age=300"),
        ])
        if origin in _DEFAULT_ALLOWED_ORIGINS:
            headers_out.extend([
                (b"access-control-allow-origin", origin.encode("latin-1")),
                (b"access-control-allow-credentials", b"true"),
                (b"access-control-allow-methods", b"GET, POST, PUT, DELETE, OPTIONS"),
                (b"access-control-allow-headers", b"Content-Type, Authorization"),
                (b"vary", b"Origin"),
            ])

        await send({
            "type": "http.response.start",
            "status": resp.status_code,
            "headers": headers_out,
        })
        await send({
            "type": "http.response.body",
            "body": resp.body,
            "more_body": False,
        })
