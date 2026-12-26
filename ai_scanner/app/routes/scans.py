"""
Scan execution, job progress polling, scan history, JSON export, and
real repository test file loader routes.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any, Callable

from app.core.database import ScanDatabase
from app.core.scan_jobs import format_scan_detail_response, get_scan_job_manager
from app.routes import require_auth
from app.security.rate_limit import get_rate_limiter
from app.security.sanitizer import (
    sanitize_directory_name,
    sanitize_filename,
    sanitize_relative_py_path,
)

MAX_DIRECTORY_FILES = 200
MAX_DIRECTORY_TOTAL_BYTES = 5 * 1024 * 1024  # 5 MB
from app.web import Request, Response, SentinelASGIApp, json_response

_AI_SCANNER_ROOT = Path(__file__).resolve().parents[2]
_REPO_ROOT = _AI_SCANNER_ROOT.parent


def _discover_repo_samples() -> list[dict[str, Any]]:
    """Discover real local vulnerable Python test files in the repository."""
    candidates: list[tuple[str, str, str, Path]] = [
        (
            "cmdi_example",
            "OS Command Injection Sample",
            "Minimal Python script with subprocess shell=True (CWE-78)",
            _AI_SCANNER_ROOT / "tests" / "sample_vuln_code" / "cmdi_example.py",
        ),
        (
            "sqli_example",
            "SQL Injection Sample",
            "SQLite query constructed via f-string formatting (CWE-89)",
            _AI_SCANNER_ROOT / "tests" / "sample_vuln_code" / "sqli_example.py",
        ),
        (
            "hardcoded_secrets",
            "Hardcoded Secrets Sample",
            "Plaintext DB password and AWS key embedded in code (CWE-259)",
            _AI_SCANNER_ROOT / "tests" / "sample_vuln_code" / "hardcoded_secrets.py",
        ),
        (
            "breakableflask",
            "BreakableFlask Vulnerable App",
            "Multi-vulnerability Flask benchmark app (SQLi, CMDi, SSTI, Pickle, XXE)",
            _REPO_ROOT / "vulnerable_apps" / "breakableflask-master" / "app.py",
        ),
    ]
    samples: list[dict[str, Any]] = []
    for sample_id, name, desc, path in candidates:
        if path.is_file():
            try:
                content = path.read_text(encoding="utf-8", errors="replace")
                samples.append({
                    "id": sample_id,
                    "name": name,
                    "filename": path.name,
                    "description": desc,
                    "lines": len(content.splitlines()),
                    "_path": path,
                })
            except OSError:
                continue
    return samples


def register_scan_routes(app: SentinelASGIApp, db_getter: Callable[[], ScanDatabase]) -> None:
    limiter = get_rate_limiter()
    job_manager = get_scan_job_manager()

    def _list_samples(request: Request, user: dict[str, Any]) -> Response:
        items = [
            {k: v for k, v in s.items() if not k.startswith("_")}
            for s in _discover_repo_samples()
        ]
        return json_response({"samples": items}, status_code=200)

    def _get_sample(request: Request, user: dict[str, Any]) -> Response:
        sample_id = request.path_params.get("sample_id", "")
        for s in _discover_repo_samples():
            if s["id"] == sample_id:
                code = s["_path"].read_text(encoding="utf-8", errors="replace")
                return json_response(
                    {
                        "id": s["id"],
                        "name": s["name"],
                        "filename": s["filename"],
                        "code": code,
                    },
                    status_code=200,
                )
        return json_response({"error": "Sample file not found."}, status_code=404)

    def _create_scan(request: Request, user: dict[str, Any]) -> Response:
        allowed, retry_after = limiter.check(f"scans:create:{user['id']}", limit=20, window_seconds=60)
        if not allowed:
            return json_response(
                {"error": "Scan rate limit exceeded. Please wait before submitting another scan."},
                status_code=429,
                headers={"Retry-After": str(retry_after)},
            )

        db = db_getter()
        prefs = db.get_user_preferences(int(user["id"]))

        content_type = request.headers.get("content-type", "").lower()
        code = ""
        filename = "snippet.py"
        source_type = "snippet"
        directory_files = None
        directory_name = None
        options: dict[str, Any] = {}

        if "multipart/form-data" in content_type:
            fields, files = request.parse_multipart()
            if "file" not in files:
                return json_response({"error": "No Python file uploaded in field 'file'."}, status_code=400)
            raw_name, raw_bytes = files["file"]
            if not raw_name.lower().endswith(".py"):
                return json_response({"error": "Only .py Python source files are supported."}, status_code=400)
            filename = sanitize_filename(raw_name)
            code = raw_bytes.decode("utf-8", errors="replace")
            source_type = "file"
            options = fields
        else:
            body = request.json()
            options = body
            raw_files = body.get("files")
            if raw_files is not None:
                if not isinstance(raw_files, list) or len(raw_files) == 0:
                    return json_response(
                        {"error": "Directory scan requires a non-empty 'files' list."},
                        status_code=400,
                    )
                directory_name = sanitize_directory_name(str(body.get("directory_name") or "project_folder"))
                validated_files: list[dict[str, str]] = []
                total_bytes = 0
                for item in raw_files:
                    if not isinstance(item, dict):
                        return json_response({"error": "Each entry in 'files' must be an object with 'path' and 'code'."}, status_code=400)
                    raw_path = str(item.get("path") or "")
                    try:
                        rel_path = sanitize_relative_py_path(raw_path)
                    except ValueError as exc:
                        return json_response({"error": str(exc)}, status_code=400)
                    if rel_path is None:
                        continue
                    file_code = str(item.get("code") or "")
                    total_bytes += len(file_code.encode("utf-8", errors="replace"))
                    if len(validated_files) >= MAX_DIRECTORY_FILES:
                        return json_response(
                            {"error": f"Directory scan exceeds maximum of {MAX_DIRECTORY_FILES} Python files."},
                            status_code=400,
                        )
                    if total_bytes > MAX_DIRECTORY_TOTAL_BYTES:
                        return json_response(
                            {"error": "Directory scan exceeds 5 MB total code size limit."},
                            status_code=413,
                        )
                    validated_files.append({"path": rel_path, "code": file_code})

                if not validated_files:
                    return json_response(
                        {"error": "No scannable Python (.py) files found in the uploaded folder."},
                        status_code=400,
                    )
                directory_files = validated_files
                source_type = "directory"
                filename = directory_name
            else:
                code = str(body.get("code") or "")
                raw_name = str(body.get("filename") or "").strip()
                if raw_name:
                    filename = sanitize_filename(raw_name)
                    source_type = "file"
                else:
                    filename = "snippet.py"
                    source_type = "snippet"

        if directory_files is None and not code.strip():
            return json_response({"error": "Source code cannot be empty."}, status_code=400)

        def _parse_bool(val: Any, default: bool) -> bool:
            if val is None:
                return default
            if isinstance(val, bool):
                return val
            return str(val).strip().lower() in {"1", "true", "yes", "on"}

        model = str(options.get("model") or prefs.get("default_model") or "").strip() or None
        top_k = max(1, min(15, int(options.get("top_k") or prefs.get("top_k", 5))))
        max_findings_raw = options.get("max_findings", prefs.get("max_findings", 20))
        max_findings = max(1, min(100, int(max_findings_raw))) if max_findings_raw not in (None, "") else None
        verify_patches = _parse_bool(options.get("verify_patches"), bool(prefs.get("verify_patches", True)))
        max_patch_retries = max(0, min(5, int(options.get("max_patch_retries", prefs.get("max_patch_retries", 2)))))
        group_nearby = _parse_bool(options.get("group_nearby"), bool(prefs.get("group_nearby", True)))
        run_async = _parse_bool(options.get("async"), True)

        job = job_manager.start_job(
            user_id=int(user["id"]),
            code=code,
            filename=filename,
            source_type=source_type,
            db=db,
            files=directory_files,
            directory_name=directory_name,
            model=model,
            top_k=top_k,
            max_findings=max_findings,
            verify_patches=verify_patches,
            max_patch_retries=max_patch_retries,
            group_nearby=group_nearby,
            run_async=run_async,
        )

        if not run_async:
            if job["status"] == "failed":
                return json_response({"error": job["error"] or "Scan failed", "job": job}, status_code=400)
            scan_rec = db.get_scan(scan_id=int(job["scan_id"]), user_id=int(user["id"]))
            return json_response(format_scan_detail_response(scan_rec), status_code=201)

        return json_response(job, status_code=202)

    def _get_job(request: Request, user: dict[str, Any]) -> Response:
        job_id = request.path_params.get("job_id", "")
        job = job_manager.get_job(job_id, int(user["id"]))
        if job is None:
            return json_response({"error": "Scan job not found."}, status_code=404)
        return json_response(job, status_code=200)

    def _list_scans(request: Request, user: dict[str, Any]) -> Response:
        limit = max(1, min(100, int(request.query_params.get("limit") or 50)))
        offset = max(0, int(request.query_params.get("offset") or 0))
        scans = db_getter().list_scans(user_id=int(user["id"]), limit=limit, offset=offset)
        return json_response({"scans": scans}, status_code=200)

    def _get_scan(request: Request, user: dict[str, Any]) -> Response:
        try:
            scan_id = int(request.path_params.get("scan_id", ""))
        except ValueError:
            return json_response({"error": "Invalid scan ID."}, status_code=400)
        rec = db_getter().get_scan(scan_id=scan_id, user_id=int(user["id"]))
        if rec is None:
            return json_response({"error": "Scan not found."}, status_code=404)
        return json_response(format_scan_detail_response(rec), status_code=200)

    def _delete_scan(request: Request, user: dict[str, Any]) -> Response:
        try:
            scan_id = int(request.path_params.get("scan_id", ""))
        except ValueError:
            return json_response({"error": "Invalid scan ID."}, status_code=400)
        deleted = db_getter().delete_scan(scan_id=scan_id, user_id=int(user["id"]))
        if not deleted:
            return json_response({"error": "Scan not found."}, status_code=404)
        return json_response({"deleted": True, "id": scan_id}, status_code=200)

    def _export_scan(request: Request, user: dict[str, Any]) -> Response:
        try:
            scan_id = int(request.path_params.get("scan_id", ""))
        except ValueError:
            return json_response({"error": "Invalid scan ID."}, status_code=400)
        rec = db_getter().get_scan(scan_id=scan_id, user_id=int(user["id"]))
        if rec is None:
            return json_response({"error": "Scan not found."}, status_code=404)

        payload = format_scan_detail_response(rec)
        body = json.dumps(payload, indent=2, ensure_ascii=False).encode("utf-8")
        return Response(
            body=body,
            status_code=200,
            content_type="application/json; charset=utf-8",
            headers={
                "Content-Disposition": f'attachment; filename="sentinelcode-scan-{scan_id}.json"'
            },
        )

    app.add_route("GET", "/api/samples", require_auth(db_getter, _list_samples))
    app.add_route("GET", "/api/samples/{sample_id}", require_auth(db_getter, _get_sample))
    app.add_route("POST", "/api/scans", require_auth(db_getter, _create_scan))
    app.add_route("GET", "/api/scans/jobs/{job_id}", require_auth(db_getter, _get_job))
    app.add_route("GET", "/api/scans", require_auth(db_getter, _list_scans))
    app.add_route("GET", "/api/scans/{scan_id}", require_auth(db_getter, _get_scan))
    app.add_route("DELETE", "/api/scans/{scan_id}", require_auth(db_getter, _delete_scan))
    app.add_route("GET", "/api/scans/{scan_id}/export", require_auth(db_getter, _export_scan))
