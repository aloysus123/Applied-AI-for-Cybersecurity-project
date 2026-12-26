"""
Real Hybrid Scan Pipeline Job Manager.

Executes the full Bandit SAST -> ChromaDB 3-Tier RAG -> Local Ollama Qwen
pipeline asynchronously (or synchronously) with granular stage progress
tracking for the web UI and full SQLite persistence.
"""

from __future__ import annotations

import ast
import logging
import os
import shutil
import tempfile
import threading
import time
import uuid
from pathlib import Path
from typing import Any, Optional

from app.core.database import ScanDatabase
from app.core.llm_orchestrator import (
    DEFAULT_GROUP_PROXIMITY_LINES,
    LLMOrchestrator,
    OllamaConfig,
    group_and_prioritize_findings,
)
from app.core.rag_engine import RAGEngine, get_rag_engine
from app.core.scanner import BanditScanner
from app.security.sanitizer import (
    sanitize_code,
    sanitize_directory_name,
    sanitize_filename,
    sanitize_relative_py_path,
)

logger = logging.getLogger(__name__)

# Standard OWASP Top 10 mapping for Bandit core CWEs
CWE_TO_OWASP: dict[str, str] = {
    "CWE-20": "A03:2021 Injection / Input Validation",
    "CWE-22": "A01:2021 Broken Access Control",
    "CWE-78": "A03:2021 Injection",
    "CWE-79": "A03:2021 Injection (XSS)",
    "CWE-89": "A03:2021 Injection (SQLi)",
    "CWE-94": "A03:2021 Injection",
    "CWE-95": "A03:2021 Injection (Eval)",
    "CWE-250": "A01:2021 Broken Access Control",
    "CWE-259": "A07:2021 Identification and Authentication Failures",
    "CWE-295": "A02:2021 Cryptographic Failures",
    "CWE-319": "A02:2021 Cryptographic Failures",
    "CWE-327": "A02:2021 Cryptographic Failures",
    "CWE-330": "A02:2021 Cryptographic Failures",
    "CWE-338": "A02:2021 Cryptographic Failures",
    "CWE-377": "A01:2021 Broken Access Control",
    "CWE-400": "A05:2021 Security Misconfiguration",
    "CWE-502": "A08:2021 Software and Data Integrity Failures",
    "CWE-605": "A05:2021 Security Misconfiguration",
    "CWE-611": "A05:2021 Security Misconfiguration (XXE)",
    "CWE-703": "A09:2021 Security Logging and Monitoring Failures",
    "CWE-732": "A01:2021 Broken Access Control",
}

CWE_TITLES: dict[str, str] = {
    "CWE-20": "Improper Input Validation",
    "CWE-22": "Path Traversal",
    "CWE-78": "OS Command Injection",
    "CWE-79": "Cross-Site Scripting (XSS)",
    "CWE-89": "SQL Injection",
    "CWE-94": "Code Injection",
    "CWE-95": "Eval Injection",
    "CWE-250": "Execution with Unnecessary Privileges",
    "CWE-259": "Use of Hard-coded Password",
    "CWE-295": "Improper Certificate Validation",
    "CWE-319": "Cleartext Transmission of Sensitive Information",
    "CWE-327": "Broken or Risky Cryptographic Algorithm",
    "CWE-330": "Use of Insufficiently Random Values",
    "CWE-338": "Use of Cryptographically Weak PRNG",
    "CWE-377": "Insecure Temporary File",
    "CWE-400": "Uncontrolled Resource Consumption",
    "CWE-502": "Deserialization of Untrusted Data",
    "CWE-605": "Multiple Binds to the Same Port / Wildcard Bind",
    "CWE-611": "XML External Entity (XXE) Reference",
    "CWE-703": "Improper Handling of Exceptional Conditions",
    "CWE-732": "Incorrect Permission Assignment",
}


def normalize_finding_for_api(item: dict[str, Any], index: int, scan_id: int) -> dict[str, Any]:
    """Normalize a single report result entry into a clean frontend-ready finding dict."""
    raw_finding = item.get("finding") or {}
    cwe_id = str(raw_finding.get("cwe_id") or "CWE-UNKNOWN").upper()
    test_id = str(raw_finding.get("test_id") or "UNKNOWN")
    risk = item.get("contextual_risk") or {}
    sev_raw = str(
        risk.get("severity")
        or raw_finding.get("issue_severity")
        or "Medium"
    ).strip().capitalize()
    if sev_raw not in {"Critical", "High", "Medium", "Low", "Info"}:
        sev_raw = "Medium"

    title_base = CWE_TITLES.get(cwe_id) or f"Security Issue ({test_id})"
    title = f"{title_base} [{test_id}]"

    return {
        "id": f"scan-{scan_id}-f-{index}",
        "index": index,
        "test_id": test_id,
        "cwe_id": cwe_id,
        "owasp_category": CWE_TO_OWASP.get(cwe_id, "OWASP General Security"),
        "title": title,
        "filename": str(raw_finding.get("filename") or ""),
        "line_number": int(raw_finding.get("line_number") or 0),
        "grouped_lines": list(raw_finding.get("grouped_lines") or [int(raw_finding.get("line_number") or 0)]),
        "grouped_test_ids": list(raw_finding.get("grouped_test_ids") or [test_id]),
        "code_snippet": str(raw_finding.get("code_snippet") or ""),
        "issue_severity": str(raw_finding.get("issue_severity") or "MEDIUM"),
        "issue_confidence": str(raw_finding.get("issue_confidence") or "MEDIUM"),
        "verdict": str(item.get("verdict") or "Needs Review"),
        "confidence": str(item.get("confidence") or "Medium"),
        "severity": sev_raw,
        "cvss_estimate": risk.get("cvss_estimate"),
        "cvss_vector": str(risk.get("cvss_vector") or ""),
        "rationale": str(risk.get("rationale") or ""),
        "remediation_explanation": str(item.get("remediation_explanation") or ""),
        "patched_code": str(item.get("patched_code") or ""),
        "patch_verification": item.get("patch_verification") or {
            "status": "skipped",
            "ast_valid": True,
            "bandit_clean": True,
            "remaining_issues": [],
            "errors": [],
            "attempts": 0,
            "retries_used": 0,
            "escalate_to_chat": False,
        },
        "references": list(item.get("references") or []),
        "rag_summary": item.get("rag_summary") or {},
        "security_metadata": item.get("security_metadata") or {},
        "markdown_report": str(item.get("markdown_report") or ""),
        "error": item.get("error"),
    }


def format_scan_detail_response(scan_record: dict[str, Any]) -> dict[str, Any]:
    """Convert a SQLite scan record (with parsed `report`) into the API response shape."""
    report = scan_record.get("report") or {}
    raw_results = report.get("results") or []
    scan_id = int(scan_record["id"])
    findings = [
        normalize_finding_for_api(item, idx, scan_id)
        for idx, item in enumerate(raw_results)
    ]
    return {
        "id": scan_id,
        "target_name": scan_record["target_name"],
        "source_type": scan_record["source_type"],
        "model": scan_record["model"],
        "status": scan_record["status"],
        "created_at": scan_record["created_at"],
        "duration_seconds": scan_record["duration_seconds"],
        "highest_severity": scan_record["highest_severity"],
        "source_code": scan_record.get("source_code") or "",
        "summary": report.get("summary") or {
            "total_findings": scan_record["total_findings"],
            "grouped_findings": scan_record["grouped_findings"],
            "findings_merged": scan_record["findings_merged"],
            "analyzed": len(findings),
            "true_positives": scan_record["true_positives"],
            "false_positives": scan_record["false_positives"],
            "needs_review": scan_record["needs_review"],
            "patches_verified": scan_record["patches_verified"],
            "patches_failed": scan_record["patches_failed"],
        },
        "timing": report.get("timing") or {},
        "ollama_warning": report.get("ollama_warning"),
        "findings": findings,
    }


def _initial_stages() -> list[dict[str, Any]]:
    return [
        {"id": "initializing", "label": "Validating & sanitizing Python source", "status": "pending", "detail": ""},
        {"id": "sast", "label": "Running Bandit deterministic SAST analysis", "status": "pending", "detail": ""},
        {"id": "rag", "label": "Retrieving OWASP/CWE/NVD context from ChromaDB", "status": "pending", "detail": ""},
        {"id": "llm", "label": "Triaging & verifying patches via local Ollama", "status": "pending", "detail": ""},
        {"id": "saving", "label": "Persisting report to local SQLite database", "status": "pending", "detail": ""},
    ]


class ScanJobManager:
    """Thread-safe manager for background hybrid scan jobs."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._jobs: dict[str, dict[str, Any]] = {}

    def get_job(self, job_id: str, user_id: int) -> Optional[dict[str, Any]]:
        with self._lock:
            job = self._jobs.get(job_id)
            if not job or int(job["user_id"]) != int(user_id):
                return None
            return {
                "job_id": job["job_id"],
                "status": job["status"],
                "stage": job["stage"],
                "stage_label": job["stage_label"],
                "progress": job["progress"],
                "stages": [dict(s) for s in job["stages"]],
                "findings_found": job["findings_found"],
                "findings_analyzed": job["findings_analyzed"],
                "scan_id": job["scan_id"],
                "error": job["error"],
                "ollama_warning": job["ollama_warning"],
            }

    def _update_job(
        self,
        job_id: str,
        *,
        status: Optional[str] = None,
        stage: Optional[str] = None,
        stage_label: Optional[str] = None,
        progress: Optional[int] = None,
        stage_updates: Optional[dict[str, tuple[str, str]]] = None,
        findings_found: Optional[int] = None,
        findings_analyzed: Optional[int] = None,
        scan_id: Optional[int] = None,
        error: Optional[str] = None,
        ollama_warning: Optional[str] = None,
    ) -> None:
        with self._lock:
            job = self._jobs.get(job_id)
            if not job:
                return
            if status is not None:
                job["status"] = status
            if stage is not None:
                job["stage"] = stage
            if stage_label is not None:
                job["stage_label"] = stage_label
            if progress is not None:
                job["progress"] = progress
            if findings_found is not None:
                job["findings_found"] = findings_found
            if findings_analyzed is not None:
                job["findings_analyzed"] = findings_analyzed
            if scan_id is not None:
                job["scan_id"] = scan_id
            if error is not None:
                job["error"] = error
            if ollama_warning is not None:
                job["ollama_warning"] = ollama_warning
            if stage_updates:
                for st in job["stages"]:
                    if st["id"] in stage_updates:
                        new_status, detail = stage_updates[st["id"]]
                        st["status"] = new_status
                        st["detail"] = detail

    def start_job(
        self,
        *,
        user_id: int,
        code: str = "",
        filename: str = "snippet.py",
        source_type: str = "snippet",
        db: ScanDatabase,
        files: Optional[list[dict[str, str]]] = None,
        directory_name: Optional[str] = None,
        model: Optional[str] = None,
        top_k: int = 5,
        max_findings: Optional[int] = 20,
        verify_patches: bool = True,
        max_patch_retries: int = 2,
        group_nearby: bool = True,
        run_async: bool = True,
        scanner: Optional[BanditScanner] = None,
        rag_engine: Optional[RAGEngine] = None,
        orchestrator: Optional[LLMOrchestrator] = None,
    ) -> dict[str, Any]:
        job_id = uuid.uuid4().hex
        job_state = {
            "job_id": job_id,
            "user_id": int(user_id),
            "status": "queued",
            "stage": "initializing",
            "stage_label": "Queued for hybrid security scan",
            "progress": 0,
            "stages": _initial_stages(),
            "findings_found": 0,
            "findings_analyzed": 0,
            "scan_id": None,
            "error": None,
            "ollama_warning": None,
        }
        with self._lock:
            self._jobs[job_id] = job_state

        kwargs = dict(
            job_id=job_id,
            user_id=user_id,
            code=code,
            filename=filename,
            source_type=source_type,
            db=db,
            files=files,
            directory_name=directory_name,
            model=model,
            top_k=top_k,
            max_findings=max_findings,
            verify_patches=verify_patches,
            max_patch_retries=max_patch_retries,
            group_nearby=group_nearby,
            scanner=scanner,
            rag_engine=rag_engine,
            orchestrator=orchestrator,
        )

        if run_async:
            thread = threading.Thread(target=self._execute_pipeline, kwargs=kwargs, daemon=True)
            thread.start()
        else:
            self._execute_pipeline(**kwargs)

        return self.get_job(job_id, user_id)  # type: ignore[return-value]

    def _execute_pipeline(
        self,
        *,
        job_id: str,
        user_id: int,
        code: str,
        filename: str,
        source_type: str,
        db: ScanDatabase,
        files: Optional[list[dict[str, str]]],
        directory_name: Optional[str],
        model: Optional[str],
        top_k: int,
        max_findings: Optional[int],
        verify_patches: bool,
        max_patch_retries: int,
        group_nearby: bool,
        scanner: Optional[BanditScanner],
        rag_engine: Optional[RAGEngine],
        orchestrator: Optional[LLMOrchestrator],
    ) -> None:
        scan_start = time.perf_counter()
        tmp_dir: Optional[Path] = None
        try:
            is_directory = files is not None
            # Stage 1: Validate & sanitize
            self._update_job(
                job_id,
                status="running",
                stage="initializing",
                stage_label="Validating Python syntax and sanitizing input",
                progress=8,
                stage_updates={"initializing": ("running", "Checking Python AST & control chars")},
            )

            file_map: dict[str, str] = {}
            clean_code = ""
            if is_directory:
                clean_target_name = sanitize_directory_name(directory_name or filename or "project_folder")
                effective_source_type = "directory"
                total_lines = 0
                for entry in files or []:
                    rel_path = sanitize_relative_py_path(str(entry.get("path") or ""))
                    if rel_path is None:
                        continue
                    file_code = sanitize_code(str(entry.get("code") or ""))
                    file_map[rel_path] = file_code
                    total_lines += len(file_code.splitlines())

                if not file_map:
                    raise ValueError("No valid Python (.py) files found in uploaded directory.")

                tmp_dir = Path(tempfile.mkdtemp(prefix="sentinel_dir_scan_"))
                resolved_root = tmp_dir.resolve()
                for rel_path, file_code in file_map.items():
                    dest = (resolved_root / rel_path).resolve()
                    if not dest.is_relative_to(resolved_root):
                        raise ValueError(f"Path traversal blocked for '{rel_path}'.")
                    dest.parent.mkdir(parents=True, exist_ok=True)
                    dest.write_text(file_code, encoding="utf-8")

                init_detail = f"Prepared {len(file_map)} Python file(s) ({total_lines} lines)"
            else:
                clean_code = sanitize_code(code)
                clean_target_name = sanitize_filename(filename)
                effective_source_type = source_type
                if not clean_code.strip():
                    raise ValueError("Submitted Python source code is empty.")

                try:
                    ast.parse(clean_code)
                except SyntaxError as exc:
                    raise ValueError(
                        f"Python syntax error at line {exc.lineno or 1}: {exc.msg or 'invalid syntax'}"
                    ) from exc

                file_map[clean_target_name] = clean_code
                init_detail = f"Validated {len(clean_code.splitlines())} lines of Python"

            self._update_job(
                job_id,
                progress=15,
                stage_updates={
                    "initializing": ("completed", init_detail),
                    "sast": ("running", "Executing Bandit AST security rules"),
                },
                stage="sast",
                stage_label="Running Bandit deterministic SAST analysis",
            )

            # Stage 2: Bandit SAST
            active_scanner = scanner or BanditScanner()
            sast_start = time.perf_counter()
            if is_directory and tmp_dir is not None:
                raw_findings = active_scanner.scan_directory(str(tmp_dir))
                resolved_root = tmp_dir.resolve()
                for rf in raw_findings:
                    raw_fn = str(rf.get("filename") or "")
                    try:
                        rel_fn = Path(raw_fn).resolve().relative_to(resolved_root).as_posix()
                    except ValueError:
                        rel_fn = raw_fn.replace("\\", "/")
                    rf["filename"] = rel_fn
            else:
                raw_findings = active_scanner.scan_code(clean_code)
                for rf in raw_findings:
                    rf["filename"] = clean_target_name
            sast_ms = (time.perf_counter() - sast_start) * 1000.0

            grouped = (
                group_and_prioritize_findings(raw_findings, proximity_lines=DEFAULT_GROUP_PROXIMITY_LINES)
                if group_nearby
                else group_and_prioritize_findings(raw_findings, proximity_lines=-1)
            )
            selected = grouped[:max_findings] if (max_findings is not None and max_findings > 0) else grouped

            self._update_job(
                job_id,
                progress=38,
                findings_found=len(selected),
                stage_updates={
                    "sast": (
                        "completed",
                        f"Found {len(raw_findings)} raw issue(s), grouped into {len(selected)} finding(s)",
                    ),
                },
            )

            cfg_kwargs: dict[str, Any] = {"max_patch_retries": max(0, int(max_patch_retries))}
            if model:
                cfg_kwargs["model"] = model
            active_orchestrator = orchestrator or LLMOrchestrator(
                config=OllamaConfig(**cfg_kwargs),
                scanner=active_scanner,
                rag_engine=rag_engine,
            )
            active_model = active_orchestrator.config.model

            summary: dict[str, Any] = {
                "total_findings": len(raw_findings),
                "grouped_findings": len(grouped),
                "findings_merged": len(raw_findings) - len(grouped),
                "analyzed": 0,
                "true_positives": 0,
                "false_positives": 0,
                "needs_review": 0,
                "errors": 0,
                "prompt_injections_flagged": 0,
                "patches_verified": 0,
                "patches_failed": 0,
                "patches_skipped": 0,
                "total_patch_retries": 0,
            }

            rag_ms = 0.0
            llm_ms = 0.0
            results: list[dict[str, Any]] = []
            ollama_warning: Optional[str] = None

            if not selected:
                self._update_job(
                    job_id,
                    progress=85,
                    stage="saving",
                    stage_label="No vulnerabilities detected — saving clean scan",
                    stage_updates={
                        "rag": ("skipped", "No SAST findings to enrich"),
                        "llm": ("skipped", "No SAST findings to triage"),
                        "saving": ("running", "Persisting scan report to SQLite"),
                    },
                )
            else:
                # Stage 3: ChromaDB RAG
                self._update_job(
                    job_id,
                    stage="rag",
                    stage_label="Retrieving OWASP/CWE/NVD knowledge from ChromaDB",
                    progress=42,
                    stage_updates={"rag": ("running", f"Querying ChromaDB for {len(selected)} finding(s)")},
                )
                active_rag = rag_engine or get_rag_engine()
                rag_start = time.perf_counter()
                rag_contexts: list[dict[str, Any]] = []
                for idx, finding in enumerate(selected, start=1):
                    ctx = active_rag.retrieve_context(
                        cwe_id=finding.get("cwe_id", "CWE-UNKNOWN"),
                        code_snippet=finding.get("code_snippet", ""),
                        top_k=top_k,
                    )
                    rag_contexts.append(ctx)
                    pct = 42 + int((idx / max(len(selected), 1)) * 18)
                    self._update_job(job_id, progress=pct)
                rag_ms = (time.perf_counter() - rag_start) * 1000.0
                total_refs = sum(int(c.get("total_matches") or 0) for c in rag_contexts)

                self._update_job(
                    job_id,
                    progress=60,
                    stage="llm",
                    stage_label=f"Triaging findings with local Ollama ({active_model})",
                    stage_updates={
                        "rag": ("completed", f"Retrieved {total_refs} grounded OWASP/CWE/NVD chunks"),
                        "llm": ("running", f"Connecting to local Ollama ({active_model})"),
                    },
                )

                # Stage 4: Local Ollama triage (check health first for graceful degradation)
                health = active_orchestrator.check_health()
                ollama_ready = bool(health.get("reachable") and health.get("configured_model_available"))

                if not ollama_ready:
                    if not health.get("reachable"):
                        ollama_warning = (
                            f"Local Ollama service is unreachable at {active_orchestrator.config.base_url}. "
                            "Showing deterministic Bandit SAST findings and ChromaDB RAG references only. "
                            "Start Ollama (`ollama serve`) to enable AI triage and verified patch generation."
                        )
                    else:
                        rec = health.get("recommended_model")
                        hint = f" (Available local alternative: {rec})" if rec else ""
                        ollama_warning = (
                            f"Ollama model '{active_model}' is not pulled locally{hint}. "
                            f"Run `ollama pull {active_model}` to enable AI triage. "
                            "Showing real Bandit SAST findings and ChromaDB RAG references."
                        )

                    for finding, rag_ctx in zip(selected, rag_contexts):
                        refs = [
                            {
                                "doc_type": str(c.get("doc_type", "")),
                                "source": str(c.get("source", "")),
                                "title": str(c.get("title", "")),
                                "cwe_id": str(c.get("cwe_id", "")),
                            }
                            for c in rag_ctx.get("chunks", [])
                        ]
                        summary["needs_review"] += 1
                        summary["errors"] += 1
                        summary["patches_skipped"] += 1
                        results.append({
                            "finding": finding,
                            "verdict": "Needs Review",
                            "confidence": "Low",
                            "contextual_risk": {
                                "severity": str(finding.get("issue_severity", "Medium")).capitalize(),
                                "cvss_estimate": None,
                                "cvss_vector": "",
                                "rationale": "AI triage skipped because local Ollama is unavailable.",
                            },
                            "remediation_explanation": "",
                            "patched_code": "",
                            "references": refs,
                            "rag_summary": {
                                "cwe_id": rag_ctx.get("cwe_id"),
                                "retrieval_tier": rag_ctx.get("retrieval_tier"),
                                "filter_applied": rag_ctx.get("filter_applied"),
                                "zero_shot_guardrail": rag_ctx.get("zero_shot_guardrail"),
                                "total_matches": rag_ctx.get("total_matches"),
                            },
                            "security_metadata": {
                                "model": active_model,
                                "prompt_injection_detected": False,
                                "rag_filter_applied": bool(rag_ctx.get("filter_applied", False)),
                                "retrieval_tier": rag_ctx.get("retrieval_tier"),
                                "zero_shot_guardrail": bool(rag_ctx.get("zero_shot_guardrail", False)),
                                "parse_mode": "ollama_unavailable",
                                "latency_ms": 0.0,
                            },
                            "error": ollama_warning,
                        })

                    self._update_job(
                        job_id,
                        progress=88,
                        ollama_warning=ollama_warning,
                        stage="saving",
                        stage_label="Saving SAST + RAG findings (Ollama unavailable)",
                        stage_updates={
                            "llm": ("failed", ollama_warning),
                            "saving": ("running", "Persisting scan report to SQLite"),
                        },
                    )
                else:
                    llm_start = time.perf_counter()
                    for idx, (finding, rag_ctx) in enumerate(zip(selected, rag_contexts), start=1):
                        self._update_job(
                            job_id,
                            stage_label=f"Triaging finding {idx}/{len(selected)} ({finding.get('cwe_id')})",
                            stage_updates={
                                "llm": ("running", f"Analyzing {idx}/{len(selected)} ({finding.get('test_id')})"),
                            },
                        )
                        try:
                            finding_source = file_map.get(str(finding.get("filename") or ""), clean_code)
                            triage = active_orchestrator.analyze_finding(
                                finding=finding,
                                rag_context=rag_ctx,
                                user_code=finding_source,
                                output_format="json",
                                verify_patch=verify_patches,
                                max_retries=max_patch_retries,
                            )
                            triage["rag_summary"] = {
                                "cwe_id": rag_ctx.get("cwe_id"),
                                "retrieval_tier": rag_ctx.get("retrieval_tier"),
                                "filter_applied": rag_ctx.get("filter_applied"),
                                "zero_shot_guardrail": rag_ctx.get("zero_shot_guardrail"),
                                "total_matches": rag_ctx.get("total_matches"),
                            }
                            # Preserve original code_snippet on the finding dict for UI rendering
                            triage["finding"]["code_snippet"] = finding.get("code_snippet", "")
                            results.append(triage)
                            summary["analyzed"] += 1
                            if triage["verdict"] == "True Positive":
                                summary["true_positives"] += 1
                            elif triage["verdict"] == "False Positive":
                                summary["false_positives"] += 1
                            else:
                                summary["needs_review"] += 1
                            if (triage.get("security_metadata") or {}).get("prompt_injection_detected"):
                                summary["prompt_injections_flagged"] += 1
                            pv = triage.get("patch_verification") or {}
                            pv_status = pv.get("status")
                            if pv_status == "passed":
                                summary["patches_verified"] += 1
                            elif pv_status == "failed":
                                summary["patches_failed"] += 1
                            else:
                                summary["patches_skipped"] += 1
                            summary["total_patch_retries"] += int(pv.get("retries_used") or 0)
                        except Exception as exc:
                            summary["errors"] += 1
                            summary["needs_review"] += 1
                            refs = [
                                {
                                    "doc_type": str(c.get("doc_type", "")),
                                    "source": str(c.get("source", "")),
                                    "title": str(c.get("title", "")),
                                    "cwe_id": str(c.get("cwe_id", "")),
                                }
                                for c in rag_ctx.get("chunks", [])
                            ]
                            results.append({
                                "finding": finding,
                                "verdict": "Needs Review",
                                "confidence": "Low",
                                "references": refs,
                                "error": str(exc),
                                "rag_summary": {
                                    "cwe_id": rag_ctx.get("cwe_id"),
                                    "retrieval_tier": rag_ctx.get("retrieval_tier"),
                                    "filter_applied": rag_ctx.get("filter_applied"),
                                    "zero_shot_guardrail": rag_ctx.get("zero_shot_guardrail"),
                                    "total_matches": rag_ctx.get("total_matches"),
                                },
                            })

                        pct = 60 + int((idx / max(len(selected), 1)) * 28)
                        self._update_job(job_id, progress=pct, findings_analyzed=idx)

                    llm_ms = (time.perf_counter() - llm_start) * 1000.0
                    self._update_job(
                        job_id,
                        progress=90,
                        stage="saving",
                        stage_label="Persisting verified scan report to SQLite",
                        stage_updates={
                            "llm": (
                                "completed",
                                f"Triaged {summary['analyzed']} finding(s); {summary['patches_verified']} patch(es) verified",
                            ),
                            "saving": ("running", "Writing scan report to local SQLite database"),
                        },
                    )

            total_ms = (time.perf_counter() - scan_start) * 1000.0
            report = {
                "target": clean_target_name,
                "model": active_model,
                "ollama_warning": ollama_warning,
                "summary": summary,
                "timing": {
                    "sast_ms": round(sast_ms, 2),
                    "rag_ms": round(rag_ms, 2),
                    "llm_ms": round(llm_ms, 2),
                    "total_ms": round(total_ms, 2),
                    "total_seconds": round(total_ms / 1000.0, 2),
                },
                "results": results,
            }

            scan_id = db.save_scan(
                user_id=user_id,
                target_name=clean_target_name,
                report=report,
                source_type=effective_source_type,
                status="completed",
                source_code=clean_code,
            )

            self._update_job(
                job_id,
                status="completed",
                stage="completed",
                stage_label="Scan complete",
                progress=100,
                scan_id=scan_id,
                ollama_warning=ollama_warning,
                stage_updates={"saving": ("completed", f"Saved scan #{scan_id}")},
            )
        except Exception as exc:
            logger.exception("Scan job %s failed: %s", job_id, type(exc).__name__)
            self._update_job(
                job_id,
                status="failed",
                stage="failed",
                stage_label="Scan failed",
                progress=100,
                error=str(exc),
            )
        finally:
            if tmp_dir is not None and tmp_dir.exists():
                shutil.rmtree(tmp_dir, ignore_errors=True)


_JOB_MANAGER: Optional[ScanJobManager] = None


def get_scan_job_manager() -> ScanJobManager:
    global _JOB_MANAGER
    if _JOB_MANAGER is None:
        _JOB_MANAGER = ScanJobManager()
    return _JOB_MANAGER
