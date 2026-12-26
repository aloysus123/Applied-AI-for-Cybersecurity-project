#!/usr/bin/env python3
"""
End-to-End Terminal Runner for Phase 4 Hybrid Vulnerability Triage.

Pipeline:
  Code / Path -> Bandit SAST -> ChromaDB CWE-Filtered RAG -> Ollama (Qwen 2.5 Coder) -> Report

Supports live local Ollama inference, `--mock-llm` offline simulation grounded in
retrieved ChromaDB patches, and `--show-prompt` to inspect delimiter isolation.
"""

from __future__ import annotations

import argparse
import json
import re
import sys
import time
from pathlib import Path
from typing import Any
from unittest import mock

AI_SCANNER_ROOT = Path(__file__).resolve().parents[1]
if str(AI_SCANNER_ROOT) not in sys.path:
    sys.path.insert(0, str(AI_SCANNER_ROOT))

from app.core.llm_orchestrator import (
    DEFAULT_OLLAMA_BASE_URL,
    DEFAULT_OLLAMA_MODEL,
    LLMOrchestrator,
    OllamaConfig,
    build_triage_messages,
    group_and_prioritize_findings,
)
from app.core.rag_engine import get_rag_engine
from app.core.scanner import BanditScanner

DEFAULT_SAMPLE_TARGET = AI_SCANNER_ROOT / "tests" / "sample_vuln_code" / "cmdi_example.py"


def _extract_patch_from_prompt(user_prompt: str) -> str:
    """Pull a grounded Fixed Code example from [REFERENCE_CONTEXT] for offline mock mode."""
    match = re.search(
        r"Fixed Code:\s*\n```python\n([\s\S]*?)```",
        user_prompt,
        re.IGNORECASE,
    )
    if match:
        return match.group(1).strip()
    return "# Apply parameterized/safe standard-library APIs per OWASP/CWE guidance."


def _extract_finding_from_prompt(user_prompt: str) -> dict[str, Any]:
    """Read sanitized SAST finding JSON from [SAST_FINDING] for offline mock mode."""
    match = re.search(
        r"\[SAST_FINDING\]\s*\n([\s\S]*?)\n\[/SAST_FINDING\]",
        user_prompt,
    )
    if not match:
        return {}
    try:
        data = json.loads(match.group(1))
        return data if isinstance(data, dict) else {}
    except json.JSONDecodeError:
        return {}


class _MockOllamaResponse:
    """Minimal requests.Response stand-in for offline --mock-llm runs."""

    def __init__(self, payload: dict[str, Any]):
        self._payload = payload

    def raise_for_status(self) -> None:
        return None

    def json(self) -> dict[str, Any]:
        return self._payload


def _mock_ollama_post(url: str, json: dict[str, Any], timeout: int = 120) -> _MockOllamaResponse:
    """Generate deterministic structured JSON triage grounded in retrieved RAG context."""
    messages = json.get("messages") or []
    sys_msg = next((m.get("content", "") for m in messages if m.get("role") == "system"), "")
    user_msg = next((m.get("content", "") for m in messages if m.get("role") == "user"), "")
    zero_shot = "NO-INVENTED-CVSS GUARDRAIL" in sys_msg
    finding = _extract_finding_from_prompt(user_msg)
    cwe_id = finding.get("cwe_id", "CWE-UNKNOWN")
    test_id = finding.get("test_id", "UNKNOWN")
    severity = str(finding.get("issue_severity", "HIGH")).capitalize()
    if severity not in {"Critical", "High", "Medium", "Low", "Info"}:
        severity = "High"
    cvss_map = {"Critical": 9.4, "High": 8.1, "Medium": 6.5, "Low": 3.7, "Info": 0.0}
    patched = _extract_patch_from_prompt(user_msg)

    triage_json = {
        "verdict": "True Positive",
        "confidence": "High",
        "contextual_risk": {
            "severity": severity,
            "cvss_estimate": None if zero_shot else cvss_map.get(severity, 7.5),
            "cvss_vector": "" if zero_shot else "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N",
            "rationale": (
                f"Bandit rule {test_id} ({cwe_id}) flagged untrusted input reaching a dangerous Python sink."
            ),
        },
        "remediation_explanation": (
            f"[Mock Offline Triage] Remediate {cwe_id} ({test_id}) using the grounded OWASP/CWE "
            "reference patch pattern retrieved from ChromaDB."
        ),
        "patched_code": patched,
    }
    return _MockOllamaResponse({"message": {"content": __import__("json").dumps(triage_json)}})


def _print_stage_details(
    target_label: str,
    raw_count: int,
    findings: list[dict[str, Any]],
    rag_contexts: list[dict[str, Any]],
    prompts: list[tuple[list[dict[str, str]], dict[str, Any]]],
    show_prompt: bool,
) -> None:
    """Display Stage 1 (Bandit), Stage 2 (ChromaDB), and optionally isolated prompts."""
    print(f"=== Target: {target_label} ===")
    merged_note = (
        f" (clustered from {raw_count} raw findings, sorted by severity)"
        if raw_count != len(findings)
        else " (sorted by severity)"
    )
    print(f"\n[Stage 1: Bandit SAST] {len(findings)} finding(s){merged_note}")
    for idx, f in enumerate(findings, start=1):
        grouped_lines = f.get("grouped_lines")
        if grouped_lines and len(grouped_lines) > 1:
            line_desc = f"lines {grouped_lines}"
            test_desc = ",".join(f.get("grouped_test_ids") or [str(f.get("test_id"))])
        else:
            line_desc = f"{f.get('line_number', 0)}"
            test_desc = str(f.get("test_id"))
        loc = f"{f.get('filename', '<inline>')}:{line_desc}"
        print(
            f"  {idx}. [{test_desc}] {f.get('cwe_id')} | "
            f"Severity={f.get('issue_severity')} Confidence={f.get('issue_confidence')} | {loc}"
        )

    print("\n[Stage 2: ChromaDB RAG Retrieval]")
    for idx, (f, ctx) in enumerate(zip(findings, rag_contexts), start=1):
        titles = [f"{c.get('doc_type')}:{c.get('title')}" for c in ctx.get("chunks", [])[:3]]
        print(
            f"  {idx}. {f.get('cwe_id')} -> tier={ctx.get('retrieval_tier')} "
            f"filter_applied={ctx.get('filter_applied')} "
            f"zero_shot_guardrail={ctx.get('zero_shot_guardrail')} "
            f"matches={ctx.get('total_matches')} | Top refs: {titles}"
        )

    if show_prompt:
        print("\n[Isolated Prompts]")
        for idx, (messages, meta) in enumerate(prompts, start=1):
            print(f"--- Prompt #{idx} (injection_detected={meta.get('prompt_injection_detected')}) ---")
            for msg in messages:
                print(f"[{msg['role'].upper()}]\n{msg['content']}\n")


def main() -> int:
    parser = argparse.ArgumentParser(
        description="End-to-End Hybrid Scanner Runner: Code -> Bandit -> ChromaDB -> Ollama."
    )
    parser.add_argument(
        "--target",
        type=Path,
        default=DEFAULT_SAMPLE_TARGET,
        help="Python file or directory to scan (default: sample cmdi_example.py).",
    )
    parser.add_argument("--code", "-c", type=str, default=None, help="Inline Python snippet to scan.")
    parser.add_argument("--model", type=str, default=DEFAULT_OLLAMA_MODEL, help="Local Ollama model tag.")
    parser.add_argument("--base-url", type=str, default=DEFAULT_OLLAMA_BASE_URL, help="Local Ollama URL.")
    parser.add_argument("--top-k", type=int, default=5, help="Number of RAG chunks per finding.")
    parser.add_argument("--max-findings", type=int, default=None, help="Cap number of findings triaged.")
    parser.add_argument("--show-prompt", action="store_true", help="Print assembled delimiter-isolated prompts.")
    parser.add_argument("--json", action="store_true", dest="as_json", help="Emit full JSON report.")
    parser.add_argument(
        "--mock-llm",
        action="store_true",
        help="Simulate local Ollama responses offline using grounded ChromaDB patches.",
    )
    args = parser.parse_args()
    overall_start = time.perf_counter()

    config = OllamaConfig(base_url=args.base_url, model=args.model)
    scanner = BanditScanner()
    rag = get_rag_engine()
    orchestrator = LLMOrchestrator(config=config, scanner=scanner, rag_engine=rag)

    if args.code is not None:
        target_label = "<inline_code>"
        raw_findings = scanner.scan_code(args.code)
    else:
        if not args.target.exists():
            print(f"Error: Target path not found: {args.target}", file=sys.stderr)
            return 1
        target_label = str(args.target)
        raw_findings = scanner.scan_path(target_label)

    findings = group_and_prioritize_findings(raw_findings)

    if args.max_findings is not None and args.max_findings >= 0:
        findings_to_process = findings[: args.max_findings]
    else:
        findings_to_process = findings

    if not args.mock_llm and findings_to_process:
        health = orchestrator.check_health()
        if not health["reachable"]:
            print(
                f"Ollama is not reachable at {config.base_url} ({health['error']}).\n"
                "To run live inference:\n"
                "  1. Install & start Ollama: ollama serve\n"
                f"  2. Pull the model: ollama pull {config.model}  (or qwen2.5-coder:3b)\n"
                "Or re-run this script with `--mock-llm` or `--show-prompt` for offline verification.",
                file=sys.stderr,
            )
            return 2
        if not health["configured_model_available"]:
            rec = health.get("recommended_model")
            rec_hint = f" (Detected local alternative: --model {rec})" if rec else ""
            print(
                f"Model '{config.model}' is not pulled in Ollama.{rec_hint}\n"
                f"Run: ollama pull {config.model}",
                file=sys.stderr,
            )
            return 2

    rag_contexts = [
        rag.retrieve_context(
            cwe_id=f.get("cwe_id", "CWE-UNKNOWN"),
            code_snippet=f.get("code_snippet", ""),
            top_k=args.top_k,
        )
        for f in findings_to_process
    ]
    prompts = []
    file_cache: dict[str, str] = {}
    for f, ctx in zip(findings_to_process, rag_contexts):
        src = (
            args.code
            if args.code is not None
            else orchestrator._load_source_for_finding(f, args.target, file_cache)
        )
        prompts.append(build_triage_messages(f, ctx, user_code=src))

    if not args.as_json:
        _print_stage_details(
            target_label=target_label,
            raw_count=len(raw_findings),
            findings=findings_to_process,
            rag_contexts=rag_contexts,
            prompts=prompts,
            show_prompt=args.show_prompt,
        )

    if args.mock_llm:
        with mock.patch("app.core.llm_orchestrator.requests.post", side_effect=_mock_ollama_post):
            report = orchestrator.run_hybrid_scan(
                code=args.code,
                target_path=None if args.code is not None else args.target,
                top_k=args.top_k,
                max_findings=args.max_findings,
            )
    else:
        report = orchestrator.run_hybrid_scan(
            code=args.code,
            target_path=None if args.code is not None else args.target,
            top_k=args.top_k,
            max_findings=args.max_findings,
        )

    if args.as_json:
        if args.show_prompt:
            report["prompts"] = [
                {"messages": msgs, "prompt_meta": meta} for msgs, meta in prompts
            ]
        print(json.dumps(report, indent=2))
        return 0

    mode_label = "Mock Offline Responder" if args.mock_llm else f"Ollama ({config.model})"
    print(f"\n[Stage 3: {mode_label} Triage Results]")
    print(f"Summary: {json.dumps(report['summary'])}")
    for idx, item in enumerate(report["results"], start=1):
        f = item.get("finding", {})
        latency_ms = (item.get("security_metadata") or {}).get("latency_ms")
        latency_note = f" | LLM latency: {latency_ms / 1000.0:.2f}s" if latency_ms is not None else ""
        print(
            f"\n--- Finding #{idx}: {f.get('test_id')} / {f.get('cwe_id')} "
            f"(line {f.get('line_number')}){latency_note} ---"
        )
        if "error" in item:
            print(f"Error: {item['error']}")
        else:
            pv = item.get("patch_verification") or {}
            if pv:
                esc = " | ESCALATE TO AI CHAT" if pv.get("escalate_to_chat") else ""
                print(
                    f"[Patch Verification: {pv.get('status')} | "
                    f"ast_valid={pv.get('ast_valid')} | bandit_clean={pv.get('bandit_clean')} | "
                    f"attempts={pv.get('attempts')} | retries={pv.get('retries_used')}{esc}]"
                )
            print(item["markdown_report"])

    wall_elapsed_s = time.perf_counter() - overall_start
    timing = report.get("timing") or {}
    print("\n[Scan Timing]")
    print(f"  Stage 1 (Bandit SAST):  {timing.get('sast_ms', 0.0) / 1000.0:.2f}s ({timing.get('sast_ms', 0.0):.2f} ms)")
    print(f"  Stage 2 (ChromaDB RAG): {timing.get('rag_ms', 0.0) / 1000.0:.2f}s ({timing.get('rag_ms', 0.0):.2f} ms)")
    print(f"  Stage 3 (Ollama LLM):   {timing.get('llm_ms', 0.0) / 1000.0:.2f}s ({timing.get('llm_ms', 0.0):.2f} ms)")
    print(f"  Pipeline Total:         {timing.get('total_seconds', 0.0):.2f}s ({timing.get('total_ms', 0.0):.2f} ms)")
    print(f"  Wall-Clock Elapsed:     {wall_elapsed_s:.2f}s")

    return 0


if __name__ == "__main__":
    sys.exit(main())
