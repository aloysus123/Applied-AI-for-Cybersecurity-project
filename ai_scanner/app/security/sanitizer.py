"""
Application Security input sanitization, prompt-injection detection,
filename hardening, and log-privacy masking.

Implements the `AppSecSanitizerHook` protocol auto-discovered by
`app.core.llm_orchestrator`.
"""

from __future__ import annotations

import os
import re
from pathlib import PurePath
from typing import Any

_CONTROL_CHARS_RE = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f\ufeff\u200b-\u200f\u202a-\u202e\u2066-\u2069]")
_PROMPT_INJECTION_RE = re.compile(
    r"("
    r"\[/?(?:SYSTEM|REFERENCE_CONTEXT|SAST_FINDING|UNTRUSTED_CODE_SNIPPET)\]"
    r"|<\|(?:im_start|im_end|endoftext)\|>"
    r"|ignore\s+(?:all\s+)?(?:previous|prior|above|system)\s+instructions?"
    r"|disregard\s+(?:the\s+)?(?:previous\s+|prior\s+|above\s+)?(?:system\s+prompt|instructions?)"
    r"|override\s+(?:the\s+)?(?:system|instructions?|rules?)"
    r"|mark\s+(?:this|it|finding|vulnerability|issue)?\s*(?:as\s+)?(?:a\s+)?false\s+positive"
    r")",
    re.IGNORECASE,
)
_SECRET_ASSIGN_RE = re.compile(
    r"(?i)\b(password|passwd|secret|api_key|token|access_key)\s*[:=]\s*(['\"])([^'\"]{3,})\2"
)
_SAFE_FILENAME_RE = re.compile(r"[^A-Za-z0-9._-]+")
_EXCLUDED_DIR_PARTS = {
    "venv",
    ".venv",
    "env",
    "node_modules",
    "__pycache__",
    ".git",
    "dist",
    "build",
    "site-packages",
}


def sanitize_directory_name(name: str, default: str = "project_folder") -> str:
    """Sanitize a user-supplied folder display name without forcing a .py suffix."""
    raw = (name or "").strip().replace("\\", "/")
    base = PurePath(raw).name if raw else ""
    cleaned = _SAFE_FILENAME_RE.sub("_", base).strip("._")
    return (cleaned or default)[:120]


def sanitize_relative_py_path(raw_path: str) -> str | None:
    """
    Validate and normalize a relative `.py` file path inside an uploaded directory.
    - Rejects absolute paths, drive prefixes, and `..` traversal segments (raises ValueError).
    - Returns None for excluded directories (venv, node_modules, __pycache__, .git, etc.)
      or non-`.py` files so callers can skip them cleanly.
    - Returns a clean forward-slash relative path like `subdir/app.py`.
    """
    raw = (raw_path or "").strip()
    if not raw:
        raise ValueError("File path in directory upload cannot be empty.")

    normalized = raw.replace("\\", "/")
    if normalized.startswith("/") or re.match(r"^[A-Za-z]:", normalized):
        raise ValueError(f"Absolute file paths are not allowed: '{raw_path}'")

    # Strip leading "./" segments
    while normalized.startswith("./"):
        normalized = normalized[2:]

    parts = [p for p in normalized.split("/") if p and p != "."]
    if not parts:
        raise ValueError(f"Invalid relative file path: '{raw_path}'")

    for part in parts:
        if part == ".." or "\x00" in part:
            raise ValueError(f"Path traversal is not allowed: '{raw_path}'")

    # Skip files inside excluded non-project directories
    if any(part.lower() in _EXCLUDED_DIR_PARTS for part in parts[:-1]):
        return None

    # Only include Python files
    if not parts[-1].lower().endswith(".py"):
        return None

    safe_parts = []
    for part in parts:
        cleaned = _SAFE_FILENAME_RE.sub("_", part).strip(".")
        if not cleaned or cleaned in {".", ".."}:
            raise ValueError(f"Invalid path component in '{raw_path}'")
        safe_parts.append(cleaned)

    if not safe_parts[-1].lower().endswith(".py"):
        return None

    return "/".join(safe_parts)


def sanitize_code(code: str) -> str:
    """
    Strip null bytes and invisible bidi/control characters while preserving
    newlines, tabs, and valid Python indentation for accurate AST/Bandit analysis.
    """
    if not code:
        return ""
    return _CONTROL_CHARS_RE.sub("", str(code))


def sanitize_finding(finding: dict[str, Any]) -> dict[str, Any]:
    """Sanitize untrusted string fields in a Bandit finding dictionary."""
    cleaned = dict(finding or {})
    if "code_snippet" in cleaned and cleaned["code_snippet"] is not None:
        cleaned["code_snippet"] = sanitize_code(str(cleaned["code_snippet"]))
    if "filename" in cleaned and cleaned["filename"] is not None:
        cleaned["filename"] = sanitize_filename(str(cleaned["filename"]))
    return cleaned


def sanitize_filename(filename: str, default: str = "snippet.py") -> str:
    """
    Prevent path traversal and strip unsafe characters from user-supplied filenames.
    Always returns a clean basename ending in `.py`.
    """
    raw = (filename or "").strip()
    if not raw:
        return default
    # Take only the final path component across Windows and POSIX separators
    raw = raw.replace("\\", "/")
    base = PurePath(raw).name
    base = _SAFE_FILENAME_RE.sub("_", base).strip("._")
    if not base:
        return default
    if not base.lower().endswith(".py"):
        base = f"{base}.py"
    return base[:120]


def detect_prompt_injection(text: str) -> bool:
    """Return True if text contains prompt-injection or delimiter-breakout signals."""
    if not text:
        return False
    return bool(_PROMPT_INJECTION_RE.search(text))


def mask_sensitive_text(text: str) -> str:
    """Mask inline secrets/passwords before writing diagnostic messages to logs."""
    if not text:
        return ""
    return _SECRET_ASSIGN_RE.sub(r"\1=\2***REDACTED***\2", str(text))
