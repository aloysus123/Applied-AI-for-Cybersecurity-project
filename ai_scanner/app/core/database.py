"""
Local SQLite Storage Layer for User-Scoped Vulnerability Scans & AI Chat.

Stores per-user scan metadata (for fast Dashboard KPIs, risk distribution,
vulnerability trends, and scan history) alongside the full structured JSON
report from `LLMOrchestrator.run_hybrid_scan()`, plus per-scan AI chat history.

All queries use parameterized SQLite statements and scope records to `user_id`.
"""

from __future__ import annotations

import json
import logging
import os
import sqlite3
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Optional

logger = logging.getLogger(__name__)

_AI_SCANNER_ROOT = Path(__file__).resolve().parents[2]
DEFAULT_DB_PATH = _AI_SCANNER_ROOT / "data" / "app.db"

_VALID_ROLES = {"viewer", "developer", "admin"}
_VALID_SOURCE_TYPES = {"file", "snippet", "directory"}
_VALID_SCAN_STATUSES = {"completed", "failed"}
_VALID_CHAT_ROLES = {"user", "assistant"}

_SEVERITY_ORDER = ("Critical", "High", "Medium", "Low")

DEFAULT_USER_PREFERENCES: dict[str, Any] = {
    "default_model": os.environ.get("OLLAMA_MODEL", "qwen2.5-coder:7b"),
    "top_k": 5,
    "verify_patches": True,
    "max_patch_retries": 2,
    "group_nearby": True,
    "max_findings": 20,
    "diff_view_mode": "split",
    "show_false_positives": True,
}


def _utc_now_iso() -> str:
    """Return an ISO-8601 UTC timestamp string."""
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _extract_severity_counts(results: list[dict[str, Any]]) -> tuple[dict[str, int], str]:
    """
    Compute open risk severity counts (excluding False Positives) and the
    highest open severity from a scan's `results` list.
    """
    counts = {"Critical": 0, "High": 0, "Medium": 0, "Low": 0}
    for item in results:
        verdict = str(item.get("verdict", "")).strip()
        if verdict == "False Positive":
            continue

        risk = item.get("contextual_risk") or {}
        raw_sev = str(
            risk.get("severity")
            or (item.get("finding") or {}).get("issue_severity")
            or ""
        ).strip().lower()

        if raw_sev == "critical":
            counts["Critical"] += 1
        elif raw_sev == "high":
            counts["High"] += 1
        elif raw_sev == "medium":
            counts["Medium"] += 1
        elif raw_sev == "low":
            counts["Low"] += 1

    highest = "None"
    for sev in _SEVERITY_ORDER:
        if counts[sev] > 0:
            highest = sev
            break

    return counts, highest


def _compute_posture_score(
    total_scans: int,
    critical: int,
    high: int,
    medium: int,
    low: int,
) -> int:
    """
    Compute a 0-100 Security Posture Score from open findings across a user's scans.
    Returns 100 when there are no scans or no open vulnerabilities.
    """
    if total_scans <= 0:
        return 100
    weighted_penalty = (critical * 18) + (high * 10) + (medium * 4) + (low * 1)
    avg_penalty = weighted_penalty / max(total_scans, 1)
    score = round(max(0.0, min(100.0, 100.0 - avg_penalty)))
    return int(score)


class ScanDatabase:
    """SQLite persistence layer for users, scan reports, and AI chat messages."""

    def __init__(self, db_path: Optional[str | Path] = None):
        resolved = db_path or os.environ.get("APP_DB_PATH") or DEFAULT_DB_PATH
        self.db_path = Path(resolved)
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self.init_db()

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(str(self.db_path))
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA foreign_keys = ON;")
        return conn

    def init_db(self) -> None:
        """Create tables and indexes if they do not already exist."""
        with self._connect() as conn:
            conn.executescript(
                """
                CREATE TABLE IF NOT EXISTS users (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    username TEXT UNIQUE NOT NULL,
                    role TEXT NOT NULL DEFAULT 'developer',
                    created_at TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS scans (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    user_id INTEGER NOT NULL,
                    target_name TEXT NOT NULL,
                    source_type TEXT NOT NULL DEFAULT 'file',
                    model TEXT NOT NULL,
                    status TEXT NOT NULL DEFAULT 'completed',
                    total_findings INTEGER NOT NULL DEFAULT 0,
                    grouped_findings INTEGER NOT NULL DEFAULT 0,
                    findings_merged INTEGER NOT NULL DEFAULT 0,
                    true_positives INTEGER NOT NULL DEFAULT 0,
                    false_positives INTEGER NOT NULL DEFAULT 0,
                    needs_review INTEGER NOT NULL DEFAULT 0,
                    critical_count INTEGER NOT NULL DEFAULT 0,
                    high_count INTEGER NOT NULL DEFAULT 0,
                    medium_count INTEGER NOT NULL DEFAULT 0,
                    low_count INTEGER NOT NULL DEFAULT 0,
                    patches_verified INTEGER NOT NULL DEFAULT 0,
                    patches_failed INTEGER NOT NULL DEFAULT 0,
                    highest_severity TEXT NOT NULL DEFAULT 'None',
                    duration_seconds REAL NOT NULL DEFAULT 0.0,
                    report_json TEXT NOT NULL,
                    created_at TEXT NOT NULL,
                    FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
                );

                CREATE TABLE IF NOT EXISTS chat_messages (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    scan_id INTEGER NOT NULL,
                    user_id INTEGER NOT NULL,
                    finding_index INTEGER,
                    role TEXT NOT NULL,
                    content TEXT NOT NULL,
                    created_at TEXT NOT NULL,
                    FOREIGN KEY (scan_id) REFERENCES scans(id) ON DELETE CASCADE,
                    FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
                );

                CREATE INDEX IF NOT EXISTS idx_scans_user_created
                    ON scans (user_id, created_at DESC, id DESC);

                CREATE INDEX IF NOT EXISTS idx_chat_scan_user
                    ON chat_messages (scan_id, user_id, id ASC);

                CREATE TABLE IF NOT EXISTS assistant_messages (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    user_id INTEGER NOT NULL,
                    scan_id INTEGER,
                    finding_index INTEGER,
                    role TEXT NOT NULL,
                    content TEXT NOT NULL,
                    rag_references_json TEXT NOT NULL DEFAULT '[]',
                    created_at TEXT NOT NULL,
                    FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE,
                    FOREIGN KEY (scan_id) REFERENCES scans(id) ON DELETE CASCADE
                );

                CREATE INDEX IF NOT EXISTS idx_assistant_user_scan
                    ON assistant_messages (user_id, scan_id, finding_index, id ASC);
                """
            )
            self._ensure_migrations(conn)

    @staticmethod
    def _ensure_migrations(conn: sqlite3.Connection) -> None:
        """Add newer columns safely to existing SQLite databases."""
        user_cols = {
            row["name"]
            for row in conn.execute("PRAGMA table_info(users)").fetchall()
        }
        if "email" not in user_cols:
            conn.execute("ALTER TABLE users ADD COLUMN email TEXT")
        if "display_name" not in user_cols:
            conn.execute("ALTER TABLE users ADD COLUMN display_name TEXT")
        if "password_hash" not in user_cols:
            conn.execute("ALTER TABLE users ADD COLUMN password_hash TEXT")
        if "preferences_json" not in user_cols:
            conn.execute("ALTER TABLE users ADD COLUMN preferences_json TEXT")

        conn.execute(
            "CREATE UNIQUE INDEX IF NOT EXISTS idx_users_email_unique "
            "ON users (email) WHERE email IS NOT NULL"
        )

        scan_cols = {
            row["name"]
            for row in conn.execute("PRAGMA table_info(scans)").fetchall()
        }
        if "source_code" not in scan_cols:
            conn.execute("ALTER TABLE scans ADD COLUMN source_code TEXT NOT NULL DEFAULT ''")

    # ------------------------------------------------------------------
    # Users
    # ------------------------------------------------------------------

    def create_user(self, username: str, role: str = "developer") -> dict[str, Any]:
        """Create a new user row and return its dictionary representation."""
        clean_username = (username or "").strip()
        if not clean_username:
            raise ValueError("Username cannot be empty.")

        clean_role = (role or "developer").strip().lower()
        if clean_role not in _VALID_ROLES:
            raise ValueError(f"Invalid role '{role}'. Expected one of {sorted(_VALID_ROLES)}.")

        created_at = _utc_now_iso()
        with self._connect() as conn:
            cur = conn.execute(
                "INSERT INTO users (username, role, created_at) VALUES (?, ?, ?)",
                (clean_username, clean_role, created_at),
            )
            user_id = int(cur.lastrowid)

        return {
            "id": user_id,
            "username": clean_username,
            "role": clean_role,
            "created_at": created_at,
        }

    def create_user_with_password(
        self,
        username: str,
        email: str,
        password_hash: str,
        display_name: str = "",
        role: str = "developer",
    ) -> dict[str, Any]:
        """Create a new authenticated user with email and bcrypt password hash."""
        clean_username = (username or "").strip()
        clean_email = (email or "").strip().lower()
        clean_display = (display_name or "").strip() or clean_username
        if not clean_username:
            raise ValueError("Username cannot be empty.")
        if not clean_email or "@" not in clean_email:
            raise ValueError("A valid email address is required.")
        if not password_hash:
            raise ValueError("Password hash cannot be empty.")

        clean_role = (role or "developer").strip().lower()
        if clean_role not in _VALID_ROLES:
            raise ValueError(f"Invalid role '{role}'. Expected one of {sorted(_VALID_ROLES)}.")

        created_at = _utc_now_iso()
        prefs_json = json.dumps(DEFAULT_USER_PREFERENCES)
        with self._connect() as conn:
            cur = conn.execute(
                """
                INSERT INTO users (username, email, display_name, password_hash, role, preferences_json, created_at)
                VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                (clean_username, clean_email, clean_display, password_hash, clean_role, prefs_json, created_at),
            )
            user_id = int(cur.lastrowid)

        return {
            "id": user_id,
            "username": clean_username,
            "email": clean_email,
            "display_name": clean_display,
            "role": clean_role,
            "created_at": created_at,
        }

    def get_user_by_id(self, user_id: int) -> Optional[dict[str, Any]]:
        """Fetch a user by primary key (without exposing password_hash)."""
        with self._connect() as conn:
            row = conn.execute(
                "SELECT id, username, email, display_name, role, created_at FROM users WHERE id = ?",
                (int(user_id),),
            ).fetchone()
        if not row:
            return None
        data = dict(row)
        data["display_name"] = data.get("display_name") or data["username"]
        return data

    def get_user_by_username(self, username: str) -> Optional[dict[str, Any]]:
        """Fetch a user by username (without exposing password_hash)."""
        with self._connect() as conn:
            row = conn.execute(
                "SELECT id, username, email, display_name, role, created_at FROM users WHERE username = ?",
                ((username or "").strip(),),
            ).fetchone()
        if not row:
            return None
        data = dict(row)
        data["display_name"] = data.get("display_name") or data["username"]
        return data

    def get_user_by_email(self, email: str) -> Optional[dict[str, Any]]:
        """Fetch a user by email (without exposing password_hash)."""
        with self._connect() as conn:
            row = conn.execute(
                "SELECT id, username, email, display_name, role, created_at FROM users WHERE lower(email) = ?",
                ((email or "").strip().lower(),),
            ).fetchone()
        if not row:
            return None
        data = dict(row)
        data["display_name"] = data.get("display_name") or data["username"]
        return data

    def get_user_by_login(self, identifier: str) -> Optional[dict[str, Any]]:
        """Fetch a user including password_hash by email or username for login."""
        ident = (identifier or "").strip()
        if not ident:
            return None
        with self._connect() as conn:
            row = conn.execute(
                """
                SELECT id, username, email, display_name, password_hash, role, created_at
                FROM users
                WHERE lower(email) = ? OR lower(username) = ?
                """,
                (ident.lower(), ident.lower()),
            ).fetchone()
        if not row:
            return None
        data = dict(row)
        data["display_name"] = data.get("display_name") or data["username"]
        return data

    def get_user_preferences(self, user_id: int) -> dict[str, Any]:
        """Return merged user preferences with defaults."""
        prefs = dict(DEFAULT_USER_PREFERENCES)
        with self._connect() as conn:
            row = conn.execute(
                "SELECT preferences_json FROM users WHERE id = ?",
                (int(user_id),),
            ).fetchone()
        if row and row["preferences_json"]:
            try:
                stored = json.loads(row["preferences_json"])
                if isinstance(stored, dict):
                    prefs.update(stored)
            except json.JSONDecodeError:
                pass
        return prefs

    def update_user_preferences(self, user_id: int, updates: dict[str, Any]) -> dict[str, Any]:
        """Validate and persist partial user preference updates."""
        current = self.get_user_preferences(user_id)
        if not isinstance(updates, dict):
            return current

        if "default_model" in updates and isinstance(updates["default_model"], str):
            val = updates["default_model"].strip()
            if val:
                current["default_model"] = val[:120]
        if "top_k" in updates:
            current["top_k"] = max(1, min(15, int(updates["top_k"])))
        if "verify_patches" in updates:
            current["verify_patches"] = bool(updates["verify_patches"])
        if "max_patch_retries" in updates:
            current["max_patch_retries"] = max(0, min(5, int(updates["max_patch_retries"])))
        if "group_nearby" in updates:
            current["group_nearby"] = bool(updates["group_nearby"])
        if "max_findings" in updates:
            current["max_findings"] = max(1, min(100, int(updates["max_findings"])))
        if "diff_view_mode" in updates and updates["diff_view_mode"] in {"split", "unified"}:
            current["diff_view_mode"] = updates["diff_view_mode"]
        if "show_false_positives" in updates:
            current["show_false_positives"] = bool(updates["show_false_positives"])

        with self._connect() as conn:
            conn.execute(
                "UPDATE users SET preferences_json = ? WHERE id = ?",
                (json.dumps(current), int(user_id)),
            )
        return current

    def list_users(self) -> list[dict[str, Any]]:
        """List all registered users (without exposing password_hash)."""
        with self._connect() as conn:
            rows = conn.execute(
                "SELECT id, username, email, display_name, role, created_at FROM users ORDER BY id ASC"
            ).fetchall()
        results = []
        for row in rows:
            item = dict(row)
            item["display_name"] = item.get("display_name") or item["username"]
            results.append(item)
        return results

    def get_or_create_user(self, username: str, role: str = "developer") -> dict[str, Any]:
        """Return an existing user by username, or create one if absent."""
        existing = self.get_user_by_username(username)
        if existing is not None:
            return existing
        return self.create_user(username=username, role=role)

    # ------------------------------------------------------------------
    # Scans
    # ------------------------------------------------------------------

    def save_scan(
        self,
        user_id: int,
        target_name: str,
        report: dict[str, Any],
        source_type: str = "file",
        status: str = "completed",
        source_code: str = "",
    ) -> int:
        """
        Persist a completed scan report for `user_id` and return the new `scan_id`.
        """
        clean_source = (source_type or "file").strip().lower()
        if clean_source not in _VALID_SOURCE_TYPES:
            raise ValueError(f"Invalid source_type '{source_type}'. Expected one of {sorted(_VALID_SOURCE_TYPES)}.")

        clean_status = (status or "completed").strip().lower()
        if clean_status not in _VALID_SCAN_STATUSES:
            raise ValueError(f"Invalid status '{status}'. Expected one of {sorted(_VALID_SCAN_STATUSES)}.")

        report_dict = report or {}
        summary = report_dict.get("summary") or {}
        timing = report_dict.get("timing") or {}
        results = report_dict.get("results") or []

        sev_counts, highest_severity = _extract_severity_counts(results)

        total_findings = int(summary.get("total_findings") or 0)
        grouped_findings = int(summary.get("grouped_findings", total_findings) or 0)
        findings_merged = int(summary.get("findings_merged", max(0, total_findings - grouped_findings)) or 0)
        true_positives = int(summary.get("true_positives") or 0)
        false_positives = int(summary.get("false_positives") or 0)
        needs_review = int(summary.get("needs_review") or 0)
        patches_verified = int(summary.get("patches_verified") or 0)
        patches_failed = int(summary.get("patches_failed") or 0)
        duration_seconds = float(timing.get("total_seconds") or 0.0)
        model_name = str(report_dict.get("model") or "unknown")
        report_json = json.dumps(report_dict, ensure_ascii=False)
        created_at = _utc_now_iso()

        with self._connect() as conn:
            cur = conn.execute(
                """
                INSERT INTO scans (
                    user_id, target_name, source_type, model, status,
                    total_findings, grouped_findings, findings_merged,
                    true_positives, false_positives, needs_review,
                    critical_count, high_count, medium_count, low_count,
                    patches_verified, patches_failed, highest_severity,
                    duration_seconds, report_json, source_code, created_at
                ) VALUES (
                    ?, ?, ?, ?, ?,
                    ?, ?, ?,
                    ?, ?, ?,
                    ?, ?, ?, ?,
                    ?, ?, ?,
                    ?, ?, ?, ?
                )
                """,
                (
                    int(user_id),
                    str(target_name or report_dict.get("target") or "<inline_snippet>"),
                    clean_source,
                    model_name,
                    clean_status,
                    total_findings,
                    grouped_findings,
                    findings_merged,
                    true_positives,
                    false_positives,
                    needs_review,
                    sev_counts["Critical"],
                    sev_counts["High"],
                    sev_counts["Medium"],
                    sev_counts["Low"],
                    patches_verified,
                    patches_failed,
                    highest_severity,
                    round(duration_seconds, 2),
                    report_json,
                    str(source_code or ""),
                    created_at,
                ),
            )
            scan_id = int(cur.lastrowid)

        logger.info(
            "Saved scan_id=%d user_id=%d status=%s total_findings=%d true_positives=%d",
            scan_id,
            int(user_id),
            clean_status,
            total_findings,
            true_positives,
        )
        return scan_id

    def list_scans(
        self,
        user_id: int,
        limit: int = 50,
        offset: int = 0,
    ) -> list[dict[str, Any]]:
        """
        Return scan history metadata for `user_id` (most recent first),
        omitting `report_json` for fast dashboard/table rendering.
        """
        with self._connect() as conn:
            rows = conn.execute(
                """
                SELECT
                    id, user_id, target_name, source_type, model, status,
                    total_findings, grouped_findings, findings_merged,
                    true_positives, false_positives, needs_review,
                    critical_count, high_count, medium_count, low_count,
                    patches_verified, patches_failed, highest_severity,
                    duration_seconds, created_at
                FROM scans
                WHERE user_id = ?
                ORDER BY created_at DESC, id DESC
                LIMIT ? OFFSET ?
                """,
                (int(user_id), max(1, int(limit)), max(0, int(offset))),
            ).fetchall()
        return [dict(row) for row in rows]

    # ------------------------------------------------------------------
    # General + Finding-Scoped Assistant Chat Messages
    # ------------------------------------------------------------------

    def add_assistant_message(
        self,
        user_id: int,
        role: str,
        content: str,
        scan_id: Optional[int] = None,
        finding_index: Optional[int] = None,
        rag_references: Optional[list[dict[str, Any]]] = None,
    ) -> dict[str, Any]:
        """Persist a general or finding-scoped AI assistant chat message."""
        clean_role = (role or "").strip().lower()
        if clean_role not in _VALID_CHAT_ROLES:
            raise ValueError(f"Invalid chat role '{role}'. Expected 'user' or 'assistant'.")
        clean_content = (content or "").strip()
        if not clean_content:
            raise ValueError("Chat message content cannot be empty.")

        if scan_id is not None and self.get_scan(scan_id=scan_id, user_id=user_id) is None:
            raise PermissionError(f"Scan {scan_id} not found for user {user_id}.")

        created_at = _utc_now_iso()
        refs = rag_references or []
        with self._connect() as conn:
            cur = conn.execute(
                """
                INSERT INTO assistant_messages (
                    user_id, scan_id, finding_index, role, content, rag_references_json, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    int(user_id),
                    int(scan_id) if scan_id is not None else None,
                    int(finding_index) if finding_index is not None else None,
                    clean_role,
                    clean_content,
                    json.dumps(refs, ensure_ascii=False),
                    created_at,
                ),
            )
            msg_id = int(cur.lastrowid)

        return {
            "id": msg_id,
            "user_id": int(user_id),
            "scan_id": int(scan_id) if scan_id is not None else None,
            "finding_index": int(finding_index) if finding_index is not None else None,
            "role": clean_role,
            "content": clean_content,
            "rag_references": refs,
            "created_at": created_at,
        }

    def get_assistant_messages(
        self,
        user_id: int,
        scan_id: Optional[int] = None,
        finding_index: Optional[int] = None,
        limit: int = 100,
    ) -> list[dict[str, Any]]:
        """Retrieve chronological assistant chat messages for a user (optionally scoped)."""
        clauses = ["user_id = ?"]
        params: list[Any] = [int(user_id)]
        if scan_id is not None:
            clauses.append("scan_id = ?")
            params.append(int(scan_id))
            if finding_index is not None:
                clauses.append("finding_index = ?")
                params.append(int(finding_index))
        else:
            clauses.append("scan_id IS NULL")

        where_sql = " AND ".join(clauses)
        with self._connect() as conn:
            rows = conn.execute(
                f"""
                SELECT id, user_id, scan_id, finding_index, role, content, rag_references_json, created_at
                FROM assistant_messages
                WHERE {where_sql}
                ORDER BY id ASC
                LIMIT ?
                """,
                tuple(params + [max(1, int(limit))]),
            ).fetchall()

        results: list[dict[str, Any]] = []
        for row in rows:
            item = dict(row)
            raw_refs = item.pop("rag_references_json", "[]")
            try:
                item["rag_references"] = json.loads(raw_refs)
            except json.JSONDecodeError:
                item["rag_references"] = []
            results.append(item)
        return results

    def clear_assistant_messages(
        self,
        user_id: int,
        scan_id: Optional[int] = None,
        finding_index: Optional[int] = None,
    ) -> int:
        """Delete assistant chat messages for a user (all or scoped to scan/finding)."""
        clauses = ["user_id = ?"]
        params: list[Any] = [int(user_id)]
        if scan_id is not None:
            clauses.append("scan_id = ?")
            params.append(int(scan_id))
            if finding_index is not None:
                clauses.append("finding_index = ?")
                params.append(int(finding_index))
        where_sql = " AND ".join(clauses)
        with self._connect() as conn:
            cur = conn.execute(f"DELETE FROM assistant_messages WHERE {where_sql}", tuple(params))
            return int(cur.rowcount)

    def get_scan(
        self,
        scan_id: int,
        user_id: Optional[int] = None,
    ) -> Optional[dict[str, Any]]:
        """
        Retrieve a single scan including its parsed `report` dictionary.
        When `user_id` is supplied, enforces row-level ownership.
        """
        with self._connect() as conn:
            if user_id is not None:
                row = conn.execute(
                    "SELECT * FROM scans WHERE id = ? AND user_id = ?",
                    (int(scan_id), int(user_id)),
                ).fetchone()
            else:
                row = conn.execute(
                    "SELECT * FROM scans WHERE id = ?",
                    (int(scan_id),),
                ).fetchone()

        if not row:
            return None

        record = dict(row)
        raw_json = record.pop("report_json", "{}")
        try:
            record["report"] = json.loads(raw_json)
        except json.JSONDecodeError:
            record["report"] = {}
        return record

    def delete_scan(self, scan_id: int, user_id: int) -> bool:
        """Delete a scan owned by `user_id`. Returns True if a row was deleted."""
        with self._connect() as conn:
            cur = conn.execute(
                "DELETE FROM scans WHERE id = ? AND user_id = ?",
                (int(scan_id), int(user_id)),
            )
            return cur.rowcount > 0

    def get_dashboard_metrics(
        self,
        user_id: int,
        trend_limit: int = 14,
        recent_limit: int = 10,
        days: Optional[int] = None,
    ) -> dict[str, Any]:
        """
        Aggregate all KPIs, charts, and recent scan history for a user's
        Dashboard, optionally scoped to the last `days` days (7, 30, 90).
        """
        uid = int(user_id)
        where_clause = "WHERE user_id = ?"
        params: list[Any] = [uid]
        range_label = "all"
        if days is not None and int(days) > 0:
            cutoff = (datetime.now(timezone.utc) - timedelta(days=int(days))).strftime(
                "%Y-%m-%dT%H:%M:%SZ"
            )
            where_clause += " AND created_at >= ?"
            params.append(cutoff)
            range_label = f"{int(days)}d"

        with self._connect() as conn:
            agg = conn.execute(
                f"""
                SELECT
                    COUNT(*) AS total_scans,
                    COALESCE(SUM(total_findings), 0) AS total_findings,
                    COALESCE(SUM(grouped_findings), 0) AS grouped_findings,
                    COALESCE(SUM(true_positives), 0) AS true_positives,
                    COALESCE(SUM(false_positives), 0) AS false_positives,
                    COALESCE(SUM(needs_review), 0) AS needs_review,
                    COALESCE(SUM(critical_count), 0) AS critical_count,
                    COALESCE(SUM(high_count), 0) AS high_count,
                    COALESCE(SUM(medium_count), 0) AS medium_count,
                    COALESCE(SUM(low_count), 0) AS low_count,
                    COALESCE(SUM(patches_verified), 0) AS patches_verified,
                    COALESCE(SUM(patches_failed), 0) AS patches_failed
                FROM scans
                {where_clause}
                """,
                tuple(params),
            ).fetchone()

            trend_rows = conn.execute(
                f"""
                SELECT
                    id AS scan_id, target_name, created_at,
                    total_findings, grouped_findings,
                    true_positives, false_positives, needs_review
                FROM scans
                {where_clause}
                ORDER BY created_at DESC, id DESC
                LIMIT ?
                """,
                tuple(params + [max(1, int(trend_limit))]),
            ).fetchall()

            recent_rows = conn.execute(
                f"""
                SELECT
                    id, user_id, target_name, source_type, model, status,
                    total_findings, grouped_findings, findings_merged,
                    true_positives, false_positives, needs_review,
                    critical_count, high_count, medium_count, low_count,
                    patches_verified, patches_failed, highest_severity,
                    duration_seconds, created_at
                FROM scans
                {where_clause}
                ORDER BY created_at DESC, id DESC
                LIMIT ?
                """,
                tuple(params + [max(1, int(recent_limit))]),
            ).fetchall()

            cwe_rows = conn.execute(
                f"SELECT report_json FROM scans {where_clause} ORDER BY id DESC LIMIT 100",
                tuple(params),
            ).fetchall()

        cwe_counts: dict[str, int] = {}
        for row in cwe_rows:
            try:
                rep = json.loads(row["report_json"] or "{}")
            except json.JSONDecodeError:
                continue
            for item in rep.get("results") or []:
                if str(item.get("verdict", "")).strip() == "False Positive":
                    continue
                cwe_id = str((item.get("finding") or {}).get("cwe_id") or "CWE-UNKNOWN")
                cwe_counts[cwe_id] = cwe_counts.get(cwe_id, 0) + 1

        top_cwes = [
            {"cwe_id": cwe, "count": cnt}
            for cwe, cnt in sorted(cwe_counts.items(), key=lambda kv: (-kv[1], kv[0]))[:8]
        ]

        total_scans = int(agg["total_scans"])
        tp = int(agg["true_positives"])
        fp = int(agg["false_positives"])
        nr = int(agg["needs_review"])
        analyzed_total = tp + fp + nr
        fp_rate = round((fp / analyzed_total) * 100.0, 1) if analyzed_total > 0 else 0.0

        critical = int(agg["critical_count"])
        high = int(agg["high_count"])
        medium = int(agg["medium_count"])
        low = int(agg["low_count"])

        posture_score = _compute_posture_score(
            total_scans=total_scans,
            critical=critical,
            high=high,
            medium=medium,
            low=low,
        )

        # Chronological order (oldest -> newest) for line charts
        findings_trend = [dict(r) for r in reversed(trend_rows)]
        recent_scans = [dict(r) for r in recent_rows]

        return {
            "user_id": uid,
            "range": range_label,
            "security_posture_score": posture_score,
            "total_scans": total_scans,
            "total_findings": int(agg["total_findings"]),
            "grouped_findings": int(agg["grouped_findings"]),
            "true_positives": tp,
            "false_positives": fp,
            "needs_review": nr,
            "false_positive_rate": fp_rate,
            "patches_verified": int(agg["patches_verified"]),
            "patches_failed": int(agg["patches_failed"]),
            "risk_distribution": {
                "Critical": critical,
                "High": high,
                "Medium": medium,
                "Low": low,
            },
            "findings_trend": findings_trend,
            "recent_scans": recent_scans,
            "top_cwes": top_cwes,
        }

    # ------------------------------------------------------------------
    # Slide-Over AI Chat Messages
    # ------------------------------------------------------------------

    def add_chat_message(
        self,
        scan_id: int,
        user_id: int,
        role: str,
        content: str,
        finding_index: Optional[int] = None,
    ) -> int:
        """Persist a chat message linked to a scan owned by `user_id`."""
        clean_role = (role or "").strip().lower()
        if clean_role not in _VALID_CHAT_ROLES:
            raise ValueError(f"Invalid chat role '{role}'. Expected 'user' or 'assistant'.")

        clean_content = (content or "").strip()
        if not clean_content:
            raise ValueError("Chat message content cannot be empty.")

        # Verify scan ownership before inserting chat message
        if self.get_scan(scan_id=scan_id, user_id=user_id) is None:
            raise PermissionError(f"Scan {scan_id} not found for user {user_id}.")

        created_at = _utc_now_iso()
        with self._connect() as conn:
            cur = conn.execute(
                """
                INSERT INTO chat_messages (scan_id, user_id, finding_index, role, content, created_at)
                VALUES (?, ?, ?, ?, ?, ?)
                """,
                (
                    int(scan_id),
                    int(user_id),
                    int(finding_index) if finding_index is not None else None,
                    clean_role,
                    clean_content,
                    created_at,
                ),
            )
            return int(cur.lastrowid)

    def get_chat_messages(
        self,
        scan_id: int,
        user_id: int,
        finding_index: Optional[int] = None,
    ) -> list[dict[str, Any]]:
        """Retrieve chronological chat history for a scan (optionally filtered by finding)."""
        with self._connect() as conn:
            if finding_index is not None:
                rows = conn.execute(
                    """
                    SELECT id, scan_id, user_id, finding_index, role, content, created_at
                    FROM chat_messages
                    WHERE scan_id = ? AND user_id = ? AND finding_index = ?
                    ORDER BY id ASC
                    """,
                    (int(scan_id), int(user_id), int(finding_index)),
                ).fetchall()
            else:
                rows = conn.execute(
                    """
                    SELECT id, scan_id, user_id, finding_index, role, content, created_at
                    FROM chat_messages
                    WHERE scan_id = ? AND user_id = ?
                    ORDER BY id ASC
                    """,
                    (int(scan_id), int(user_id)),
                ).fetchall()
        return [dict(row) for row in rows]

    # ------------------------------------------------------------------
    # General + Finding-Scoped Assistant Chat Messages
    # ------------------------------------------------------------------

    def add_assistant_message(
        self,
        user_id: int,
        role: str,
        content: str,
        scan_id: Optional[int] = None,
        finding_index: Optional[int] = None,
        rag_references: Optional[list[dict[str, Any]]] = None,
    ) -> dict[str, Any]:
        """Persist a general or finding-scoped AI assistant chat message."""
        clean_role = (role or "").strip().lower()
        if clean_role not in _VALID_CHAT_ROLES:
            raise ValueError(f"Invalid chat role '{role}'. Expected 'user' or 'assistant'.")
        clean_content = (content or "").strip()
        if not clean_content:
            raise ValueError("Chat message content cannot be empty.")

        if scan_id is not None and self.get_scan(scan_id=scan_id, user_id=user_id) is None:
            raise PermissionError(f"Scan {scan_id} not found for user {user_id}.")

        created_at = _utc_now_iso()
        refs = rag_references or []
        with self._connect() as conn:
            cur = conn.execute(
                """
                INSERT INTO assistant_messages (
                    user_id, scan_id, finding_index, role, content, rag_references_json, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    int(user_id),
                    int(scan_id) if scan_id is not None else None,
                    int(finding_index) if finding_index is not None else None,
                    clean_role,
                    clean_content,
                    json.dumps(refs, ensure_ascii=False),
                    created_at,
                ),
            )
            msg_id = int(cur.lastrowid)

        return {
            "id": msg_id,
            "user_id": int(user_id),
            "scan_id": int(scan_id) if scan_id is not None else None,
            "finding_index": int(finding_index) if finding_index is not None else None,
            "role": clean_role,
            "content": clean_content,
            "rag_references": refs,
            "created_at": created_at,
        }

    def get_assistant_messages(
        self,
        user_id: int,
        scan_id: Optional[int] = None,
        finding_index: Optional[int] = None,
        limit: int = 100,
    ) -> list[dict[str, Any]]:
        """Retrieve chronological assistant chat messages for a user (optionally scoped)."""
        clauses = ["user_id = ?"]
        params: list[Any] = [int(user_id)]
        if scan_id is not None:
            clauses.append("scan_id = ?")
            params.append(int(scan_id))
            if finding_index is not None:
                clauses.append("finding_index = ?")
                params.append(int(finding_index))
        else:
            clauses.append("scan_id IS NULL")

        where_sql = " AND ".join(clauses)
        with self._connect() as conn:
            rows = conn.execute(
                f"""
                SELECT id, user_id, scan_id, finding_index, role, content, rag_references_json, created_at
                FROM assistant_messages
                WHERE {where_sql}
                ORDER BY id ASC
                LIMIT ?
                """,
                tuple(params + [max(1, int(limit))]),
            ).fetchall()

        results: list[dict[str, Any]] = []
        for row in rows:
            item = dict(row)
            raw_refs = item.pop("rag_references_json", "[]")
            try:
                item["rag_references"] = json.loads(raw_refs)
            except json.JSONDecodeError:
                item["rag_references"] = []
            results.append(item)
        return results

    def clear_assistant_messages(
        self,
        user_id: int,
        scan_id: Optional[int] = None,
        finding_index: Optional[int] = None,
    ) -> int:
        """Delete assistant chat messages for a user (all or scoped to scan/finding)."""
        clauses = ["user_id = ?"]
        params: list[Any] = [int(user_id)]
        if scan_id is not None:
            clauses.append("scan_id = ?")
            params.append(int(scan_id))
            if finding_index is not None:
                clauses.append("finding_index = ?")
                params.append(int(finding_index))
        where_sql = " AND ".join(clauses)
        with self._connect() as conn:
            cur = conn.execute(f"DELETE FROM assistant_messages WHERE {where_sql}", tuple(params))
            return int(cur.rowcount)


_DB_CACHE: dict[str, ScanDatabase] = {}


def get_database(db_path: Optional[str | Path] = None) -> ScanDatabase:
    """Return a cached `ScanDatabase` instance keyed by resolved file path."""
    resolved = str(Path(db_path or os.environ.get("APP_DB_PATH") or DEFAULT_DB_PATH).resolve())
    if resolved not in _DB_CACHE:
        _DB_CACHE[resolved] = ScanDatabase(db_path=resolved)
    return _DB_CACHE[resolved]
