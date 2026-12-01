"""Thread-safe SQLite database manager for policies, quarantine, custom rules, and audit logs."""

from __future__ import annotations

import hashlib
import json
import sqlite3
import threading
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional

from privacyguard.models import (
    CustomSensitivityRule,
    MatchMode,
    RedactionStyle,
    Severity,
)
from privacyguard.security.dpapi import LocalVaultCrypto
from privacyguard.security.sanitizer_check import make_display_hint, scrub_sensitive_substrings


def utc_now_iso() -> str:
    return datetime.now(timezone.utc).astimezone().isoformat(timespec="seconds")


class PrivacyDatabase:
    """Local SQLite store for PrivacyGuard AI."""

    def __init__(self, db_path: Path, crypto: Optional[LocalVaultCrypto] = None) -> None:
        self.db_path = Path(db_path)
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self.crypto = crypto
        self._lock = threading.RLock()
        self._init_schema()

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(str(self.db_path), timeout=15.0, check_same_thread=False)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA journal_mode=WAL;")
        conn.execute("PRAGMA foreign_keys=ON;")
        return conn

    def _init_schema(self) -> None:
        with self._lock, self._connect() as conn:
            conn.executescript(
                """
                CREATE TABLE IF NOT EXISTS settings (
                    key TEXT PRIMARY KEY,
                    value TEXT NOT NULL,
                    updated_at TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS audit_logs (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    timestamp TEXT NOT NULL,
                    event_type TEXT NOT NULL,
                    workflow TEXT NOT NULL,
                    source_ref TEXT NOT NULL,
                    detected_categories TEXT NOT NULL,
                    detection_count INTEGER NOT NULL DEFAULT 0,
                    severity TEXT NOT NULL DEFAULT 'NONE',
                    risk_score INTEGER NOT NULL DEFAULT 0,
                    action_taken TEXT NOT NULL,
                    redaction_applied INTEGER NOT NULL DEFAULT 0,
                    user_override INTEGER NOT NULL DEFAULT 0,
                    processing_result TEXT NOT NULL,
                    details_json TEXT NOT NULL DEFAULT '{}'
                );

                CREATE INDEX IF NOT EXISTS idx_audit_timestamp ON audit_logs(timestamp DESC);
                CREATE INDEX IF NOT EXISTS idx_audit_event_type ON audit_logs(event_type);
                CREATE INDEX IF NOT EXISTS idx_audit_workflow ON audit_logs(workflow);

                CREATE TABLE IF NOT EXISTS quarantine_items (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    quarantined_at TEXT NOT NULL,
                    original_path TEXT NOT NULL,
                    original_filename TEXT NOT NULL,
                    vault_filename TEXT NOT NULL,
                    file_type TEXT NOT NULL,
                    file_size INTEGER NOT NULL,
                    sha256_hash TEXT NOT NULL,
                    risk_score INTEGER NOT NULL,
                    severity TEXT NOT NULL,
                    detected_categories TEXT NOT NULL,
                    detection_summary_json TEXT NOT NULL,
                    safe_preview_text TEXT NOT NULL,
                    status TEXT NOT NULL DEFAULT 'QUARANTINED',
                    resolved_at TEXT,
                    resolution_note TEXT
                );

                CREATE INDEX IF NOT EXISTS idx_quarantine_status ON quarantine_items(status);

                CREATE TABLE IF NOT EXISTS custom_rules (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    label TEXT NOT NULL,
                    pattern_stored TEXT NOT NULL,
                    is_encrypted INTEGER NOT NULL DEFAULT 0,
                    pattern_display_hint TEXT NOT NULL,
                    pattern_sha256 TEXT NOT NULL,
                    category TEXT NOT NULL,
                    match_mode TEXT NOT NULL,
                    sensitivity_level TEXT NOT NULL,
                    redaction_style TEXT NOT NULL,
                    enabled INTEGER NOT NULL DEFAULT 1,
                    source_method TEXT NOT NULL DEFAULT 'custom_text',
                    notes TEXT NOT NULL DEFAULT '',
                    created_at TEXT NOT NULL,
                    updated_at TEXT NOT NULL,
                    match_count INTEGER NOT NULL DEFAULT 0,
                    last_matched_at TEXT
                );

                CREATE TABLE IF NOT EXISTS rule_match_history (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    rule_id INTEGER NOT NULL REFERENCES custom_rules(id) ON DELETE CASCADE,
                    matched_at TEXT NOT NULL,
                    workflow TEXT NOT NULL,
                    source_ref TEXT NOT NULL,
                    action_taken TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS scanned_files_cache (
                    file_path TEXT PRIMARY KEY,
                    sha256_hash TEXT NOT NULL,
                    mtime_ns INTEGER NOT NULL,
                    file_size INTEGER NOT NULL,
                    last_scanned_at TEXT NOT NULL,
                    had_sensitive_data INTEGER NOT NULL DEFAULT 0,
                    risk_score INTEGER NOT NULL DEFAULT 0
                );

                CREATE TABLE IF NOT EXISTS released_files_allowlist (
                    sha256_hash TEXT PRIMARY KEY,
                    original_path TEXT NOT NULL,
                    released_at TEXT NOT NULL
                );
                """
            )

    # -------------------------------------------------------------------------
    # Settings
    # -------------------------------------------------------------------------
    def get_setting(self, key: str, default: Any = None) -> Any:
        with self._lock, self._connect() as conn:
            row = conn.execute("SELECT value FROM settings WHERE key = ?", (key,)).fetchone()
            if not row:
                return default
            try:
                return json.loads(row["value"])
            except Exception:
                return row["value"]

    def set_setting(self, key: str, value: Any) -> None:
        encoded = json.dumps(value)
        now = utc_now_iso()
        with self._lock, self._connect() as conn:
            conn.execute(
                """
                INSERT INTO settings (key, value, updated_at)
                VALUES (?, ?, ?)
                ON CONFLICT(key) DO UPDATE SET value=excluded.value, updated_at=excluded.updated_at
                """,
                (key, encoded, now),
            )

    def get_all_settings(self) -> Dict[str, Any]:
        with self._lock, self._connect() as conn:
            rows = conn.execute("SELECT key, value FROM settings").fetchall()
            out: Dict[str, Any] = {}
            for r in rows:
                try:
                    out[r["key"]] = json.loads(r["value"])
                except Exception:
                    out[r["key"]] = r["value"]
            return out

    # -------------------------------------------------------------------------
    # Audit Logging (NEVER stores raw sensitive values)
    # -------------------------------------------------------------------------
    def log_audit_event(
        self,
        *,
        event_type: str,
        workflow: str,
        source_ref: str,
        detected_categories: Iterable[str],
        detection_count: int = 0,
        severity: str = "NONE",
        risk_score: int = 0,
        action_taken: str,
        redaction_applied: bool = False,
        user_override: bool = False,
        processing_result: str = "SUCCESS",
        details: Optional[Dict[str, Any]] = None,
        forbidden_raw_values: Optional[Iterable[str]] = None,
    ) -> int:
        forbidden = list(forbidden_raw_values or [])
        safe_source = scrub_sensitive_substrings(source_ref, forbidden)
        safe_action = scrub_sensitive_substrings(action_taken, forbidden)
        safe_result = scrub_sensitive_substrings(processing_result, forbidden)
        cats_list = sorted({c for c in detected_categories if c})
        cats_json = json.dumps(cats_list)
        raw_details_json = json.dumps(details or {}, ensure_ascii=False)
        safe_details_json = scrub_sensitive_substrings(raw_details_json, forbidden)

        now = utc_now_iso()
        with self._lock, self._connect() as conn:
            cur = conn.execute(
                """
                INSERT INTO audit_logs (
                    timestamp, event_type, workflow, source_ref, detected_categories,
                    detection_count, severity, risk_score, action_taken,
                    redaction_applied, user_override, processing_result, details_json
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    now,
                    event_type,
                    workflow,
                    safe_source,
                    cats_json,
                    int(detection_count),
                    severity,
                    int(risk_score),
                    safe_action,
                    1 if redaction_applied else 0,
                    1 if user_override else 0,
                    safe_result,
                    safe_details_json,
                ),
            )
            return int(cur.lastrowid)

    def query_audit_logs(
        self,
        *,
        event_type: str = "",
        workflow: str = "",
        severity: str = "",
        search_text: str = "",
        limit: int = 250,
    ) -> List[Dict[str, Any]]:
        clauses: List[str] = []
        params: List[Any] = []
        if event_type and event_type != "ALL":
            clauses.append("event_type = ?")
            params.append(event_type)
        if workflow and workflow != "ALL":
            clauses.append("workflow = ?")
            params.append(workflow)
        if severity and severity != "ALL":
            clauses.append("severity = ?")
            params.append(severity)
        if search_text.strip():
            q = f"%{search_text.strip()}%"
            clauses.append(
                "(source_ref LIKE ? OR detected_categories LIKE ? OR action_taken LIKE ? OR event_type LIKE ?)"
            )
            params.extend([q, q, q, q])

        where_sql = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        sql = f"SELECT * FROM audit_logs {where_sql} ORDER BY id DESC LIMIT ?"
        params.append(int(limit))

        with self._lock, self._connect() as conn:
            rows = conn.execute(sql, params).fetchall()
            results: List[Dict[str, Any]] = []
            for r in rows:
                d = dict(r)
                try:
                    d["detected_categories_list"] = json.loads(d["detected_categories"])
                except Exception:
                    d["detected_categories_list"] = []
                try:
                    d["details"] = json.loads(d["details_json"])
                except Exception:
                    d["details"] = {}
                d["redaction_applied"] = bool(d["redaction_applied"])
                d["user_override"] = bool(d["user_override"])
                results.append(d)
            return results

    # -------------------------------------------------------------------------
    # Quarantine Metadata
    # -------------------------------------------------------------------------
    def insert_quarantine_item(
        self,
        *,
        original_path: str,
        original_filename: str,
        vault_filename: str,
        file_type: str,
        file_size: int,
        sha256_hash: str,
        risk_score: int,
        severity: str,
        detected_categories: List[str],
        detection_summary: Dict[str, Any],
        safe_preview_text: str,
    ) -> int:
        now = utc_now_iso()
        with self._lock, self._connect() as conn:
            cur = conn.execute(
                """
                INSERT INTO quarantine_items (
                    quarantined_at, original_path, original_filename, vault_filename,
                    file_type, file_size, sha256_hash, risk_score, severity,
                    detected_categories, detection_summary_json, safe_preview_text, status
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'QUARANTINED')
                """,
                (
                    now,
                    original_path,
                    original_filename,
                    vault_filename,
                    file_type,
                    int(file_size),
                    sha256_hash,
                    int(risk_score),
                    severity,
                    json.dumps(sorted(set(detected_categories))),
                    json.dumps(detection_summary, ensure_ascii=False),
                    safe_preview_text,
                ),
            )
            return int(cur.lastrowid)

    def list_quarantine_items(self, status_filter: str = "ALL") -> List[Dict[str, Any]]:
        with self._lock, self._connect() as conn:
            if status_filter and status_filter != "ALL":
                rows = conn.execute(
                    "SELECT * FROM quarantine_items WHERE status = ? ORDER BY id DESC",
                    (status_filter,),
                ).fetchall()
            else:
                rows = conn.execute("SELECT * FROM quarantine_items ORDER BY id DESC").fetchall()
            out: List[Dict[str, Any]] = []
            for r in rows:
                d = dict(r)
                try:
                    d["detected_categories_list"] = json.loads(d["detected_categories"])
                except Exception:
                    d["detected_categories_list"] = []
                try:
                    d["detection_summary"] = json.loads(d["detection_summary_json"])
                except Exception:
                    d["detection_summary"] = {}
                out.append(d)
            return out

    def get_quarantine_item(self, item_id: int) -> Optional[Dict[str, Any]]:
        with self._lock, self._connect() as conn:
            row = conn.execute(
                "SELECT * FROM quarantine_items WHERE id = ?", (int(item_id),)
            ).fetchone()
            if not row:
                return None
            d = dict(row)
            try:
                d["detected_categories_list"] = json.loads(d["detected_categories"])
            except Exception:
                d["detected_categories_list"] = []
            try:
                d["detection_summary"] = json.loads(d["detection_summary_json"])
            except Exception:
                d["detection_summary"] = {}
            return d

    def update_quarantine_status(self, item_id: int, status: str, resolution_note: str = "") -> None:
        now = utc_now_iso()
        with self._lock, self._connect() as conn:
            conn.execute(
                """
                UPDATE quarantine_items
                SET status = ?, resolved_at = ?, resolution_note = ?
                WHERE id = ?
                """,
                (status, now, resolution_note, int(item_id)),
            )

    def resolve_duplicate_quarantine_items(
        self, original_path: str, sha256_hash: str, status: str, resolution_note: str = ""
    ) -> None:
        now = utc_now_iso()
        with self._lock, self._connect() as conn:
            conn.execute(
                """
                UPDATE quarantine_items
                SET status = ?, resolved_at = ?, resolution_note = ?
                WHERE original_path = ? AND sha256_hash = ? AND status = 'QUARANTINED'
                """,
                (status, now, resolution_note, original_path, sha256_hash),
            )

    def mark_file_user_released(self, sha256_hash: str, original_path: str) -> None:
        now = utc_now_iso()
        with self._lock, self._connect() as conn:
            conn.execute(
                """
                INSERT INTO released_files_allowlist (sha256_hash, original_path, released_at)
                VALUES (?, ?, ?)
                ON CONFLICT(sha256_hash) DO UPDATE SET
                    original_path = excluded.original_path,
                    released_at = excluded.released_at
                """,
                (sha256_hash, original_path, now),
            )

    def unmark_file_user_released(self, sha256_hash: str) -> None:
        with self._lock, self._connect() as conn:
            conn.execute(
                "DELETE FROM released_files_allowlist WHERE sha256_hash = ?",
                (sha256_hash,),
            )

    def is_sha256_user_released(self, sha256_hash: str) -> bool:
        with self._lock, self._connect() as conn:
            row = conn.execute(
                "SELECT 1 FROM released_files_allowlist WHERE sha256_hash = ?",
                (sha256_hash,),
            ).fetchone()
            return row is not None

    # -------------------------------------------------------------------------
    # Custom Sensitivity Rules ("Teach PrivacyGuard")
    # -------------------------------------------------------------------------
    def _encode_rule_pattern(self, pattern: str) -> tuple[str, int]:
        if self.crypto is not None:
            return self.crypto.encrypt_text_b64(pattern), 1
        return pattern, 0

    def _decode_rule_pattern(self, stored: str, is_encrypted: int) -> str:
        if is_encrypted and self.crypto is not None:
            return self.crypto.decrypt_text_b64(stored)
        return stored

    def add_custom_rule(
        self,
        *,
        label: str,
        pattern: str,
        category: str,
        match_mode: str = MatchMode.CASE_INSENSITIVE.value,
        sensitivity_level: str = Severity.HIGH.value,
        redaction_style: str = RedactionStyle.PLACEHOLDER.value,
        enabled: bool = True,
        source_method: str = "custom_text",
        notes: str = "",
    ) -> int:
        clean_pattern = pattern.strip()
        if not clean_pattern:
            raise ValueError("Custom rule pattern cannot be empty.")
        stored_pat, is_enc = self._encode_rule_pattern(clean_pattern)
        hint = make_display_hint(clean_pattern)
        pat_hash = hashlib.sha256(clean_pattern.encode("utf-8")).hexdigest()
        now = utc_now_iso()
        with self._lock, self._connect() as conn:
            cur = conn.execute(
                """
                INSERT INTO custom_rules (
                    label, pattern_stored, is_encrypted, pattern_display_hint, pattern_sha256,
                    category, match_mode, sensitivity_level, redaction_style,
                    enabled, source_method, notes, created_at, updated_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    label.strip() or "Custom Rule",
                    stored_pat,
                    is_enc,
                    hint,
                    pat_hash,
                    category.strip().upper().replace(" ", "_") or "CUSTOM_SENSITIVE",
                    match_mode,
                    sensitivity_level,
                    redaction_style,
                    1 if enabled else 0,
                    source_method,
                    notes.strip(),
                    now,
                    now,
                ),
            )
            return int(cur.lastrowid)

    def update_custom_rule(
        self,
        rule_id: int,
        *,
        label: Optional[str] = None,
        pattern: Optional[str] = None,
        category: Optional[str] = None,
        match_mode: Optional[str] = None,
        sensitivity_level: Optional[str] = None,
        redaction_style: Optional[str] = None,
        enabled: Optional[bool] = None,
        notes: Optional[str] = None,
    ) -> bool:
        existing = self.get_custom_rule(rule_id)
        if not existing:
            return False

        new_label = label.strip() if label is not None else existing.label
        new_pattern = pattern.strip() if pattern is not None else existing.pattern
        if not new_pattern:
            raise ValueError("Custom rule pattern cannot be empty.")
        stored_pat, is_enc = self._encode_rule_pattern(new_pattern)
        hint = make_display_hint(new_pattern)
        pat_hash = hashlib.sha256(new_pattern.encode("utf-8")).hexdigest()

        new_cat = (
            category.strip().upper().replace(" ", "_")
            if category is not None
            else existing.category
        )
        new_mode = match_mode if match_mode is not None else existing.match_mode.value
        new_sev = (
            sensitivity_level if sensitivity_level is not None else existing.sensitivity_level.value
        )
        new_style = (
            redaction_style if redaction_style is not None else existing.redaction_style.value
        )
        new_enabled = (1 if enabled else 0) if enabled is not None else (1 if existing.enabled else 0)
        new_notes = notes.strip() if notes is not None else existing.notes
        now = utc_now_iso()

        with self._lock, self._connect() as conn:
            conn.execute(
                """
                UPDATE custom_rules
                SET label=?, pattern_stored=?, is_encrypted=?, pattern_display_hint=?,
                    pattern_sha256=?, category=?, match_mode=?, sensitivity_level=?,
                    redaction_style=?, enabled=?, notes=?, updated_at=?
                WHERE id=?
                """,
                (
                    new_label,
                    stored_pat,
                    is_enc,
                    hint,
                    pat_hash,
                    new_cat,
                    new_mode,
                    new_sev,
                    new_style,
                    new_enabled,
                    new_notes,
                    now,
                    int(rule_id),
                ),
            )
            return True

    def delete_custom_rule(self, rule_id: int) -> bool:
        with self._lock, self._connect() as conn:
            cur = conn.execute("DELETE FROM custom_rules WHERE id = ?", (int(rule_id),))
            return cur.rowcount > 0

    def _row_to_rule(self, r: sqlite3.Row) -> CustomSensitivityRule:
        pattern = self._decode_rule_pattern(r["pattern_stored"], int(r["is_encrypted"]))
        return CustomSensitivityRule(
            id=int(r["id"]),
            label=r["label"],
            pattern=pattern,
            category=r["category"],
            match_mode=MatchMode(r["match_mode"]),
            sensitivity_level=Severity(r["sensitivity_level"]),
            redaction_style=RedactionStyle(r["redaction_style"]),
            enabled=bool(r["enabled"]),
            source_method=r["source_method"],
            pattern_sha256=r["pattern_sha256"],
            created_at=r["created_at"],
            match_count=int(r["match_count"]),
            notes=r["notes"],
        )

    def get_custom_rule(self, rule_id: int) -> Optional[CustomSensitivityRule]:
        with self._lock, self._connect() as conn:
            row = conn.execute("SELECT * FROM custom_rules WHERE id = ?", (int(rule_id),)).fetchone()
            return self._row_to_rule(row) if row else None

    def list_custom_rules(self, enabled_only: bool = False) -> List[CustomSensitivityRule]:
        sql = "SELECT * FROM custom_rules"
        if enabled_only:
            sql += " WHERE enabled = 1"
        sql += " ORDER BY id DESC"
        with self._lock, self._connect() as conn:
            rows = conn.execute(sql).fetchall()
            return [self._row_to_rule(r) for r in rows]

    def list_custom_rules_display(self) -> List[Dict[str, Any]]:
        """Return custom rules with display hints (safe for UI tables)."""
        with self._lock, self._connect() as conn:
            rows = conn.execute("SELECT * FROM custom_rules ORDER BY id DESC").fetchall()
            return [dict(r) for r in rows]

    def record_rule_match(
        self, rule_id: int, workflow: str, source_ref: str, action_taken: str
    ) -> None:
        now = utc_now_iso()
        with self._lock, self._connect() as conn:
            conn.execute(
                """
                UPDATE custom_rules
                SET match_count = match_count + 1, last_matched_at = ?
                WHERE id = ?
                """,
                (now, int(rule_id)),
            )
            conn.execute(
                """
                INSERT INTO rule_match_history (rule_id, matched_at, workflow, source_ref, action_taken)
                VALUES (?, ?, ?, ?, ?)
                """,
                (int(rule_id), now, workflow, source_ref, action_taken),
            )

    def list_rule_match_history(self, rule_id: Optional[int] = None, limit: int = 100) -> List[Dict[str, Any]]:
        with self._lock, self._connect() as conn:
            if rule_id is not None:
                rows = conn.execute(
                    """
                    SELECT h.*, r.label AS rule_label, r.category AS rule_category
                    FROM rule_match_history h
                    JOIN custom_rules r ON r.id = h.rule_id
                    WHERE h.rule_id = ?
                    ORDER BY h.id DESC LIMIT ?
                    """,
                    (int(rule_id), int(limit)),
                ).fetchall()
            else:
                rows = conn.execute(
                    """
                    SELECT h.*, r.label AS rule_label, r.category AS rule_category
                    FROM rule_match_history h
                    JOIN custom_rules r ON r.id = h.rule_id
                    ORDER BY h.id DESC LIMIT ?
                    """,
                    (int(limit),),
                ).fetchall()
            return [dict(r) for r in rows]

    # -------------------------------------------------------------------------
    # File Scan Cache (deduplicating watcher events & unchanged files)
    # -------------------------------------------------------------------------
    def get_cached_file_scan(self, file_path: str, mtime_ns: int, file_size: int) -> Optional[Dict[str, Any]]:
        with self._lock, self._connect() as conn:
            row = conn.execute(
                """
                SELECT * FROM scanned_files_cache
                WHERE file_path = ? AND mtime_ns = ? AND file_size = ?
                """,
                (file_path, int(mtime_ns), int(file_size)),
            ).fetchone()
            return dict(row) if row else None

    def upsert_cached_file_scan(
        self,
        *,
        file_path: str,
        sha256_hash: str,
        mtime_ns: int,
        file_size: int,
        had_sensitive_data: bool,
        risk_score: int,
    ) -> None:
        now = utc_now_iso()
        with self._lock, self._connect() as conn:
            conn.execute(
                """
                INSERT INTO scanned_files_cache (
                    file_path, sha256_hash, mtime_ns, file_size, last_scanned_at,
                    had_sensitive_data, risk_score
                ) VALUES (?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(file_path) DO UPDATE SET
                    sha256_hash=excluded.sha256_hash,
                    mtime_ns=excluded.mtime_ns,
                    file_size=excluded.file_size,
                    last_scanned_at=excluded.last_scanned_at,
                    had_sensitive_data=excluded.had_sensitive_data,
                    risk_score=excluded.risk_score
                """,
                (
                    file_path,
                    sha256_hash,
                    int(mtime_ns),
                    int(file_size),
                    now,
                    1 if had_sensitive_data else 0,
                    int(risk_score),
                ),
            )

    # -------------------------------------------------------------------------
    # Live Dashboard Statistics (100% real SQL queries — 0 when no scans yet)
    # -------------------------------------------------------------------------
    def get_dashboard_metrics(self) -> Dict[str, Any]:
        with self._lock, self._connect() as conn:
            files_scanned = conn.execute(
                "SELECT COUNT(*) AS c FROM audit_logs WHERE event_type IN ('FILE_SCANNED', 'FILE_QUARANTINED')"
            ).fetchone()["c"]
            active_quarantined = conn.execute(
                "SELECT COUNT(*) AS c FROM quarantine_items WHERE status = 'QUARANTINED'"
            ).fetchone()["c"]
            total_quarantined = conn.execute(
                "SELECT COUNT(*) AS c FROM quarantine_items"
            ).fetchone()["c"]
            sensitive_items_detected = conn.execute(
                "SELECT COALESCE(SUM(detection_count), 0) AS c FROM audit_logs"
            ).fetchone()["c"]
            uploads_protected = conn.execute(
                "SELECT COUNT(*) AS c FROM audit_logs WHERE workflow = 'browser_upload' AND action_taken IN ('UPLOAD_REDACTED', 'UPLOAD_CANCELLED', 'UPLOAD_BLOCKED')"
            ).fetchone()["c"]
            clipboard_warnings = conn.execute(
                "SELECT COUNT(*) AS c FROM audit_logs WHERE workflow IN ('clipboard', 'browser_paste') AND detection_count > 0"
            ).fetchone()["c"]
            agent_payloads_sanitized = conn.execute(
                "SELECT COUNT(*) AS c FROM audit_logs WHERE workflow = 'browser_agent' AND redaction_applied = 1"
            ).fetchone()["c"]
            custom_rules_count = conn.execute(
                "SELECT COUNT(*) AS c FROM custom_rules WHERE enabled = 1"
            ).fetchone()["c"]
            total_rules_count = conn.execute(
                "SELECT COUNT(*) AS c FROM custom_rules"
            ).fetchone()["c"]

            # Breakdown by workflow for chart
            wf_rows = conn.execute(
                "SELECT workflow, COUNT(*) AS cnt FROM audit_logs GROUP BY workflow ORDER BY cnt DESC"
            ).fetchall()
            workflow_breakdown = {r["workflow"]: int(r["cnt"]) for r in wf_rows}

            # Severity breakdown
            sev_rows = conn.execute(
                "SELECT severity, COUNT(*) AS cnt FROM audit_logs WHERE severity != 'NONE' GROUP BY severity"
            ).fetchall()
            severity_breakdown = {r["severity"]: int(r["cnt"]) for r in sev_rows}

            return {
                "files_scanned": int(files_scanned),
                "active_quarantined": int(active_quarantined),
                "total_quarantined": int(total_quarantined),
                "sensitive_items_detected": int(sensitive_items_detected),
                "uploads_protected": int(uploads_protected),
                "clipboard_warnings": int(clipboard_warnings),
                "agent_payloads_sanitized": int(agent_payloads_sanitized),
                "custom_rules_enabled": int(custom_rules_count),
                "custom_rules_total": int(total_rules_count),
                "workflow_breakdown": workflow_breakdown,
                "severity_breakdown": severity_breakdown,
            }
