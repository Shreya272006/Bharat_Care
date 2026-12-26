"""Isolated SQLite store for the Independent Security Monitor."""

from datetime import datetime, timezone
import json
import sqlite3
from typing import Any, Dict, List, Optional


class MonitorStore:
    """Separate SQLite database that never trusts the department database."""

    def __init__(self, db_path: str = "monitor_isolated.db") -> None:
        self.db_path = db_path
        self._init_db()

    def _conn(self) -> sqlite3.Connection:
        conn = sqlite3.connect(self.db_path)
        conn.row_factory = sqlite3.Row
        return conn

    def _init_db(self) -> None:
        with self._conn() as conn:
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS monitor_checkpoints (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    log_id TEXT NOT NULL,
                    tree_size INTEGER NOT NULL,
                    root_hash_hex TEXT NOT NULL,
                    operator_signature_hex TEXT NOT NULL,
                    pinned_at TEXT NOT NULL
                )
                """
            )
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS monitor_audit_runs (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    status TEXT NOT NULL,
                    tree_size INTEGER NOT NULL,
                    findings_json TEXT NOT NULL,
                    checked_at TEXT NOT NULL
                )
                """
            )

    def get_latest_checkpoint(self) -> Optional[Dict[str, Any]]:
        with self._conn() as conn:
            row = conn.execute(
                "SELECT * FROM monitor_checkpoints ORDER BY id DESC LIMIT 1"
            ).fetchone()
            return dict(row) if row else None

    def pin_checkpoint(
        self, log_id: str, tree_size: int, root_hash_hex: str, operator_signature_hex: str
    ) -> None:
        with self._conn() as conn:
            conn.execute(
                """
                INSERT INTO monitor_checkpoints (log_id, tree_size, root_hash_hex, operator_signature_hex, pinned_at)
                VALUES (?, ?, ?, ?, ?)
                """,
                (
                    log_id,
                    tree_size,
                    root_hash_hex,
                    operator_signature_hex,
                    datetime.now(timezone.utc).isoformat(),
                ),
            )

    def record_audit_run(self, status: str, tree_size: int, findings: List[Dict[str, Any]]) -> None:
        with self._conn() as conn:
            conn.execute(
                """
                INSERT INTO monitor_audit_runs (status, tree_size, findings_json, checked_at)
                VALUES (?, ?, ?, ?)
                """,
                (
                    status,
                    tree_size,
                    json.dumps(findings),
                    datetime.now(timezone.utc).isoformat(),
                ),
            )

    def get_latest_audit_run(self) -> Optional[Dict[str, Any]]:
        with self._conn() as conn:
            row = conn.execute(
                "SELECT * FROM monitor_audit_runs ORDER BY id DESC LIMIT 1"
            ).fetchone()
            if not row:
                return None
            d = dict(row)
            d["findings"] = json.loads(d.pop("findings_json"))
            return d
