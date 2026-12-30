"""SQLite WAL persistence layer for ClauseFork runs, events, and rate limits.

Fixes BUG-11: uses canonical_json(ensure_ascii=False) identically to hash_chain.py
and browser chain_verifier.js, enables foreign_keys + busy_timeout, and supports
atomic event-append + run-save transactions.
"""

from __future__ import annotations

import json
import sqlite3
import threading
from datetime import datetime, timezone
from pathlib import Path

from backend.models import AuditEvent, AuditRun
from backend.security.hash_chain import canonical_json


class RunDatabase:
    """Thread-safe single-writer SQLite WAL store on persistent Sprite disk."""

    def __init__(self, db_path: Path) -> None:
        self.db_path = db_path
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.Lock()
        self._init_schema()

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(str(self.db_path), timeout=15.0)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA journal_mode=WAL;")
        conn.execute("PRAGMA synchronous=NORMAL;")
        conn.execute("PRAGMA foreign_keys=ON;")
        conn.execute("PRAGMA busy_timeout=5000;")
        return conn

    def _init_schema(self) -> None:
        with self._lock, self._connect() as conn:
            conn.executescript(
                """
                CREATE TABLE IF NOT EXISTS audit_runs (
                    run_id TEXT PRIMARY KEY,
                    mode TEXT NOT NULL,
                    status TEXT NOT NULL,
                    scenario_hash TEXT NOT NULL,
                    created_at_utc TEXT NOT NULL,
                    completed_at_utc TEXT,
                    chain_head_hash TEXT NOT NULL,
                    stable_digest TEXT NOT NULL,
                    payload_json TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS audit_events (
                    run_id TEXT NOT NULL,
                    seq INTEGER NOT NULL,
                    timestamp_utc TEXT NOT NULL,
                    state TEXT NOT NULL,
                    event_type TEXT NOT NULL,
                    actor TEXT NOT NULL,
                    payload_json TEXT NOT NULL,
                    payload_sha256 TEXT NOT NULL,
                    prev_hash TEXT NOT NULL,
                    event_hash TEXT NOT NULL,
                    PRIMARY KEY (run_id, seq),
                    FOREIGN KEY (run_id) REFERENCES audit_runs(run_id) ON DELETE CASCADE
                );

                CREATE INDEX IF NOT EXISTS idx_audit_runs_created
                    ON audit_runs(created_at_utc DESC);

                CREATE TABLE IF NOT EXISTS live_run_log (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    day_utc TEXT NOT NULL,
                    started_at_epoch REAL NOT NULL,
                    run_id TEXT NOT NULL
                );

                CREATE INDEX IF NOT EXISTS idx_live_run_day
                    ON live_run_log(day_utc);

                CREATE TABLE IF NOT EXISTS budget_state (
                    id INTEGER PRIMARY KEY CHECK (id = 1),
                    payload_json TEXT NOT NULL
                );
                """
            )

    @staticmethod
    def _upsert_run_cur(conn: sqlite3.Connection, run: AuditRun) -> None:
        payload = run.model_dump_json()
        conn.execute(
            """
            INSERT INTO audit_runs (
                run_id, mode, status, scenario_hash, created_at_utc,
                completed_at_utc, chain_head_hash, stable_digest, payload_json
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
            ON CONFLICT(run_id) DO UPDATE SET
                status=excluded.status,
                scenario_hash=excluded.scenario_hash,
                completed_at_utc=excluded.completed_at_utc,
                chain_head_hash=excluded.chain_head_hash,
                stable_digest=excluded.stable_digest,
                payload_json=excluded.payload_json
            """,
            (
                run.run_id,
                run.mode,
                run.status.value,
                run.scenario_hash,
                run.created_at_utc,
                run.completed_at_utc,
                run.chain_head_hash,
                run.stable_digest,
                payload,
            ),
        )

    def save_run(self, run: AuditRun) -> None:
        with self._lock, self._connect() as conn:
            self._upsert_run_cur(conn, run)

    def append_event(self, event: AuditEvent) -> None:
        with self._lock, self._connect() as conn:
            conn.execute(
                """
                INSERT INTO audit_events (
                    run_id, seq, timestamp_utc, state, event_type, actor,
                    payload_json, payload_sha256, prev_hash, event_hash
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    event.run_id,
                    event.seq,
                    event.timestamp_utc,
                    event.state,
                    event.event_type,
                    event.actor,
                    canonical_json(event.payload),
                    event.payload_sha256,
                    event.prev_hash,
                    event.event_hash,
                ),
            )

    def append_event_and_save_run(self, event: AuditEvent, run: AuditRun) -> None:
        """Atomically persist both the run snapshot and the new hash-chain event."""
        with self._lock, self._connect() as conn:
            self._upsert_run_cur(conn, run)
            conn.execute(
                """
                INSERT INTO audit_events (
                    run_id, seq, timestamp_utc, state, event_type, actor,
                    payload_json, payload_sha256, prev_hash, event_hash
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    event.run_id,
                    event.seq,
                    event.timestamp_utc,
                    event.state,
                    event.event_type,
                    event.actor,
                    canonical_json(event.payload),
                    event.payload_sha256,
                    event.prev_hash,
                    event.event_hash,
                ),
            )

    def get_run(self, run_id: str) -> AuditRun | None:
        with self._lock, self._connect() as conn:
            row = conn.execute(
                "SELECT payload_json FROM audit_runs WHERE run_id = ?", (run_id,)
            ).fetchone()
        if not row:
            return None
        return AuditRun.model_validate_json(row["payload_json"])

    def list_runs(self, limit: int = 15) -> list[dict[str, object]]:
        with self._lock, self._connect() as conn:
            rows = conn.execute(
                """
                SELECT run_id, mode, status, created_at_utc, completed_at_utc,
                       chain_head_hash, stable_digest
                FROM audit_runs
                ORDER BY created_at_utc DESC
                LIMIT ?
                """,
                (limit,),
            ).fetchall()
        return [dict(r) for r in rows]

    def get_events(self, run_id: str, after_seq: int = 0) -> list[AuditEvent]:
        with self._lock, self._connect() as conn:
            rows = conn.execute(
                """
                SELECT run_id, seq, timestamp_utc, state, event_type, actor,
                       payload_json, payload_sha256, prev_hash, event_hash
                FROM audit_events
                WHERE run_id = ? AND seq > ?
                ORDER BY seq ASC
                """,
                (run_id, after_seq),
            ).fetchall()
        return [
            AuditEvent(
                run_id=r["run_id"],
                seq=r["seq"],
                timestamp_utc=r["timestamp_utc"],
                state=r["state"],
                event_type=r["event_type"],
                actor=r["actor"],
                payload=json.loads(r["payload_json"]),
                payload_sha256=r["payload_sha256"],
                prev_hash=r["prev_hash"],
                event_hash=r["event_hash"],
            )
            for r in rows
        ]

    def record_live_run_start(self, run_id: str, now_epoch: float) -> None:
        day_utc = datetime.fromtimestamp(now_epoch, tz=timezone.utc).strftime("%Y-%m-%d")
        with self._lock, self._connect() as conn:
            conn.execute(
                "INSERT INTO live_run_log (day_utc, started_at_epoch, run_id) VALUES (?, ?, ?)",
                (day_utc, now_epoch, run_id),
            )

    def check_live_rate_limit(
        self, now_epoch: float, max_per_day: int, cooldown_sec: int
    ) -> tuple[bool, int]:
        """Return (allowed, retry_after_sec)."""
        day_utc = datetime.fromtimestamp(now_epoch, tz=timezone.utc).strftime("%Y-%m-%d")
        with self._lock, self._connect() as conn:
            day_count = conn.execute(
                "SELECT COUNT(*) AS c FROM live_run_log WHERE day_utc = ?", (day_utc,)
            ).fetchone()["c"]
            if day_count >= max_per_day:
                return False, 3600
            last_row = conn.execute(
                "SELECT started_at_epoch FROM live_run_log ORDER BY id DESC LIMIT 1"
            ).fetchone()
            if last_row:
                elapsed = now_epoch - float(last_row["started_at_epoch"])
                if elapsed < cooldown_sec:
                    return False, max(1, int(cooldown_sec - elapsed))
        return True, 0

    def load_budget_json(self) -> str | None:
        with self._lock, self._connect() as conn:
            row = conn.execute(
                "SELECT payload_json FROM budget_state WHERE id = 1"
            ).fetchone()
        return row["payload_json"] if row else None

    def save_budget_json(self, payload_json: str) -> None:
        with self._lock, self._connect() as conn:
            conn.execute(
                """
                INSERT INTO budget_state (id, payload_json) VALUES (1, ?)
                ON CONFLICT(id) DO UPDATE SET payload_json=excluded.payload_json
                """,
                (payload_json,),
            )