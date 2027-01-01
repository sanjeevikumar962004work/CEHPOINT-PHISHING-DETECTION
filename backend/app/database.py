"""SQLite persistence layer for scan verdict history, allowlists, and blocklists."""

from __future__ import annotations

import json
import logging
import sqlite3
import threading
import time
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Literal

logger = logging.getLogger(__name__)

ListKind = Literal["allowlist", "blocklist"]
MatchType = Literal["domain", "url"]
_VALID_WAL_MODES = frozenset({"PASSIVE", "FULL", "RESTART", "TRUNCATE"})


def _utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


class DetectionDatabase:
    """Thread-safe SQLite repository for verdicts, allowlists, and blocklists."""

    def __init__(
        self,
        db_path: Path | str,
        *,
        clock: Callable[[], float] | None = None,
    ) -> None:
        self.db_path = str(db_path)
        self._clock: Callable[[], float] = clock or time.time
        if self.db_path != ":memory:":
            Path(self.db_path).parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.RLock()
        self._closed = False
        self._conn = sqlite3.connect(self.db_path, check_same_thread=False, timeout=5.0)
        self._conn.row_factory = sqlite3.Row
        self._initialize()

    def _initialize(self) -> None:
        with self._lock:
            if self.db_path != ":memory:":
                self._conn.execute("PRAGMA journal_mode=WAL;")
            self._conn.execute("PRAGMA foreign_keys=ON;")
            self._conn.executescript(
                """
                CREATE TABLE IF NOT EXISTS scan_history (
                    scan_id TEXT PRIMARY KEY,
                    submitted_url TEXT NOT NULL,
                    normalized_url TEXT NOT NULL,
                    group_domain TEXT NOT NULL,
                    verdict TEXT NOT NULL,
                    recommended_action TEXT NOT NULL,
                    decision_source TEXT NOT NULL,
                    is_verified_threat_intel INTEGER NOT NULL,
                    ml_risk_score REAL,
                    model_id TEXT,
                    model_sha256 TEXT,
                    reputation_status TEXT NOT NULL,
                    reputation_provider TEXT,
                    client_source TEXT NOT NULL,
                    thresholds_json TEXT NOT NULL,
                    evidence_json TEXT NOT NULL,
                    safety_disclaimer TEXT NOT NULL,
                    created_at TEXT NOT NULL
                );

                CREATE INDEX IF NOT EXISTS idx_scan_history_created_at
                    ON scan_history (created_at DESC);
                CREATE INDEX IF NOT EXISTS idx_scan_history_verdict
                    ON scan_history (verdict);
                CREATE INDEX IF NOT EXISTS idx_scan_history_decision_source
                    ON scan_history (decision_source);

                CREATE TABLE IF NOT EXISTS list_entries (
                    entry_id TEXT PRIMARY KEY,
                    list_kind TEXT NOT NULL CHECK (list_kind IN ('allowlist', 'blocklist')),
                    match_type TEXT NOT NULL CHECK (match_type IN ('domain', 'url')),
                    entry_value TEXT NOT NULL,
                    reason TEXT NOT NULL,
                    added_by TEXT NOT NULL,
                    created_at TEXT NOT NULL,
                    UNIQUE (list_kind, match_type, entry_value)
                );

                CREATE INDEX IF NOT EXISTS idx_list_entries_lookup
                    ON list_entries (list_kind, match_type, entry_value);

                CREATE TABLE IF NOT EXISTS scan_cache (
                    cache_key TEXT PRIMARY KEY,
                    normalized_url TEXT NOT NULL,
                    hostname TEXT NOT NULL,
                    group_domain TEXT NOT NULL,
                    payload_json TEXT NOT NULL,
                    cached_at REAL NOT NULL,
                    expires_at REAL NOT NULL
                );

                CREATE INDEX IF NOT EXISTS idx_scan_cache_url
                    ON scan_cache (normalized_url);
                CREATE INDEX IF NOT EXISTS idx_scan_cache_domain
                    ON scan_cache (group_domain);
                CREATE INDEX IF NOT EXISTS idx_scan_cache_hostname
                    ON scan_cache (hostname);
                CREATE INDEX IF NOT EXISTS idx_scan_cache_expires_at
                    ON scan_cache (expires_at);

                CREATE TABLE IF NOT EXISTS feedback_reports (
                    feedback_id TEXT PRIMARY KEY,
                    scan_id TEXT,
                    submitted_url TEXT NOT NULL,
                    normalized_url TEXT NOT NULL,
                    group_domain TEXT NOT NULL,
                    reason TEXT NOT NULL,
                    description TEXT,
                    client_source TEXT NOT NULL,
                    status TEXT NOT NULL DEFAULT 'pending'
                        CHECK (status IN ('pending', 'reviewed', 'confirmed_false_positive', 'dismissed')),
                    admin_notes TEXT,
                    created_at TEXT NOT NULL,
                    updated_at TEXT NOT NULL,
                    FOREIGN KEY (scan_id) REFERENCES scan_history (scan_id) ON DELETE SET NULL
                );

                CREATE INDEX IF NOT EXISTS idx_feedback_status
                    ON feedback_reports (status);
                CREATE INDEX IF NOT EXISTS idx_feedback_created_at
                    ON feedback_reports (created_at DESC);
                """
            )
            # Safe additive column migrations for pre-existing SQLite DB files.
            existing_cols = {
                row["name"]
                for row in self._conn.execute("PRAGMA table_info(scan_history);").fetchall()
            }
            if "cached" not in existing_cols:
                self._conn.execute(
                    "ALTER TABLE scan_history ADD COLUMN cached INTEGER NOT NULL DEFAULT 0;"
                )
            if "explanation_summary" not in existing_cols:
                self._conn.execute(
                    "ALTER TABLE scan_history ADD COLUMN explanation_summary TEXT;"
                )
            if "ml_explanation_json" not in existing_cols:
                self._conn.execute(
                    "ALTER TABLE scan_history ADD COLUMN ml_explanation_json TEXT;"
                )
            self._purge_expired_cache_unlocked(self._clock())
            self._conn.commit()

    def checkpoint_wal(self, mode: str = "TRUNCATE") -> tuple[int, int, int] | None:
        """Run a SQLite WAL checkpoint for file-backed databases."""
        normalized_mode = mode.strip().upper()
        if normalized_mode not in _VALID_WAL_MODES:
            raise ValueError(f"Unsupported WAL checkpoint mode: {mode!r}")
        if self.db_path == ":memory:":
            return None
        with self._lock:
            if self._closed:
                return None
            try:
                row = self._conn.execute(
                    f"PRAGMA wal_checkpoint({normalized_mode});"
                ).fetchone()
                if row is None:
                    return None
                return (int(row[0]), int(row[1]), int(row[2]))
            except sqlite3.OperationalError as exc:
                logger.warning("SQLite WAL checkpoint (%s) skipped: %s", normalized_mode, exc)
                return None

    def close(self) -> None:
        """Safely checkpoint WAL (when file-backed) and close the SQLite connection."""
        with self._lock:
            if self._closed:
                return
            if self.db_path != ":memory:":
                self.checkpoint_wal("TRUNCATE")
            self._closed = True
            self._conn.close()

    def add_list_entry(
        self,
        list_kind: ListKind,
        match_type: MatchType,
        entry_value: str,
        reason: str,
        added_by: str = "admin",
    ) -> dict[str, Any]:
        """Insert or update an allowlist/blocklist entry and return the stored row."""
        entry_id = str(uuid.uuid4())
        created_at = _utc_now_iso()
        with self._lock:
            existing = self._conn.execute(
                """
                SELECT * FROM list_entries
                WHERE list_kind = ? AND match_type = ? AND entry_value = ?
                """,
                (list_kind, match_type, entry_value),
            ).fetchone()
            if existing is not None:
                self._conn.execute(
                    """
                    UPDATE list_entries
                    SET reason = ?, added_by = ?, created_at = ?
                    WHERE entry_id = ?
                    """,
                    (reason, added_by, created_at, existing["entry_id"]),
                )
                row = self._conn.execute(
                    "SELECT * FROM list_entries WHERE entry_id = ?",
                    (existing["entry_id"],),
                ).fetchone()
            else:
                self._conn.execute(
                    """
                    INSERT INTO list_entries (
                        entry_id, list_kind, match_type, entry_value,
                        reason, added_by, created_at
                    ) VALUES (?, ?, ?, ?, ?, ?, ?)
                    """,
                    (entry_id, list_kind, match_type, entry_value, reason, added_by, created_at),
                )
                row = self._conn.execute(
                    "SELECT * FROM list_entries WHERE entry_id = ?",
                    (entry_id,),
                ).fetchone()
            self._invalidate_cache_for_entry_unlocked(match_type, entry_value)
            self._conn.commit()
        assert row is not None
        return dict(row)

    def remove_list_entry(
        self,
        list_kind: ListKind,
        entry_id: str,
    ) -> bool:
        """Delete a list entry by ID and invalidate matching cached scan results."""
        with self._lock:
            existing = self._conn.execute(
                "SELECT match_type, entry_value FROM list_entries WHERE list_kind = ? AND entry_id = ?",
                (list_kind, entry_id),
            ).fetchone()
            if existing is None:
                return False
            self._conn.execute(
                "DELETE FROM list_entries WHERE list_kind = ? AND entry_id = ?",
                (list_kind, entry_id),
            )
            self._invalidate_cache_for_entry_unlocked(
                existing["match_type"], existing["entry_value"]
            )
            self._conn.commit()
            return True

    def _invalidate_cache_for_entry_unlocked(
        self,
        match_type: MatchType,
        entry_value: str,
    ) -> int:
        if match_type == "url":
            cur = self._conn.execute(
                "DELETE FROM scan_cache WHERE normalized_url = ?",
                (entry_value,),
            )
            return int(cur.rowcount)
        cur = self._conn.execute(
            "DELETE FROM scan_cache WHERE group_domain = ? OR hostname = ?",
            (entry_value, entry_value),
        )
        return int(cur.rowcount)

    def _purge_expired_cache_unlocked(self, now: float) -> int:
        cur = self._conn.execute(
            "DELETE FROM scan_cache WHERE expires_at <= ?",
            (now,),
        )
        return int(cur.rowcount)

    def purge_expired_cache(self, now: float | None = None) -> int:
        """Delete all expired rows from ``scan_cache`` and return removed row count."""
        current = self._clock() if now is None else now
        with self._lock:
            removed = self._purge_expired_cache_unlocked(current)
            if removed > 0:
                self._conn.commit()
            return removed

    def get_cached_verdict(self, cache_key: str) -> tuple[dict[str, Any], float] | None:
        """Return ``(cached_payload, age_seconds)`` if present and unexpired."""
        now = self._clock()
        with self._lock:
            row = self._conn.execute(
                "SELECT payload_json, cached_at, expires_at FROM scan_cache WHERE cache_key = ?",
                (cache_key,),
            ).fetchone()
            if row is None:
                return None
            if float(row["expires_at"]) <= now:
                self._conn.execute(
                    "DELETE FROM scan_cache WHERE cache_key = ?",
                    (cache_key,),
                )
                self._conn.commit()
                return None
            payload = json.loads(row["payload_json"])
            age_seconds = max(0.0, now - float(row["cached_at"]))
            return payload, age_seconds

    def put_cached_verdict(
        self,
        cache_key: str,
        *,
        normalized_url: str,
        hostname: str,
        group_domain: str,
        payload: dict[str, Any],
        ttl_seconds: float,
        max_entries: int,
    ) -> None:
        """Store a cacheable scan payload with TTL expiry and bounded eviction."""
        if ttl_seconds <= 0.0 or max_entries <= 0:
            return
        now = self._clock()
        expires_at = now + ttl_seconds
        serialized = json.dumps(payload)
        with self._lock:
            self._purge_expired_cache_unlocked(now)
            self._conn.execute(
                """
                INSERT INTO scan_cache (
                    cache_key, normalized_url, hostname, group_domain,
                    payload_json, cached_at, expires_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(cache_key) DO UPDATE SET
                    normalized_url = excluded.normalized_url,
                    hostname = excluded.hostname,
                    group_domain = excluded.group_domain,
                    payload_json = excluded.payload_json,
                    cached_at = excluded.cached_at,
                    expires_at = excluded.expires_at
                """,
                (
                    cache_key,
                    normalized_url,
                    hostname,
                    group_domain,
                    serialized,
                    now,
                    expires_at,
                ),
            )
            count = int(
                self._conn.execute("SELECT COUNT(*) FROM scan_cache").fetchone()[0]
            )
            if count > max_entries:
                overflow = count - max_entries
                self._conn.execute(
                    """
                    DELETE FROM scan_cache
                    WHERE cache_key IN (
                        SELECT cache_key FROM scan_cache
                        ORDER BY cached_at ASC
                        LIMIT ?
                    )
                    """,
                    (overflow,),
                )
            self._conn.commit()

    def list_entries(self, list_kind: ListKind) -> list[dict[str, Any]]:
        """Return all entries for ``list_kind`` ordered newest first."""
        with self._lock:
            rows = self._conn.execute(
                """
                SELECT * FROM list_entries
                WHERE list_kind = ?
                ORDER BY created_at DESC, entry_value ASC
                """,
                (list_kind,),
            ).fetchall()
        return [dict(r) for r in rows]

    def find_matching_entry(
        self,
        list_kind: ListKind,
        normalized_url: str,
        group_domain: str,
        hostname: str,
    ) -> dict[str, Any] | None:
        """Look up an exact URL or domain match in ``list_kind`` (URL match prioritized)."""
        domain_candidates = tuple(
            dict.fromkeys(cand for cand in (hostname, group_domain) if cand)
        )
        with self._lock:
            url_row = self._conn.execute(
                """
                SELECT * FROM list_entries
                WHERE list_kind = ? AND match_type = 'url' AND entry_value = ?
                LIMIT 1
                """,
                (list_kind, normalized_url),
            ).fetchone()
            if url_row is not None:
                return dict(url_row)

            if domain_candidates:
                placeholders = ",".join("?" for _ in domain_candidates)
                dom_row = self._conn.execute(
                    f"""
                    SELECT * FROM list_entries
                    WHERE list_kind = ? AND match_type = 'domain'
                      AND entry_value IN ({placeholders})
                    LIMIT 1
                    """,
                    (list_kind, *domain_candidates),
                ).fetchone()
                if dom_row is not None:
                    return dict(dom_row)
        return None

    def record_scan(self, record: dict[str, Any]) -> None:
        """Persist a completed scan verdict record."""
        with self._lock:
            self._conn.execute(
                """
                INSERT INTO scan_history (
                    scan_id, submitted_url, normalized_url, group_domain,
                    verdict, recommended_action, decision_source,
                    is_verified_threat_intel, ml_risk_score, model_id, model_sha256,
                    reputation_status, reputation_provider, client_source,
                    thresholds_json, evidence_json, safety_disclaimer, created_at,
                    cached, explanation_summary, ml_explanation_json
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    record["scan_id"],
                    record["submitted_url"],
                    record["normalized_url"],
                    record["group_domain"],
                    record["verdict"],
                    record["recommended_action"],
                    record["decision_source"],
                    1 if record["is_verified_threat_intel"] else 0,
                    record["ml_risk_score"],
                    record["model_id"],
                    record["model_sha256"],
                    record["reputation_status"],
                    record["reputation_provider"],
                    record["client_source"],
                    json.dumps(record["thresholds"]),
                    json.dumps(record["evidence"]),
                    record["safety_disclaimer"],
                    record["created_at"],
                    1 if record.get("cached") else 0,
                    record.get("explanation_summary"),
                    (
                        json.dumps(record["ml_explanation"])
                        if record.get("ml_explanation") is not None
                        else None
                    ),
                ),
            )
            self._conn.commit()

    def get_scan_history(
        self,
        *,
        limit: int = 50,
        offset: int = 0,
        verdict: str | None = None,
        decision_source: str | None = None,
    ) -> tuple[list[dict[str, Any]], int]:
        """Return paginated scan history items plus total matching row count."""
        clauses: list[str] = []
        params: list[Any] = []
        if verdict:
            clauses.append("verdict = ?")
            params.append(verdict)
        if decision_source:
            clauses.append("decision_source = ?")
            params.append(decision_source)

        where_sql = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        with self._lock:
            total = int(
                self._conn.execute(
                    f"SELECT COUNT(*) FROM scan_history {where_sql}",
                    tuple(params),
                ).fetchone()[0]
            )
            rows = self._conn.execute(
                f"""
                SELECT * FROM scan_history
                {where_sql}
                ORDER BY created_at DESC, rowid DESC
                LIMIT ? OFFSET ?
                """,
                (*params, limit, offset),
            ).fetchall()

        items: list[dict[str, Any]] = []
        for row in rows:
            items.append(self._deserialize_scan_row(row))
        return items, total

    @staticmethod
    def _deserialize_scan_row(row: sqlite3.Row) -> dict[str, Any]:
        item = dict(row)
        item["is_verified_threat_intel"] = bool(item["is_verified_threat_intel"])
        item["cached"] = bool(item.get("cached", 0))
        item["thresholds"] = json.loads(item.pop("thresholds_json"))
        item["evidence"] = json.loads(item.pop("evidence_json"))
        raw_ml_exp = item.pop("ml_explanation_json", None)
        item["ml_explanation"] = json.loads(raw_ml_exp) if raw_ml_exp else None
        return item

    def get_scan_by_id(self, scan_id: str) -> dict[str, Any] | None:
        """Return a single stored scan history record by ``scan_id``, or ``None``."""
        with self._lock:
            row = self._conn.execute(
                "SELECT * FROM scan_history WHERE scan_id = ?",
                (scan_id,),
            ).fetchone()
        if row is None:
            return None
        return self._deserialize_scan_row(row)

    def create_feedback_report(
        self,
        *,
        submitted_url: str,
        normalized_url: str,
        group_domain: str,
        reason: str,
        client_source: str,
        scan_id: str | None = None,
        description: str | None = None,
    ) -> dict[str, Any]:
        """Store a user/extension false-positive feedback report without altering allowlists."""
        feedback_id = str(uuid.uuid4())
        now = _utc_now_iso()
        with self._lock:
            if scan_id is not None:
                found = self._conn.execute(
                    "SELECT 1 FROM scan_history WHERE scan_id = ?",
                    (scan_id,),
                ).fetchone()
                if found is None:
                    raise LookupError(f"Referenced scan_id {scan_id!r} not found.")
            self._conn.execute(
                """
                INSERT INTO feedback_reports (
                    feedback_id, scan_id, submitted_url, normalized_url,
                    group_domain, reason, description, client_source,
                    status, admin_notes, created_at, updated_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, 'pending', NULL, ?, ?)
                """,
                (
                    feedback_id,
                    scan_id,
                    submitted_url,
                    normalized_url,
                    group_domain,
                    reason,
                    description,
                    client_source,
                    now,
                    now,
                ),
            )
            self._conn.commit()
            row = self._conn.execute(
                "SELECT * FROM feedback_reports WHERE feedback_id = ?",
                (feedback_id,),
            ).fetchone()
        assert row is not None
        return dict(row)

    def get_feedback_reports(
        self,
        *,
        limit: int = 50,
        offset: int = 0,
        status: str | None = None,
    ) -> tuple[list[dict[str, Any]], int]:
        """Return paginated feedback reports with optional status filter."""
        clauses: list[str] = []
        params: list[Any] = []
        if status:
            clauses.append("status = ?")
            params.append(status)
        where_sql = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        with self._lock:
            total = int(
                self._conn.execute(
                    f"SELECT COUNT(*) FROM feedback_reports {where_sql}",
                    tuple(params),
                ).fetchone()[0]
            )
            rows = self._conn.execute(
                f"""
                SELECT * FROM feedback_reports
                {where_sql}
                ORDER BY created_at DESC, rowid DESC
                LIMIT ? OFFSET ?
                """,
                (*params, limit, offset),
            ).fetchall()
        return [dict(r) for r in rows], total

    def update_feedback_status(
        self,
        feedback_id: str,
        *,
        status: str,
        admin_notes: str | None = None,
    ) -> dict[str, Any] | None:
        """Update status/notes on an existing feedback report. Never modifies allowlists."""
        updated_at = _utc_now_iso()
        with self._lock:
            existing = self._conn.execute(
                "SELECT * FROM feedback_reports WHERE feedback_id = ?",
                (feedback_id,),
            ).fetchone()
            if existing is None:
                return None
            new_notes = admin_notes if admin_notes is not None else existing["admin_notes"]
            self._conn.execute(
                """
                UPDATE feedback_reports
                SET status = ?, admin_notes = ?, updated_at = ?
                WHERE feedback_id = ?
                """,
                (status, new_notes, updated_at, feedback_id),
            )
            self._conn.commit()
            row = self._conn.execute(
                "SELECT * FROM feedback_reports WHERE feedback_id = ?",
                (feedback_id,),
            ).fetchone()
        assert row is not None
        return dict(row)

    def get_dashboard_stats(self, *, recent_limit: int = 10) -> dict[str, Any]:
        """Compute genuine aggregate statistics strictly from SQLite tables."""
        with self._lock:
            total_scans = int(
                self._conn.execute("SELECT COUNT(*) FROM scan_history").fetchone()[0]
            )
            by_verdict = {
                row["verdict"]: int(row["cnt"])
                for row in self._conn.execute(
                    "SELECT verdict, COUNT(*) AS cnt FROM scan_history GROUP BY verdict"
                ).fetchall()
            }
            by_decision_source = {
                row["decision_source"]: int(row["cnt"])
                for row in self._conn.execute(
                    "SELECT decision_source, COUNT(*) AS cnt FROM scan_history GROUP BY decision_source"
                ).fetchall()
            }
            by_client_source = {
                row["client_source"]: int(row["cnt"])
                for row in self._conn.execute(
                    "SELECT client_source, COUNT(*) AS cnt FROM scan_history GROUP BY client_source"
                ).fetchall()
            }
            cache_row = self._conn.execute(
                """
                SELECT
                    SUM(CASE WHEN cached = 1 THEN 1 ELSE 0 END) AS hits,
                    SUM(CASE WHEN cached = 0 THEN 1 ELSE 0 END) AS misses
                FROM scan_history
                """
            ).fetchone()
            cache_hits = int(cache_row["hits"] or 0)
            cache_misses = int(cache_row["misses"] or 0)

            feedback_by_status = {
                row["status"]: int(row["cnt"])
                for row in self._conn.execute(
                    "SELECT status, COUNT(*) AS cnt FROM feedback_reports GROUP BY status"
                ).fetchall()
            }
            feedback_total = sum(feedback_by_status.values())
            pending_feedback = feedback_by_status.get("pending", 0)

            recent_rows = self._conn.execute(
                """
                SELECT scan_id, normalized_url, group_domain, verdict,
                       decision_source, client_source, cached, created_at
                FROM scan_history
                ORDER BY created_at DESC, rowid DESC
                LIMIT ?
                """,
                (recent_limit,),
            ).fetchall()

        recent_activity = [
            {
                "scan_id": row["scan_id"],
                "normalized_url": row["normalized_url"],
                "group_domain": row["group_domain"],
                "verdict": row["verdict"],
                "decision_source": row["decision_source"],
                "client_source": row["client_source"],
                "cached": bool(row["cached"]),
                "created_at": row["created_at"],
            }
            for row in recent_rows
        ]
        hit_rate = round(cache_hits / total_scans, 4) if total_scans > 0 else None

        return {
            "total_scans": total_scans,
            "by_verdict": by_verdict,
            "by_decision_source": by_decision_source,
            "by_client_source": by_client_source,
            "cache_stats": {
                "hits": cache_hits,
                "misses": cache_misses,
                "hit_rate": hit_rate,
            },
            "feedback": {
                "total": feedback_total,
                "pending": pending_feedback,
                "by_status": feedback_by_status,
            },
            "recent_activity": recent_activity,
        }
