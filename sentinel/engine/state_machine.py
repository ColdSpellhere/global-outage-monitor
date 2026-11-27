from __future__ import annotations

import hashlib
import json
import sqlite3
from datetime import datetime, timedelta, timezone
from pathlib import Path

from sentinel.collectors.utils import parse_any_datetime
from sentinel.models import (
    AlertAction,
    DispatchDecision,
    LifecycleStatus,
    NormalizedIncident,
    Severity,
)


def _hash_message(status: LifecycleStatus, msg: str) -> str:
    norm = f"{status.value}|{' '.join((msg or '').split())}"
    return hashlib.sha1(norm.encode("utf-8")).hexdigest()[:16]


class IncidentStateMachine:
    """SQLite-backed incident lifecycle tracker (Outbreak -> Escalated / Throttled Progress -> Resolved)."""

    def __init__(
        self,
        db_path: str | Path,
        progress_cooldown_minutes: int = 60,
        bootstrap_active_only: bool = True,
        progress_stage_change_only: bool = True,
        major_dwell_minutes: int = 12,
    ) -> None:
        self.db_path = Path(db_path)
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self.progress_cooldown = timedelta(minutes=max(1, progress_cooldown_minutes))
        self.bootstrap_active_only = bootstrap_active_only
        self.progress_stage_change_only = progress_stage_change_only
        self.major_dwell = timedelta(minutes=max(0, major_dwell_minutes))
        self._conn = sqlite3.connect(str(self.db_path), check_same_thread=False)
        self._conn.row_factory = sqlite3.Row
        self._init_schema()

    def _init_schema(self) -> None:
        cur = self._conn.cursor()
        cur.executescript(
            """
            CREATE TABLE IF NOT EXISTS meta (
                key TEXT PRIMARY KEY,
                value TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS incidents (
                incident_uid TEXT PRIMARY KEY,
                provider_id TEXT NOT NULL,
                provider_name TEXT NOT NULL,
                category TEXT NOT NULL,
                severity TEXT NOT NULL,
                status TEXT NOT NULL,
                raw_title TEXT NOT NULL,
                last_message TEXT NOT NULL,
                last_message_hash TEXT NOT NULL,
                affected_components TEXT NOT NULL,
                affected_regions TEXT NOT NULL,
                status_url TEXT NOT NULL,
                portal_url TEXT NOT NULL,
                started_at TEXT NOT NULL,
                updated_at TEXT NOT NULL,
                resolved_at TEXT,
                alerted INTEGER NOT NULL DEFAULT 0,
                last_alerted_at TEXT
            );

            CREATE INDEX IF NOT EXISTS idx_incidents_provider_open
                ON incidents(provider_id, status, alerted);

            CREATE TABLE IF NOT EXISTS retry_queue (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                title TEXT NOT NULL,
                markdown_body TEXT NOT NULL,
                created_at TEXT NOT NULL,
                attempts INTEGER NOT NULL DEFAULT 0
            );
            """
        )
        self._conn.commit()

    def close(self) -> None:
        self._conn.close()

    def is_bootstrapped(self) -> bool:
        row = self._conn.execute("SELECT value FROM meta WHERE key = 'bootstrapped_at'").fetchone()
        return row is not None

    def mark_bootstrapped(self) -> None:
        now_iso = datetime.now(timezone.utc).isoformat()
        self._conn.execute(
            "INSERT OR REPLACE INTO meta(key, value) VALUES ('bootstrapped_at', ?)",
            (now_iso,),
        )
        self._conn.commit()

    def get_open_alerted_uids(self, provider_id: str | None = None) -> set[str]:
        if provider_id:
            rows = self._conn.execute(
                "SELECT incident_uid FROM incidents WHERE provider_id = ? AND alerted = 1 AND status != 'resolved'",
                (provider_id,),
            ).fetchall()
        else:
            rows = self._conn.execute(
                "SELECT incident_uid FROM incidents WHERE alerted = 1 AND status != 'resolved'"
            ).fetchall()
        return {str(r["incident_uid"]) for r in rows}

    def enqueue_failed_notification(self, title: str, markdown_body: str) -> None:
        now_iso = datetime.now(timezone.utc).isoformat()
        self._conn.execute(
            "INSERT INTO retry_queue(title, markdown_body, created_at, attempts) VALUES (?, ?, ?, 0)",
            (title, markdown_body, now_iso),
        )
        self._conn.commit()

    def pop_retry_notifications(self, max_items: int = 10) -> list[tuple[int, str, str, int]]:
        rows = self._conn.execute(
            "SELECT id, title, markdown_body, attempts FROM retry_queue ORDER BY id ASC LIMIT ?",
            (max_items,),
        ).fetchall()
        return [(int(r["id"]), str(r["title"]), str(r["markdown_body"]), int(r["attempts"])) for r in rows]

    def delete_retry_notification(self, row_id: int) -> None:
        self._conn.execute("DELETE FROM retry_queue WHERE id = ?", (row_id,))
        self._conn.commit()

    def increment_retry_attempt(self, row_id: int) -> None:
        self._conn.execute("UPDATE retry_queue SET attempts = attempts + 1 WHERE id = ?", (row_id,))
        if self._conn.execute("SELECT attempts FROM retry_queue WHERE id = ?", (row_id,)).fetchone()["attempts"] >= 15:
            self._conn.execute("DELETE FROM retry_queue WHERE id = ?", (row_id,))
        self._conn.commit()

    def evaluate_and_persist(
        self,
        incident: NormalizedIncident,
        now: datetime | None = None,
        is_bootstrap: bool = False,
    ) -> DispatchDecision:
        incident.ensure_utc()
        cur_now = now or datetime.now(timezone.utc)
        msg_hash = _hash_message(incident.status, incident.raw_message)

        row = self._conn.execute(
            "SELECT * FROM incidents WHERE incident_uid = ?",
            (incident.incident_uid,),
        ).fetchone()

        # Case 1: First time seeing this incident_uid
        if row is None:
            if incident.status == LifecycleStatus.RESOLVED:
                # Never alert already-resolved historical items fetched from RSS/JSON feeds
                self._insert_incident(incident, msg_hash, alerted=0, last_alerted_at=None)
                return DispatchDecision(action=AlertAction.NONE, incident=incident)

            # On initial DB bootstrap, silently baseline long-standing stale incidents (> 12h old)
            # so old multi-week "Monitoring" tickets don't flood the group on day-1 install.
            age = cur_now - incident.started_at
            if is_bootstrap and age > timedelta(hours=12) and incident.severity != Severity.CRITICAL:
                self._insert_incident(incident, msg_hash, alerted=0, last_alerted_at=None)
                return DispatchDecision(action=AlertAction.NONE, incident=incident)

            # Confirmation Dwell ("可以多等几分钟，绝不误报"):
            # Even vendor-tagged CRITICAL incidents (e.g. Kimi's 1-minute automated Prometheus alerts)
            # wait `major_dwell` unless >=3 core components simultaneously fail at t=0.
            incident_age = cur_now - incident.started_at
            is_instant_multi_comp = (
                incident.severity == Severity.CRITICAL and len(incident.affected_components) >= 3
            )
            if (not is_instant_multi_comp) and self.major_dwell > timedelta(0) and incident_age < self.major_dwell:
                self._insert_incident(incident, msg_hash, alerted=0, last_alerted_at=None)
                return DispatchDecision(action=AlertAction.NONE, incident=incident)

            # Active confirmed Major/Critical incident -> Outbreak!
            self._insert_incident(incident, msg_hash, alerted=1, last_alerted_at=cur_now)
            return DispatchDecision(
                action=AlertAction.OUTBREAK,
                incident=incident,
            )

        # Case 2: Existing incident in DB
        prev_status = LifecycleStatus(str(row["status"]))
        prev_severity = Severity(str(row["severity"]))
        was_alerted = bool(row["alerted"])
        prev_hash = str(row["last_message_hash"])
        stored_started = parse_any_datetime(row["started_at"])
        last_alerted = parse_any_datetime(row["last_alerted_at"]) if row["last_alerted_at"] else None

        # Keep earliest started_at for accurate duration calculation
        if stored_started < incident.started_at:
            incident.started_at = stored_started

        if not was_alerted:
            # Previously held in confirmation dwell or archived; alert once dwell elapsed!
            if incident.status != LifecycleStatus.RESOLVED and incident.severity.rank >= Severity.MAJOR.rank:
                incident_age = cur_now - incident.started_at
                is_instant_multi_comp = (
                    incident.severity == Severity.CRITICAL and len(incident.affected_components) >= 3
                )
                if is_instant_multi_comp or self.major_dwell <= timedelta(0) or incident_age >= self.major_dwell:
                    self._update_incident(incident, msg_hash, alerted=1, last_alerted_at=cur_now)
                    return DispatchDecision(
                        action=AlertAction.OUTBREAK,
                        incident=incident,
                            )
            self._update_incident(incident, msg_hash, alerted=0, last_alerted_at=None)
            return DispatchDecision(action=AlertAction.NONE, incident=incident)

        # Already resolved earlier -> ignore duplicate resolved polls
        if prev_status == LifecycleStatus.RESOLVED:
            return DispatchDecision(action=AlertAction.NONE, incident=incident)

        # Transition to RESOLVED!
        if incident.status == LifecycleStatus.RESOLVED:
            end_dt = incident.resolved_at or incident.updated_at or cur_now
            if end_dt < stored_started:
                end_dt = cur_now
            incident.resolved_at = end_dt
            duration_sec = max(0, int((end_dt - stored_started).total_seconds()))
            self._update_incident(incident, msg_hash, alerted=1, last_alerted_at=cur_now)
            return DispatchDecision(
                action=AlertAction.RESOLVED,
                incident=incident,
                previous_status=prev_status,
                previous_severity=prev_severity,
                duration_seconds=duration_sec,
            )

        # Severity Escalation (e.g. MAJOR -> CRITICAL)
        if incident.severity.rank > prev_severity.rank:
            self._update_incident(incident, msg_hash, alerted=1, last_alerted_at=cur_now)
            return DispatchDecision(
                action=AlertAction.ESCALATED,
                incident=incident,
                previous_status=prev_status,
                previous_severity=prev_severity,
            )

        # Preserve highest severity seen during active incident so vendor monitoring downgrade doesn't lose badge
        if incident.severity.rank < prev_severity.rank:
            incident.severity = prev_severity

        # Lifecycle stage transition (e.g. investigating -> identified -> monitoring)
        if incident.status != prev_status:
            duration_sec = max(0, int((cur_now - stored_started).total_seconds()))
            self._update_incident(incident, msg_hash, alerted=1, last_alerted_at=cur_now)
            return DispatchDecision(
                action=AlertAction.PROGRESS,
                incident=incident,
                previous_status=prev_status,
                previous_severity=prev_severity,
                duration_seconds=duration_sec,
            )

        # Same-stage wording updates (e.g. Identified -> Identified):
        # By default (`progress_stage_change_only=True`), suppress repetitive same-stage updates
        # (eliminates duplicate 'Identified' spam such as the 3 updates seen during Fly.io NRT).
        if msg_hash != prev_hash:
            if not self.progress_stage_change_only:
                elapsed = (cur_now - last_alerted) if last_alerted else (self.progress_cooldown + timedelta(seconds=1))
                if elapsed >= self.progress_cooldown:
                    duration_sec = max(0, int((cur_now - stored_started).total_seconds()))
                    self._update_incident(incident, msg_hash, alerted=1, last_alerted_at=cur_now)
                    return DispatchDecision(
                        action=AlertAction.PROGRESS,
                        incident=incident,
                        previous_status=prev_status,
                        previous_severity=prev_severity,
                        duration_seconds=duration_sec,
                            )
            self._update_incident(incident, msg_hash, alerted=1, last_alerted_at=last_alerted)

        return DispatchDecision(action=AlertAction.NONE, incident=incident)

    def _insert_incident(
        self,
        inc: NormalizedIncident,
        msg_hash: str,
        alerted: int,
        last_alerted_at: datetime | None,
    ) -> None:
        self._conn.execute(
            """
            INSERT INTO incidents(
                incident_uid, provider_id, provider_name, category,
                severity, status, raw_title, last_message, last_message_hash,
                affected_components, affected_regions, status_url, portal_url,
                started_at, updated_at, resolved_at, alerted, last_alerted_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                inc.incident_uid,
                inc.provider_id,
                inc.provider_name,
                inc.category,
                inc.severity.value,
                inc.status.value,
                inc.raw_title,
                inc.raw_message,
                msg_hash,
                json.dumps(inc.affected_components, ensure_ascii=False),
                json.dumps(inc.affected_regions, ensure_ascii=False),
                inc.status_url,
                inc.portal_url,
                inc.started_at.isoformat(),
                inc.updated_at.isoformat(),
                inc.resolved_at.isoformat() if inc.resolved_at else None,
                alerted,
                last_alerted_at.isoformat() if last_alerted_at else None,
            ),
        )
        self._conn.commit()

    def _update_incident(
        self,
        inc: NormalizedIncident,
        msg_hash: str,
        alerted: int,
        last_alerted_at: datetime | None,
    ) -> None:
        self._conn.execute(
            """
            UPDATE incidents SET
                severity = ?,
                status = ?,
                raw_title = ?,
                last_message = ?,
                last_message_hash = ?,
                affected_components = ?,
                affected_regions = ?,
                status_url = ?,
                updated_at = ?,
                resolved_at = ?,
                alerted = ?,
                last_alerted_at = ?
            WHERE incident_uid = ?
            """,
            (
                inc.severity.value,
                inc.status.value,
                inc.raw_title,
                inc.raw_message,
                msg_hash,
                json.dumps(inc.affected_components, ensure_ascii=False),
                json.dumps(inc.affected_regions, ensure_ascii=False),
                inc.status_url,
                inc.updated_at.isoformat(),
                inc.resolved_at.isoformat() if inc.resolved_at else None,
                alerted,
                last_alerted_at.isoformat() if last_alerted_at else None,
                inc.incident_uid,
            ),
        )
        self._conn.commit()
