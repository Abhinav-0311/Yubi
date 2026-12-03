"""SQLite ledger, transactional event ingestion, and durable audit results."""

import json
import sqlite3
import time
from dataclasses import asdict
from pathlib import Path
from typing import Iterator

from .events import Event
from .policy import POLICY_VERSION, evaluate

SCHEMA = """
CREATE TABLE IF NOT EXISTS audit_meta (
    id INTEGER PRIMARY KEY CHECK (id = 1),
    policy_version TEXT NOT NULL,
    rejected_lines INTEGER NOT NULL DEFAULT 0
);
CREATE TABLE IF NOT EXISTS events (
    call_id TEXT NOT NULL,
    seq INTEGER NOT NULL,
    body TEXT NOT NULL,
    PRIMARY KEY (call_id, seq)
) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS calls (
    call_id TEXT PRIMARY KEY,
    conflict_seq INTEGER,
    status TEXT NOT NULL,
    findings TEXT NOT NULL,
    event_count INTEGER NOT NULL,
    revision INTEGER NOT NULL,
    updated_at INTEGER NOT NULL
) WITHOUT ROWID;
CREATE INDEX IF NOT EXISTS calls_status_time ON calls (status, updated_at);
"""


class AuditStore:
    def __init__(self, database: str | Path, *, readonly: bool = False) -> None:
        location = Path(database).resolve().as_uri() + "?mode=ro" if readonly else database
        self.connection = sqlite3.connect(location, uri=readonly, timeout=15, isolation_level=None)
        try:
            if not readonly:
                self.connection.execute("PRAGMA journal_mode = WAL")
                self.connection.execute("PRAGMA synchronous = FULL")
                self.connection.executescript(SCHEMA)
                self.connection.execute(
                    "INSERT OR IGNORE INTO audit_meta (id, policy_version) VALUES (1, ?)",
                    (POLICY_VERSION,),
                )
            version = self.connection.execute("SELECT policy_version FROM audit_meta").fetchone()[0]
            if version != POLICY_VERSION:
                raise ValueError("ledger policy version differs from this auditor")
        except BaseException:
            self.connection.close()
            raise

    def __enter__(self) -> "AuditStore":
        return self

    def __exit__(self, *_: object) -> None:
        self.connection.close()

    def ingest(self, events: list[Event], rejected: int = 0) -> list[dict]:
        """Return changed call results after committing events and verdicts together."""
        changed_calls: dict[str, int | None] = {}
        results = []
        with self.connection:
            # Reserve the writer before examining duplicate identities.
            self.connection.execute("BEGIN IMMEDIATE")
            for event in events:
                body = event.body()
                identity = (event.call_id, event.seq)
                inserted = self.connection.execute(
                    "INSERT OR IGNORE INTO events VALUES (?, ?, ?)", (*identity, body)
                )
                if inserted.rowcount:
                    changed_calls.setdefault(event.call_id, None)
                    continue
                existing = self.connection.execute(
                    "SELECT body FROM events WHERE call_id = ? AND seq = ?", identity
                ).fetchone()[0]
                if body != existing:
                    conflict = changed_calls.get(event.call_id)
                    changed_calls[event.call_id] = min(conflict or event.seq, event.seq)

            for call_id, conflict in changed_calls.items():
                result = self._refresh_call(call_id, conflict)
                if result is not None:
                    results.append(result)
            if rejected:
                self.connection.execute(
                    "UPDATE audit_meta SET rejected_lines = rejected_lines + ? WHERE id = 1",
                    (rejected,),
                )
        return results

    def _refresh_call(self, call_id: str, conflict: int | None) -> dict | None:
        previous = self.connection.execute(
            "SELECT conflict_seq, revision, event_count FROM calls WHERE call_id = ?", (call_id,)
        ).fetchone()
        version = 1
        events = [
            Event(call_id, seq, **json.loads(body))
            for seq, body in self.connection.execute(
                "SELECT seq, body FROM events WHERE call_id = ? ORDER BY seq", (call_id,)
            )
        ]
        if previous is not None:
            old_conflict, old_version, old_event_count = previous
            if old_conflict is not None:
                conflict = min(old_conflict, conflict or old_conflict)
            if old_conflict == conflict and old_event_count == len(events):
                return None
            version = old_version + 1
        status, findings = evaluate(events, conflict)
        finding_data = [asdict(finding) for finding in findings]
        self.connection.execute(
            """
            INSERT INTO calls VALUES (?, ?, ?, ?, ?, ?, ?)
            ON CONFLICT(call_id) DO UPDATE SET
                conflict_seq = excluded.conflict_seq, status = excluded.status,
                findings = excluded.findings, event_count = excluded.event_count,
                revision = excluded.revision, updated_at = excluded.updated_at
            """,
            (call_id, conflict, status, json.dumps(finding_data), len(events), version, int(time.time())),
        )
        return self._result(call_id, status, finding_data, len(events), version)

    @staticmethod
    def _result(call_id: str, status: str, findings: list[dict], count: int, revision: int) -> dict:
        return {
            "call_id": call_id,
            "policy_version": POLICY_VERSION,
            "status": status,
            "event_count": count,
            "revision": revision,
            "findings": findings,
        }

    def results(self, status: str | None = None) -> Iterator[dict]:
        query = "SELECT call_id, status, findings, event_count, revision FROM calls"
        parameters: tuple = ()
        if status is not None:
            query += " WHERE status = ?"
            parameters = (status,)
        for call_id, verdict, findings, count, revision in self.connection.execute(
            query + " ORDER BY call_id", parameters
        ):
            yield self._result(call_id, verdict, json.loads(findings), count, revision)

    def summary(self, stale_after: int = 300) -> dict:
        query = """
            SELECT count(CASE WHEN status = 'pass' THEN 1 END),
                   count(CASE WHEN status = 'open' THEN 1 END),
                   count(CASE WHEN status = 'review' THEN 1 END),
                   count(CASE WHEN status = 'violation' THEN 1 END),
                   count(CASE WHEN status = 'open' AND updated_at <= ? THEN 1 END),
                   (SELECT rejected_lines FROM audit_meta WHERE id = 1)
            FROM calls
        """
        metrics = self.connection.execute(query, (int(time.time()) - stale_after,)).fetchone()
        labels = ("pass", "open", "review", "violation", "stale_open", "rejected_lines")
        return {"policy_version": POLICY_VERSION, **dict(zip(labels, metrics))}
