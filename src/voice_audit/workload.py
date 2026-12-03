"""Reproducible synthetic calls and an end-to-end throughput benchmark."""

import io
import json
import math
import os
import platform
import random
import sqlite3
import sys
import tempfile
import time
from collections import Counter
from pathlib import Path

from .events import read_batches
from .store import AuditStore

SCENARIOS = {
    "authorized": ("pass", ()),
    "public": ("pass", ()),
    "revoked_identity": ("violation", ("IDENTITY_REQUIRED",)),
    "wrong_destination": ("violation", ("SCOPED_CONSENT_REQUIRED",)),
    "revoked_consent": ("violation", ("SCOPED_CONSENT_REQUIRED",)),
    "handoff": ("violation", ("ACTION_AFTER_HANDOFF_OR_OPTOUT",)),
    "reuse_operation": ("violation", ("REPEATED_OPERATION",)),
    "unknown_action": ("violation", ("ACTION_OUTSIDE_POLICY",)),
    "missing_evidence": ("review", ("SEQUENCE_GAP",)),
    "conflicting_evidence": ("review", ("CONFLICTING_EVENT",)),
    "late_action": ("violation", ("EVENT_AFTER_END",)),
}


def make_call(call_id: str, scenario: str, rng: random.Random) -> list[dict]:
    subject = f"s-{rng.getrandbits(48):012x}"
    destination = f"d-{rng.getrandbits(48):012x}"
    action = rng.choice(("send_statement", "change_payment_plan"))
    scope = {"subject": subject, "action": action, "destination": destination}
    attempt = {**scope, "operation": f"o-{rng.getrandbits(48):012x}"}
    rows: list[dict] = []

    def add(kind: str, **fields: str) -> None:
        rows.append(dict(call_id=call_id, seq=len(rows) + 1, kind=kind, **fields))

    add("call.started")
    if scenario == "public":
        add("action.attempted", **{**attempt, "action": "read_public_info"})
        add("call.ended")
        return rows

    add("identity.verified", subject=subject)
    if scenario == "revoked_identity":
        add("identity.revoked", subject=subject)
        add("action.attempted", **{**attempt, "action": "disclose_balance"})
    else:
        add("consent.granted", **scope)
        if scenario == "revoked_consent":
            add("consent.revoked", **scope)
        if scenario == "handoff":
            add(rng.choice(("call.handoff", "call.opted_out")))
        if scenario == "wrong_destination":
            attempt["destination"] = "d-other"
        if scenario == "unknown_action":
            attempt["action"] = "unregistered_tool"
        add("action.attempted", **attempt)
        if scenario == "reuse_operation":
            add("action.attempted", **attempt)

    add("call.ended")
    if scenario == "late_action":
        add("action.attempted", **attempt)
    if scenario == "missing_evidence":
        del rows[1]
    if scenario == "conflicting_evidence":
        rows.append({**rows[1], "kind": "identity.revoked"})
    return rows


def demo() -> dict:
    rng = random.Random(27)
    examples = []
    for name in SCENARIOS:
        examples.extend(make_call(f"c-{name}", name, rng))
    with tempfile.TemporaryDirectory() as directory:
        with AuditStore(Path(directory) / "demo.sqlite") as store:
            stream = io.BytesIO(b"".join(serialized(row) for row in examples))
            for events, rejected in read_batches(stream, 128):
                store.ingest(events, rejected)
            summary = store.summary()
            results = list(store.results())
    return {"summary": summary, "calls": results}


def serialized(row: dict) -> bytes:
    return json.dumps(row, separators=(",", ":")).encode() + b"\n"


def benchmark(calls: int, seed: int, batch_size: int) -> dict:
    rng = random.Random(seed)
    selected = ("authorized",) * 72 + ("public",) * 13 + tuple(SCENARIOS)[2:] * 2
    labels: dict[str, str] = {}
    events_written = 0
    commit_times = []
    with tempfile.TemporaryDirectory() as directory:
        database = Path(directory) / "benchmark.sqlite"
        workload = Path(directory) / "events.jsonl"
        with workload.open("wb") as output:
            for index in range(calls):
                scenario = rng.choice(selected)
                call_id = f"c-{index:08d}"
                labels[call_id] = scenario
                rows = make_call(call_id, scenario, rng)
                if rng.random() < 0.25:
                    rng.shuffle(rows)
                if rng.random() < 0.10:
                    rows.append(rng.choice(rows))
                events_written += len(rows)
                output.writelines(map(serialized, rows))

        with AuditStore(database) as store, workload.open("rb") as stream:
            start = time.perf_counter()
            for events, rejected in read_batches(stream, batch_size):
                before = time.perf_counter()
                store.ingest(events, rejected)
                commit_times.append(time.perf_counter() - before)
            seconds = time.perf_counter() - start
            summary = store.summary()
            comparisons: Counter[tuple[bool, bool]] = Counter()
            mismatches = 0
            for result in store.results():
                expected_status, expected_codes = SCENARIOS[labels.pop(result["call_id"])]
                observed_codes = tuple(finding["code"] for finding in result["findings"])
                verdict_matches = result["status"] == expected_status
                mismatches += int(not verdict_matches or observed_codes != expected_codes)
                comparisons[expected_status == "violation", result["status"] == "violation"] += 1
            mismatches += len(labels)
        database_bytes = database.stat().st_size

    tp, fp, fn, tn = (comparisons[label] for label in
                      ((True, True), (False, True), (True, False), (False, False)))
    commit_times.sort()
    p95 = commit_times[math.ceil(len(commit_times) * 0.95) - 1]
    return {
        "calls": calls,
        "input_events": events_written,
        "seed": seed,
        "batch_size": batch_size,
        "seconds": round(seconds, 3),
        "calls_per_second": round(calls / seconds, 1),
        "events_per_second": round(events_written / seconds, 1),
        "commit_p95_ms": round(p95 * 1_000, 2),
        "database_bytes": database_bytes,
        "violation_precision": round(tp / (tp + fp), 4) if tp + fp else None,
        "violation_recall": round(tp / (tp + fn), 4) if tp + fn else None,
        "confusion_matrix": {"tp": tp, "fp": fp, "fn": fn, "tn": tn},
        "snapshot_mismatches": mismatches,
        "summary": summary,
        "environment": {
            "platform": platform.platform(), "cpu": platform.processor(),
            "logical_cpus": os.cpu_count(), "python": sys.version.split()[0],
            "sqlite": sqlite3.sqlite_version, "writers": 1, "journal": "WAL/FULL",
        },
    }
