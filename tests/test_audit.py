import io
import itertools
import json
import random
import sqlite3
import subprocess
import sys
import tempfile
import unittest
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from threading import Barrier

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from voice_audit.events import Event, parse_event, read_batches
from voice_audit.policy import evaluate
from voice_audit.store import AuditStore
from voice_audit.workload import SCENARIOS, make_call, serialized

CALL = "c-test"


def event(seq, kind, **fields):
    return parse_event(json.dumps(dict(call_id=CALL, seq=seq, kind=kind, **fields)))


class AuditTests(unittest.TestCase):
    def setUp(self):
        directory = self.enterContext(tempfile.TemporaryDirectory())
        self.database = Path(directory) / "audit.sqlite"
        self.store = self.enterContext(AuditStore(self.database))

    def test_reference_scenarios(self):
        rng = random.Random(39)
        for scenario, (status, codes) in SCENARIOS.items():
            with self.subTest(scenario=scenario):
                events = [parse_event(serialized(row)) for row in make_call(f"c-{scenario}", scenario, rng)]
                rng.shuffle(events)
                for item in events:
                    self.store.ingest([item])
                result = next(row for row in self.store.results() if row["call_id"] == f"c-{scenario}")
                self.assertEqual(result["status"], status)
                self.assertEqual(tuple(finding["code"] for finding in result["findings"]), codes)

    def test_every_delivery_order_yields_same_verdict(self):
        rows = make_call(CALL, "authorized", random.Random(42))
        events = [parse_event(serialized(row)) for row in rows]
        for index, arrangement in enumerate(itertools.permutations(events)):
            with self.subTest(order=[item.seq for item in arrangement]):
                call_id = f"c-order-{index}"
                for item in arrangement:
                    self.store.ingest([Event(call_id, item.seq, **json.loads(item.body()))])
        self.assertEqual(self.store.summary()["pass"], 120)

    def test_late_identity_resolves_gap_without_false_violation(self):
        start = event(1, "call.started")
        verification = event(2, "identity.verified", subject="s-a")
        action = event(3, "action.attempted", subject="s-a", action="disclose_balance",
                       destination="d-a", operation="o-a")
        end = event(4, "call.ended")
        first = self.store.ingest([start, action, end])[0]
        self.assertEqual(first["status"], "review")
        self.assertEqual(first["findings"][0]["code"], "SEQUENCE_GAP")
        updated = self.store.ingest([verification])[0]
        self.assertEqual(updated["status"], "pass")
        self.assertEqual(updated["revision"], 2)

    def test_conflicted_end_cannot_supply_gap_evidence(self):
        start = event(1, "call.started")
        handoff = event(3, "call.handoff")
        end_version = event(5, "call.ended")
        other_version = event(5, "call.handoff")
        for retained in (end_version, other_version):
            status, findings = evaluate([start, handoff, retained], conflict_seq=5)
            self.assertEqual(status, "review")
            self.assertEqual([finding.code for finding in findings], ["CONFLICTING_EVENT"])

    def test_conflict_retracts_earlier_pass_and_remains_replay_safe(self):
        start = event(1, "call.started")
        end = event(2, "call.ended")
        alternative = event(2, "call.handoff")
        self.assertEqual(self.store.ingest([start, end])[0]["status"], "pass")
        updated = self.store.ingest([alternative])[0]
        self.assertEqual(updated["status"], "review")
        self.assertEqual(updated["findings"][0]["code"], "CONFLICTING_EVENT")
        self.assertEqual(self.store.ingest([alternative, end]), [])

    def test_past_consent_does_not_survive_identity_revocation(self):
        scope = dict(subject="s-a", action="change_payment_plan", destination="d-a")
        events = [
            event(1, "call.started"),
            event(2, "identity.verified", subject="s-a"),
            event(3, "consent.granted", **scope),
            event(4, "identity.revoked", subject="s-a"),
            event(5, "identity.verified", subject="s-a"),
            event(6, "action.attempted", operation="o-a", **scope),
            event(7, "call.ended"),
        ]
        result = self.store.ingest(events)[0]
        self.assertEqual(result["status"], "violation")
        self.assertEqual([row["code"] for row in result["findings"]], ["SCOPED_CONSENT_REQUIRED"])

    def test_unverified_consent_cannot_authorize_after_verification(self):
        scope = dict(subject="s-a", action="send_statement", destination="d-a")
        rows = [
            event(1, "call.started"), event(2, "consent.granted", **scope),
            event(3, "identity.verified", subject="s-a"),
            event(4, "action.attempted", operation="o-a", **scope), event(5, "call.ended"),
        ]
        result = self.store.ingest(rows)[0]
        self.assertEqual([row["code"] for row in result["findings"]],
                         ["UNVERIFIED_CONSENT", "SCOPED_CONSENT_REQUIRED"])

    def test_verification_does_not_cross_subject_or_call_boundaries(self):
        rows = [
            event(1, "call.started"), event(2, "identity.verified", subject="s-a"),
            event(3, "action.attempted", subject="s-b", action="disclose_balance",
                  destination="d-a", operation="o-a"),
            Event("c-other", 1, "call.started"),
            Event("c-other", 2, "action.attempted", "s-a", "disclose_balance", "d-a", "o-b"),
        ]
        results = self.store.ingest(rows)
        for result in results:
            self.assertEqual([row["code"] for row in result["findings"]], ["IDENTITY_REQUIRED"])

    def test_restart_keeps_open_state_and_replay_is_idempotent(self):
        start, end = event(1, "call.started"), event(2, "call.ended")
        self.store.ingest([start])
        with AuditStore(self.database) as reopened:
            result = reopened.ingest([end, start, end])[0]
            self.assertEqual((result["status"], result["event_count"], result["revision"]), ("pass", 2, 2))
        self.assertEqual(self.store.ingest([start, end]), [])

    def test_two_writers_commit_one_revision_for_same_batch(self):
        rows = [event(1, "call.started"), event(2, "call.ended")]
        barrier = Barrier(2, timeout=5)

        def ingest():
            with AuditStore(self.database) as writer:
                barrier.wait()
                return len(writer.ingest(rows))

        with ThreadPoolExecutor(max_workers=2) as workers:
            changes = list(workers.map(lambda _: ingest(), range(2)))
        self.assertEqual(sorted(changes), [0, 1])
        self.assertEqual(self.store.summary()["pass"], 1)

    def test_failed_snapshot_write_rolls_back_entire_batch(self):
        self.store.connection.execute("""
            CREATE TRIGGER fail_snapshot BEFORE INSERT ON calls
            BEGIN SELECT RAISE(ABORT, 'simulated snapshot failure'); END
        """)
        with self.assertRaises(sqlite3.IntegrityError):
            self.store.ingest([event(1, "call.started"), event(2, "call.ended")], rejected=1)
        self.assertEqual(self.store.connection.execute("SELECT count(*) FROM events").fetchone()[0], 0)
        self.assertEqual(self.store.summary()["rejected_lines"], 0)

    def test_large_malformed_line_is_counted_once_and_valid_input_recovers(self):
        valid = b'{"call_id":"c-test","seq":1,"kind":"call.started"}\n'
        data = io.BytesIO(b"x" * 12_000 + b"\n" + valid)
        batches = list(read_batches(data, 2))
        self.assertEqual(batches, [([event(1, "call.started")], 1)])
        self.store.ingest(*batches[0])
        self.assertEqual(self.store.summary()["rejected_lines"], 1)

    def test_invalid_inputs_reject_confusing_fields_and_types(self):
        payloads = [
            '{"call_id":"c-a","seq":true,"kind":"call.started"}',
            '{"call_id":"c-a","seq":1,"seq":2,"kind":"call.started"}',
            '{"call_id":"c-a","seq":1,"kind":"call.started","raw":"private"}',
            '{"call_id":"c-a","seq":2049,"kind":"call.started"}',
            '{"call_id":"c-é","seq":1,"kind":"call.started"}',
            '{"call_id":"c-a","seq":1,"kind":[]}',
            '{"call_id":"c-a","seq":2,"kind":"identity.verified","subject":"other"}',
        ]
        for payload in payloads:
            with self.subTest(payload=payload), self.assertRaises(ValueError):
                parse_event(payload)

    def test_stale_open_calls_are_visible_without_changing_verdict(self):
        self.store.ingest([event(1, "call.started")])
        self.store.connection.execute("UPDATE calls SET updated_at = 0")
        self.assertEqual(self.store.summary()["open"], 1)
        self.assertEqual(self.store.summary()["stale_open"], 1)

    def test_policy_mismatch_prevents_in_place_reinterpretation(self):
        self.store.connection.execute("UPDATE audit_meta SET policy_version = 'different'")
        with self.assertRaisesRegex(ValueError, "policy version differs"):
            AuditStore(self.database)

    def test_cli_ingest_and_report_share_a_durable_snapshot(self):
        runner = Path(__file__).resolve().parents[1] / "run.py"
        args = [sys.executable, str(runner)]
        rows = make_call("c-cli", "wrong_destination", random.Random(411))
        input_bytes = b"".join(serialized(row) for row in rows)
        ingest = subprocess.run(
            [*args, "ingest", "--db", str(self.database), "--emit"],
            input=input_bytes, capture_output=True, check=True,
        )
        report = subprocess.run(
            [*args, "report", "--db", str(self.database), "--status", "violation"],
            capture_output=True, check=True,
        )
        observed = json.loads(report.stdout)
        self.assertEqual(observed, json.loads(ingest.stdout))
        self.assertEqual(observed["findings"][0]["code"], "SCOPED_CONSENT_REQUIRED")


if __name__ == "__main__":
    unittest.main()
