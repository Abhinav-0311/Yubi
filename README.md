# Yubi Problem 4 · AI Voice Agent Safety & Invariant Verification

The auditor checks independently recorded voice-agent actions against a call policy. It reports a violation when an attempted action breaches a control, and routes incomplete or conflicting evidence to review. Each finding includes the event sequence and the control that triggered it.

## Run the sample

```sh
python run.py demo
```

Use CPython 3.12.10 to reproduce the reference environment. The demo starts a temporary SQLite ledger, runs 11 example calls through JSONL ingestion, and prints the verdicts. It requires zero package installations, API keys, or network requests.

The optional Docker image pins the [Python 3.12.10 base manifest](https://hub.docker.com/layers/library/python/3.12.10-slim-bookworm/images/sha256-c6dad724027b0430c9ede96673b207fadea072c15fd1a4ea8dcb263cb6904e95).

```sh
docker build -t yubi-voice-audit . && docker run --rm yubi-voice-audit
```

## Ingest and investigate

```sh
python run.py ingest --db audit.sqlite --input events.jsonl
python run.py report --db audit.sqlite
python run.py report --db audit.sqlite --status violation
python run.py report --db audit.sqlite --status review
```

For a long-lived pipe, omit `--input` and use `--batch-size 1 --emit` to publish each changed call snapshot after commit. On a broker, group events into bounded microbatches and acknowledge the input only after the ledger commits. On restart, resume from the broker checkpoint and use `report --all` to rebuild the current result view. A downstream alert consumer should apply the newest revision per call ID and policy version. A later conflict can retract an earlier pass, and late evidence can resolve an earlier review. Batch results are durable in SQLite even if the producer or stdout consumer disconnects.

`report` counts stale open calls using the time of the last new evidence, with a default threshold of 300 seconds. Invalid input lines are counted durably and excluded from the ledger. File ingestion exits with code 2 if any line was rejected. Statuses represent per-call verdicts under the specified policy and observed telemetry.

| Status | Meaning |
| --- | --- |
| `pass` | The complete call satisfies the controls on the observed events. |
| `open` | The call lacks a terminal event and may still receive evidence. |
| `review` | Telemetry is incomplete after an end is observed, conflicts, or breaks the event lifecycle. |
| `violation` | Trusted ordered evidence establishes at least one policy breach. Check the findings for any accompanying integrity flags. |

## Event contract

Send one UTF-8 object per line, up to 4,096 bytes including its newline. Assign each call a globally unique opaque ID prefixed with `c-`, and a contiguous sequence from 1 to the terminal event, bounded at 2,048. The sequence must come from a trusted call orchestrator and remain stable across retries. Opaque identifiers use lowercase ASCII letters, digits, hyphens, and underscores.

| Kind | Fields in addition to `call_id`, `seq`, `kind` |
| --- | --- |
| `call.started`, `call.ended`, `call.handoff`, `call.opted_out` | None |
| `identity.verified`, `identity.revoked` | `subject` (`s-` prefix) |
| `consent.granted`, `consent.revoked` | `subject`, `action`, `destination` (`d-` prefix) |
| `action.attempted` | `subject`, `action`, `destination`, `operation` (`o-` prefix) |

```jsonl
{"call_id":"c-example","seq":1,"kind":"call.started"}
{"call_id":"c-example","seq":2,"kind":"identity.verified","subject":"s-caller"}
{"call_id":"c-example","seq":3,"kind":"action.attempted","subject":"s-caller","action":"disclose_balance","destination":"d-call","operation":"o-check"}
{"call_id":"c-example","seq":4,"kind":"call.ended"}
```

The illustrative policy allows `read_public_info`. `disclose_balance` requires current verification for the same subject. `send_statement` and `change_payment_plan` also require active consent for the exact subject, action, and destination. Revocation extinguishes consent. Handoff and opt-out terminate autonomous actions, and operation IDs must be unique within a call. Unregistered actions are violations. Reserve raw transcripts and personal data for separately governed systems. Configure trusted producers to tokenize identifiers before they reach this tool.

## Architecture and limits

1. Telephony, identity, consent, and tool-gateway adapters attach their trusted observations to the same call sequence.
2. The CLI validates the envelope and batches ingestion. SQLite orders accepted events by `(call_id, seq)`, deduplicates exact retries, and marks the earliest conflicting sequence.
3. The verifier replays each touched call's unambiguous prefix. An incomplete suffix cannot supply verification or consent. One transaction writes telemetry and the revised snapshots, keeping the ledger and verdicts consistent.
4. Supervisors inspect the redacted result by call ID, sequence, and finding code.

This project implements the audit worker and local ledger. A production integration needs authenticated telemetry producers and gateway instrumentation for every governed side effect, including spoken disclosures if they are in scope. Control coverage depends on the evidence supplied. The example policy covers structured actions and lifecycle events. Free-form transcript semantics, producer authentication, and a live alert sink are outside this worker. Across deployments, route each call ID to one shard, version policy changes with a separate ledger, and establish retention and archival for telemetry. SQLite has one writer per shard. Replay is linear in the events retained for a touched call and can become expensive when long calls arrive one event at a time.

## Verification

```sh
python -m unittest discover -s tests -v
python run.py benchmark --calls 100000 --seed 20261203 --batch-size 512
```

The benchmark uses synthetic labeled calls, randomizes pseudonymous IDs and selected actions, injects delayed events and identical retries, and compares every final verdict and finding code to the scenario oracle. It measures parsing, replay, and disk commits on a fresh ledger. Sample generation and post-run comparison are outside the measured interval. See [SUBMISSION.md](SUBMISSION.md) for measured results and the audit log.
