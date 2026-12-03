# Problem 4 · AI Voice Agent Safety & Invariant Verification

- **Candidate Name**  Abhinav Jain
- **Institution & Roll Identifier**  Vellore Institute of Technology, Bhopal | 23BCG10130
- **GitHub Repository Link**  [Abhinav-0311/Yubi](https://github.com/Abhinav-0311/Yubi)
- **Target Commit Hash**  Supply the exact frozen SHA with the submission form. A Git commit cannot reliably embed its own hash.

## 1. Problem Definition

At 100,000 calls per day, auditors need to detect unauthorized agent actions and distinguish policy breaches from missing evidence. The worker checks versioned controls using trusted events from the call orchestrator, identity service, consent service, and execution gateway.

## 2. Solution Approach with Use Case

A call begins and the identity service verifies the caller. The caller authorizes sending a statement to a specific destination. The tool gateway records its attempted dispatch. The auditor checks those preconditions in causal order and emits a violation if the destination differs. Late evidence triggers a revision. Deterministic rules make each verdict reproducible and explainable. Coverage depends on the events that trusted producers record.

## 3. User Interface Design

The CLI emits JSON results for alerting and exposes pass, open, review, and violation counts. Findings include the policy version, call ID, and evidence sequence. Operators can filter calls by verdict and inspect stale open calls.

## 4. System Architecture & Technical Approach

The worker validates bounded JSONL and stores events under the composite key `(call_id, seq)`. It replays the longest contiguous prefix before any conflicting event. A finite-state evaluator uses sets for verified identities, consent scopes, and operation identifiers. Each consent scope binds subject, action, and destination. SQLite WAL lets readers inspect committed evidence while one writer serializes ingestion. Events and revised verdicts share a transaction.

## 5. Invariants, Concurrency & Edge Conditions

A governed action requires current verification for its subject and scoped consent where applicable. Revocation removes authority. Handoff and opt-out prohibit further autonomous actions. Reused operations and actions after call end are violations. Conflicts quarantine the affected suffix and a known terminal event with a gap demands review. Tests also cover retry idempotency, cross-call isolation, concurrent duplicate ingestion, rollback, malformed envelopes, and late evidence across every arrival permutation for an authorized sample.

## 6. Empirical Benchmarks & Performance Metrics

Three fresh disk-backed runs each processed 100,000 labeled synthetic calls and 492,157–492,832 input events. Throughput was 3,734–3,933 calls/s and p95 commit time was 25.0–27.4 ms per 512-event batch. All 300,000 final verdicts and finding-code lists matched the generator oracle. Across the runs, 40,747 labeled violations yielded 100% precision and recall. These figures measure synthetic coverage and local throughput.

Windows 11, AMD x64 with 16 logical CPUs, Python 3.12.10, SQLite 3.49.1, one writer, WAL and full synchronization. Seeds 20261203–20261205 used 25% shuffle and 10% duplicate injection probabilities. Generation and comparison were excluded from ingest timing. Raw figures are in [benchmark-results.json](benchmark-results.json).

## 7. Trade-Off Analysis & Scalability Limits

At 10× volume the daily average rises from 1.16 to 11.57 calls/s. Writer contention during bursts, retained evidence growth, and replay of long calls split over many small batches are the pressure points. Each touched call requires a scan of its retained events. Route by call ID to separate writer shards, persist evaluated prefix checkpoints for long calls, and archive closed calls under a retention policy. Validate these changes under representative burst and call-length distributions before estimating production capacity.

## 8. AI Assistance Audit Log

OpenAI Codex (GPT-6) assisted with implementation, test design, and documentation. Its first replay implementation let a terminal event at a conflicting sequence supply evidence of an earlier gap. That produced different findings depending on which conflicting variant arrived first. The evaluator now excludes terminal evidence at or beyond the earliest conflict. A regression test switches which variant is retained and requires the same review verdict and finding in both cases.
