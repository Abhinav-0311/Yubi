"""Local demo, JSONL ingestion, reporting, and benchmarking."""

import argparse
import json
import sqlite3
import sys
from contextlib import nullcontext
from pathlib import Path

from .events import read_batches
from .store import AuditStore
from .workload import benchmark, demo

STATUSES = ("pass", "violation", "review", "open")


def positive(value: str) -> int:
    parsed = int(value)
    if parsed < 1:
        raise argparse.ArgumentTypeError("expected an integer greater than zero")
    return parsed


def options() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    commands.add_parser("demo", help="run example calls on a temporary SQLite ledger")
    ingest = commands.add_parser("ingest", help="read a file or pipe of UTF-8 JSONL events")
    ingest.add_argument("--db", type=Path, required=True)
    ingest.add_argument("--input", type=Path, help="defaults to standard input")
    ingest.add_argument("--batch-size", type=positive, default=512)
    ingest.add_argument("--emit", action="store_true", help="emit revised call results to stdout")
    report = commands.add_parser("report", help="read durable verdicts after ingestion")
    report.add_argument("--db", type=Path, required=True)
    report.add_argument("--status", choices=STATUSES)
    report.add_argument("--all", action="store_true", help="emit all call results as JSONL")
    report.add_argument("--stale-after", type=positive, default=300, metavar="SECONDS")
    bench = commands.add_parser("benchmark", help="run a synthetic disk-backed workload")
    bench.add_argument("--calls", type=positive, default=100_000)
    bench.add_argument("--seed", type=int, default=20261203)
    bench.add_argument("--batch-size", type=positive, default=512)
    args = parser.parse_args()
    if getattr(args, "batch_size", 1) > 8_192:
        parser.error("batch size must be at most 8192")
    if getattr(args, "all", False) and args.status:
        parser.error("use either --all or --status")
    return args


def run() -> int:
    args = options()
    if args.command == "demo":
        print(json.dumps(demo(), indent=2))
        return 0
    if args.command == "benchmark":
        data = benchmark(args.calls, args.seed, args.batch_size)
        print(json.dumps(data, indent=2))
        return int(data["snapshot_mismatches"] > 0 or data["summary"]["rejected_lines"] > 0)

    if args.command == "report" and not args.db.is_file():
        raise ValueError("audit ledger does not exist")
    with AuditStore(args.db, readonly=args.command == "report") as store:
        if args.command == "ingest":
            source = args.input.open("rb") if args.input else nullcontext(sys.stdin.buffer)
            total_rejected = 0
            with source as stream:
                for events, rejected in read_batches(stream, args.batch_size):
                    results = store.ingest(events, rejected)
                    total_rejected += rejected
                    if args.emit:
                        for result in results:
                            print(json.dumps(result), flush=True)
            print(json.dumps(store.summary()), file=sys.stderr)
            return 2 if total_rejected else 0

        if args.all or args.status:
            for result in store.results(args.status):
                print(json.dumps(result))
        else:
            print(json.dumps(store.summary(args.stale_after), indent=2))
    return 0


def main() -> None:
    try:
        code = run()
    except (OSError, ValueError, sqlite3.Error) as error:
        print(f"audit: {error}", file=sys.stderr)
        code = 1
    raise SystemExit(code)


if __name__ == "__main__":
    main()
