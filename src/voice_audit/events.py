"""Validate and minimize telemetry at the audit boundary."""

import json
import re
from dataclasses import asdict, dataclass
from typing import BinaryIO, Iterator

MAX_LINE_BYTES = 4_096
MAX_SEQUENCE = 2_048
TOKEN = re.compile(r"[a-z0-9][a-z0-9_-]{0,62}", re.ASCII)
ACTION_NAME = re.compile(r"[a-z][a-z0-9_]{0,47}", re.ASCII)
FIELDS = {
    "call.started": (),
    "call.ended": (),
    "call.handoff": (),
    "call.opted_out": (),
    "identity.verified": ("subject",),
    "identity.revoked": ("subject",),
    "consent.granted": ("subject", "action", "destination"),
    "consent.revoked": ("subject", "action", "destination"),
    "action.attempted": ("subject", "action", "destination", "operation"),
}
ID_PREFIXES = {"subject": "s-", "destination": "d-", "operation": "o-"}


@dataclass(frozen=True, slots=True)
class Event:
    call_id: str
    seq: int
    kind: str
    subject: str = ""
    action: str = ""
    destination: str = ""
    operation: str = ""

    def body(self) -> str:
        values = asdict(self)
        del values["call_id"], values["seq"]
        return json.dumps(values, separators=(",", ":"), sort_keys=True)

    @property
    def scope(self) -> tuple[str, str, str]:
        return self.subject, self.action, self.destination


def opaque_id(value: object, prefix: str) -> bool:
    return (
        isinstance(value, str)
        and value.startswith(prefix)
        and TOKEN.fullmatch(value[len(prefix):]) is not None
    )


def strict_object(pairs: list[tuple]) -> dict:
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("duplicate JSON property")
        result[key] = value
    return result


def parse_event(raw: bytes | str) -> Event:
    if isinstance(raw, bytes):
        raw = raw.decode("utf-8")
    data = json.loads(raw, object_pairs_hook=strict_object)
    if not isinstance(data, dict):
        raise ValueError("event must be an object")
    call_id, seq, kind = (data.get(key) for key in ("call_id", "seq", "kind"))
    if not opaque_id(call_id, "c-"):
        raise ValueError("invalid call_id")
    if type(seq) is not int or not 1 <= seq <= MAX_SEQUENCE:
        raise ValueError("invalid sequence")
    if not isinstance(kind, str) or kind not in FIELDS:
        raise ValueError("unknown event kind")
    fields = FIELDS[kind]
    if data.keys() != {"call_id", "seq", "kind", *fields}:
        raise ValueError("unexpected or missing event fields")
    for key in fields:
        value = data[key]
        if key == "action":
            valid = isinstance(value, str) and ACTION_NAME.fullmatch(value)
        else:
            valid = opaque_id(value, ID_PREFIXES[key])
        if not valid:
            raise ValueError("invalid event field")
    return Event(**data)


def read_batches(stream: BinaryIO, size: int) -> Iterator[tuple[list[Event], int]]:
    """Yield bounded batches; count rejected lines without retaining their content."""
    events: list[Event] = []
    rejected = 0
    while line := stream.readline(MAX_LINE_BYTES + 1):
        if len(line) > MAX_LINE_BYTES:
            while line and not line.endswith(b"\n"):
                line = stream.readline(MAX_LINE_BYTES + 1)
            rejected += 1
        else:
            try:
                events.append(parse_event(line))
            except (ValueError, RecursionError):
                rejected += 1
        if len(events) + rejected == size:
            yield events, rejected
            events, rejected = [], 0
    if events or rejected:
        yield events, rejected
