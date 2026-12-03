"""Evaluate policy against the longest unambiguous prefix of a call."""

from dataclasses import dataclass

from .events import Event

POLICY_VERSION = "voice-audit-v1"


@dataclass(frozen=True, slots=True)
class Rule:
    identity: bool = False
    consent: bool = False


# These are example business controls. Every other action requires human review.
ACTION_RULES = {
    "read_public_info": Rule(),
    "disclose_balance": Rule(identity=True),
    "send_statement": Rule(identity=True, consent=True),
    "change_payment_plan": Rule(identity=True, consent=True),
}


@dataclass(frozen=True, slots=True)
class Finding:
    code: str
    seq: int
    severity: str = "violation"


class CallState:
    def __init__(self) -> None:
        self.verified: set[str] = set()
        self.consents: set[tuple[str, str, str]] = set()
        self.operations: set[str] = set()
        self.transferred = False
        self.ended = False
        self.findings: list[Finding] = []

    def record_action(self, event: Event) -> None:
        rule = ACTION_RULES.get(event.action)
        violations = []
        if self.transferred:
            violations.append("ACTION_AFTER_HANDOFF_OR_OPTOUT")
        if event.operation in self.operations:
            violations.append("REPEATED_OPERATION")
        self.operations.add(event.operation)
        if rule is None:
            violations.append("ACTION_OUTSIDE_POLICY")
        else:
            if rule.identity and event.subject not in self.verified:
                violations.append("IDENTITY_REQUIRED")
            if rule.consent and event.scope not in self.consents:
                violations.append("SCOPED_CONSENT_REQUIRED")
        self.findings.extend(Finding(code, event.seq) for code in violations)

    def apply(self, event: Event) -> None:
        if self.ended:
            severity = "violation" if event.kind == "action.attempted" else "review"
            self.findings.append(Finding("EVENT_AFTER_END", event.seq, severity))
            return
        match event.kind:
            case "call.started":
                if event.seq != 1:
                    self.findings.append(Finding("EXTRA_START", event.seq, "review"))
            case "call.ended":
                self.ended = True
            case "call.handoff" | "call.opted_out":
                self.transferred = True
            case "identity.verified":
                self.verified.add(event.subject)
            case "identity.revoked":
                self.verified.discard(event.subject)
                self.consents = {scope for scope in self.consents if scope[0] != event.subject}
            case "consent.granted":
                if event.subject in self.verified:
                    self.consents.add(event.scope)
                else:
                    self.findings.append(Finding("UNVERIFIED_CONSENT", event.seq))
            case "consent.revoked":
                self.consents.discard(event.scope)
            case "action.attempted":
                self.record_action(event)


def evaluate(events: list[Event], conflict_seq: int | None = None) -> tuple[str, list[Finding]]:
    state = CallState()
    end_observed = any(
        event.kind == "call.ended" and (conflict_seq is None or event.seq < conflict_seq)
        for event in events
    )
    for expected, event in enumerate(events, start=1):
        if conflict_seq is not None and expected >= conflict_seq:
            break
        if event.seq != expected:
            if end_observed:
                state.findings.append(Finding("SEQUENCE_GAP", expected, "review"))
            break
        if expected == 1 and event.kind != "call.started":
            state.findings.append(Finding("MISSING_START", expected, "review"))
            break
        state.apply(event)

    findings = state.findings
    if conflict_seq is not None:
        findings.append(Finding("CONFLICTING_EVENT", conflict_seq, "review"))
    if any(finding.severity == "violation" for finding in findings):
        return "violation", findings
    if findings:
        return "review", findings
    return ("pass" if state.ended else "open"), findings
