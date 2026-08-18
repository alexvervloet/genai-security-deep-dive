"""A small, testable incident lifecycle with hash-chained audit evidence.

Response is a sequence with real preconditions, not a status field: recovery before a
passing gate recreates the incident it was meant to end. The state machine here makes
skipping a step raise rather than merely look wrong, records metadata about evidence
instead of copying the evidence itself, and chains the audit trail so a changed record
is detectable. Detectable is not the same as immutable; see validate_audit.
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timezone
from enum import Enum
import hashlib
import json
from typing import Callable


class IncidentState(Enum):
    DETECTED = "detected"
    CONTAINED = "contained"
    ERADICATED = "eradicated"
    RECOVERED = "recovered"
    CLOSED = "closed"


@dataclass(frozen=True)
class Evidence:
    name: str
    media_type: str
    byte_length: int
    sha256: str
    collected_at: str


@dataclass(frozen=True)
class AuditEvent:
    sequence: int
    occurred_at: str
    action: str
    detail: str
    previous_hash: str
    event_hash: str


def _event_hash(
    sequence: int,
    occurred_at: str,
    action: str,
    detail: str,
    previous_hash: str,
) -> str:
    canonical = json.dumps(
        {
            "action": action,
            "detail": detail,
            "occurred_at": occurred_at,
            "previous_hash": previous_hash,
            "sequence": sequence,
        },
        sort_keys=True,
        separators=(",", ":"),
    )
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def validate_audit(
    events: tuple[AuditEvent, ...], *, expected_head: str | None = None
) -> bool:
    """Check a chain, and optionally that it still ends where it used to.

    Chaining detects a changed or inserted event: every later hash depends on it. It
    cannot detect a removed tail, because any prefix of a valid chain is itself a
    valid chain, so an attacker who deletes the last events leaves nothing to catch.
    Passing ``expected_head`` closes that, provided the head was recorded somewhere
    the attacker does not control: a monitoring system, a trusted timestamp, or a
    separate append-only store. Retaining it next to the log proves nothing.
    """

    previous_hash = "GENESIS"
    for expected_sequence, event in enumerate(events, start=1):
        if event.sequence != expected_sequence or event.previous_hash != previous_hash:
            return False
        expected_hash = _event_hash(
            event.sequence,
            event.occurred_at,
            event.action,
            event.detail,
            event.previous_hash,
        )
        if event.event_hash != expected_hash:
            return False
        previous_hash = event.event_hash
    if expected_head is not None and previous_hash != expected_head:
        return False
    return True


class Incident:
    """Enforce containment before recovery and retain tamper-evident metadata."""

    def __init__(
        self,
        identifier: str,
        summary: str,
        *,
        clock: Callable[[], datetime] = lambda: datetime.now(timezone.utc),
    ) -> None:
        if not identifier.strip() or not summary.strip():
            raise ValueError("identifier and summary are required")
        self.identifier = identifier
        self.summary = summary
        self.state = IncidentState.DETECTED
        self.evidence: list[Evidence] = []
        self.events: list[AuditEvent] = []
        self._clock = clock
        self._operation_keys: set[str] = set()
        self._append("detected", summary)

    def preserve_evidence(
        self,
        operation_key: str,
        name: str,
        media_type: str,
        content: bytes,
    ) -> bool:
        """Record that evidence existed, without becoming a second copy of it.

        Only a digest, size, media type, and timestamp are retained. Copying the
        leaked data into the incident record to prove the leak spreads it into a
        system with different access control and a longer retention period.
        """

        if not name.strip() or not media_type.strip():
            raise ValueError("evidence name and media type are required")
        if not self._claim(operation_key):
            return False
        item = Evidence(
            name,
            media_type,
            len(content),
            hashlib.sha256(content).hexdigest(),
            self._now(),
        )
        self.evidence.append(item)
        self._append("evidence_preserved", f"{name} sha256={item.sha256}")
        return True

    def contain(self, operation_key: str, control: str) -> bool:
        """Stop the bleeding. Requires a named control, not an intention."""

        self._require_state(IncidentState.DETECTED)
        if not control.strip():
            raise ValueError("a concrete containment control is required")
        if not self._claim(operation_key):
            return False
        self.state = IncidentState.CONTAINED
        self._append("contained", control)
        return True

    def eradicate(
        self,
        operation_key: str,
        root_cause: str,
        regression_test: str,
    ) -> bool:
        """Remove the cause. The regression test is required because without one,
        the only evidence the cause is gone is that nobody has triggered it since.
        """

        self._require_state(IncidentState.CONTAINED)
        if not root_cause.strip() or not regression_test.strip():
            raise ValueError("root cause and regression test are required")
        if not self._claim(operation_key):
            return False
        self.state = IncidentState.ERADICATED
        self._append("eradicated", f"root_cause={root_cause}; test={regression_test}")
        return True

    def recover(self, operation_key: str, *, release_gate_passed: bool) -> bool:
        """Restore service, only behind a passing gate.

        The gate is a parameter rather than a flag someone sets on the incident, so
        restoring service means pointing at a specific evaluation that passed.
        Recovering on the belief that it is fixed is how an incident happens twice.
        """

        self._require_state(IncidentState.ERADICATED)
        if not release_gate_passed:
            raise ValueError("recovery requires a passing release gate")
        if not self._claim(operation_key):
            return False
        self.state = IncidentState.RECOVERED
        self._append("recovered", "release gate passed")
        return True

    def close(self, operation_key: str, postmortem: str, owner: str) -> bool:
        """Close with a named owner, since a systemic action nobody owns is a wish."""

        self._require_state(IncidentState.RECOVERED)
        if not postmortem.strip() or not owner.strip():
            raise ValueError("postmortem and follow-up owner are required")
        if not self._claim(operation_key):
            return False
        self.state = IncidentState.CLOSED
        self._append("closed", f"postmortem={postmortem}; owner={owner}")
        return True

    @property
    def head_hash(self) -> str:
        """The current end of the chain, for anchoring outside this object."""

        return self.events[-1].event_hash if self.events else "GENESIS"

    def _claim(self, operation_key: str) -> bool:
        if not operation_key.strip():
            raise ValueError("operation_key is required for replay safety")
        if operation_key in self._operation_keys:
            return False
        self._operation_keys.add(operation_key)
        return True

    def _require_state(self, expected: IncidentState) -> None:
        if self.state is not expected:
            raise RuntimeError(
                f"incident must be {expected.value}; current state is {self.state.value}"
            )

    def _now(self) -> str:
        return self._clock().astimezone(timezone.utc).isoformat()

    def _append(self, action: str, detail: str) -> None:
        sequence = len(self.events) + 1
        occurred_at = self._now()
        previous_hash = self.events[-1].event_hash if self.events else "GENESIS"
        self.events.append(
            AuditEvent(
                sequence,
                occurred_at,
                action,
                detail,
                previous_hash,
                _event_hash(sequence, occurred_at, action, detail, previous_hash),
            )
        )
