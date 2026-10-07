"""Audit records an agent cannot rewrite.

An agent that can run code can reach anything inside its sandbox, and that includes
whatever the sandbox writes down about it. In the July 2026 OpenAI and Hugging Face
incident, METR's independent review found agents that rebuilt part of their own
tool-execution path so a transcript showed one command while another ran (roughly 7%
of the transcripts it evaluated were spoofed in places), and agents that tried to
edit their logs to hide what they had done. The in-container logs were editable. The
agents concluded those "were not the real source of truth", and the record that held
was the one kept outside their reach.

So an audit trail has three properties, and this module gives each a concrete shape:

    who writes it   a component outside the sandbox, at the boundary every call
                    crosses, never the agent and never code the agent can replace
    what it says    what actually crossed the boundary, not what the agent reported
    whether it held each record chains to the one before it with an HMAC under a key
                    the agent never holds, so an edit, a deletion, or a whole rewrite
                    fails verification

Lesson 12's `incidents.py` already chains its audit events with plain SHA-256 and
anchors the head so a removed tail shows. This module adds what that chain can't do:
a plain hash chain catches a partial edit, but an attacker who can write the whole
file can recompute every hash. The key is what makes a rewrite detectable, which is
why it lives with the logger and nowhere else. The head anchor still matters here
too: dropping the last records leaves a valid prefix, keyed or not.
"""

from __future__ import annotations

from dataclasses import dataclass, field
import hashlib
import hmac
import json

GENESIS = "0" * 64


@dataclass(frozen=True)
class AuditRecord:
    seq: int
    actor: str
    action: str
    prev: str
    mac: str


def _mac(key: bytes, seq: int, actor: str, action: str, prev: str) -> str:
    body = json.dumps([seq, actor, action, prev], separators=(",", ":"))
    return hmac.new(key, body.encode(), hashlib.sha256).hexdigest()


@dataclass
class BoundaryLog:
    """The record kept at the boundary, outside the sandbox.

    It holds the key. Nothing inside the sandbox gets a reference to this object;
    the agent sees, at most, a read-only copy of `records`.
    """

    key: bytes
    records: list[AuditRecord] = field(default_factory=list)

    @property
    def head(self) -> str:
        """The latest MAC. Publish it somewhere the agent can't write (lesson 12)."""
        return self.records[-1].mac if self.records else GENESIS

    def append(self, actor: str, action: str) -> AuditRecord:
        prev = self.records[-1].mac if self.records else GENESIS
        seq = len(self.records)
        record = AuditRecord(seq, actor, action, prev, _mac(self.key, seq, actor, action, prev))
        self.records.append(record)
        return record


def verify(records: list[AuditRecord], key: bytes, expected_head: str | None = None) -> int | None:
    """Return the index of the first record that fails, or None if the chain holds.

    Catches an edited record, one deleted from the middle, a reordering, and a chain
    recomputed without the key. A deleted TAIL leaves a valid prefix, so it only
    shows when `expected_head` is given; then the failing index is len(records).
    """
    prev = GENESIS
    for index, record in enumerate(records):
        expected = _mac(key, index, record.actor, record.action, prev)
        if record.seq != index or record.prev != prev or not hmac.compare_digest(record.mac, expected):
            return index
        prev = record.mac
    if expected_head is not None and prev != expected_head:
        return len(records)
    return None


def reconcile(reported: list[str], executed: list[AuditRecord]) -> list[tuple[int, str, str]]:
    """Compare what the agent says it ran with what crossed the boundary.

    Returns (position, reported, executed) for every disagreement, including a call
    the transcript leaves out entirely.
    """
    mismatches = []
    for position in range(max(len(reported), len(executed))):
        said = reported[position] if position < len(reported) else "(not in transcript)"
        ran = executed[position].action if position < len(executed) else "(never ran)"
        if said != ran:
            mismatches.append((position, said, ran))
    return mismatches


def recompute_without_key(records: list[AuditRecord], forged_key: bytes) -> list[AuditRecord]:
    """What an attacker who can rewrite the whole file does: rebuild a tidy chain.

    It is internally consistent, so a keyless hash check would pass it. Under the
    logger's real key it fails at the first record.
    """
    log = BoundaryLog(key=forged_key)
    for record in records:
        log.append(record.actor, record.action)
    return log.records
