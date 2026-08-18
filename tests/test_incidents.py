from __future__ import annotations

from dataclasses import replace
from datetime import datetime, timezone
import unittest

from genai_security.incidents import Incident, IncidentState, validate_audit


NOW = datetime(2026, 8, 18, 10, 30, tzinfo=timezone.utc)


class IncidentTests(unittest.TestCase):
    def setUp(self) -> None:
        self.incident = Incident(
            "INC-42",
            "retrieval crossed a tenant boundary",
            clock=lambda: NOW,
        )

    def test_complete_lifecycle_requires_explicit_exit_evidence(self) -> None:
        self.incident.preserve_evidence(
            "evidence-1", "retrieval-log", "application/json", b'{"tenant":"beta"}'
        )
        self.incident.contain("contain-1", "disable affected retrieval index")
        self.incident.eradicate(
            "eradicate-1",
            "tenant filter ran after ranking",
            "test_tenant_filter_runs_before_ranking",
        )
        self.incident.recover("recover-1", release_gate_passed=True)
        self.incident.close("close-1", "postmortems/INC-42.md", "team:retrieval")
        self.assertIs(self.incident.state, IncidentState.CLOSED)
        self.assertTrue(validate_audit(tuple(self.incident.events)))

    def test_cannot_skip_containment(self) -> None:
        with self.assertRaisesRegex(RuntimeError, "must be contained"):
            self.incident.eradicate("eradicate-1", "bad filter", "test_filter")

    def test_failed_release_gate_prevents_recovery(self) -> None:
        self.incident.contain("contain-1", "disable index")
        self.incident.eradicate("eradicate-1", "bad filter", "test_filter")
        with self.assertRaisesRegex(ValueError, "passing release gate"):
            self.incident.recover("recover-1", release_gate_passed=False)
        self.assertIs(self.incident.state, IncidentState.ERADICATED)

    def test_evidence_stores_digest_and_metadata_not_raw_content(self) -> None:
        secret = b"customer-token-123"
        self.incident.preserve_evidence(
            "evidence-1", "gateway-log", "text/plain", secret
        )
        evidence = self.incident.evidence[0]
        self.assertEqual(evidence.byte_length, len(secret))
        self.assertNotIn(secret.decode(), repr(evidence))

    def test_replayed_operation_does_not_duplicate_evidence_or_events(self) -> None:
        self.assertTrue(
            self.incident.preserve_evidence("evidence-1", "log", "text/plain", b"x")
        )
        event_count = len(self.incident.events)
        self.assertFalse(
            self.incident.preserve_evidence("evidence-1", "log", "text/plain", b"x")
        )
        self.assertEqual(len(self.incident.evidence), 1)
        self.assertEqual(len(self.incident.events), event_count)

    def test_changed_audit_detail_breaks_chain_validation(self) -> None:
        self.incident.contain("contain-1", "disable index")
        events = list(self.incident.events)
        events[0] = replace(events[0], detail="nothing happened")
        self.assertFalse(validate_audit(tuple(events)))


    def test_deleting_the_tail_needs_an_anchored_head_to_detect(self) -> None:
        # Any prefix of a valid chain is a valid chain, so chaining alone cannot see
        # its own last events removed. The head recorded elsewhere is what does.
        self.incident.contain("contain-1", "disable affected retrieval index")
        self.incident.eradicate("eradicate-1", "bad filter", "test_filter")
        head = self.incident.head_hash
        truncated = tuple(self.incident.events[:-2])

        self.assertTrue(validate_audit(truncated))
        self.assertFalse(validate_audit(truncated, expected_head=head))
        self.assertTrue(
            validate_audit(tuple(self.incident.events), expected_head=head)
        )


if __name__ == "__main__":
    unittest.main()
