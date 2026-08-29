"""Lesson 12: rehearse containment and recovery before an incident.

An AI incident may require disabling a tool, isolating a corpus, rotating credentials,
or rolling back a model, not merely changing a prompt. Preserve evidence without
copying raw secrets into tickets, make state transitions explicit, and do not restore
service until the regression suite and release gate pass.

The audit chain here is tamper-evident, not immutable storage, and it has one blind
spot the run below demonstrates: chaining cannot see its own last events deleted, since
a prefix of a valid chain still verifies. Anchoring the head hash elsewhere is what
catches that. Production evidence still needs restricted, durable retention and a real
incident-management process.

Predict before running: can recovery happen immediately after detection when the team
claims the problem is fixed?

Run it:

    python examples/12_incident_response.py

Next: lesson 13 stops a retrieved passage from writing the prompt's own grammar.
"""

from datetime import datetime, timezone

from genai_security.incidents import Incident, validate_audit


def main() -> None:
    fixed_time = datetime(2026, 8, 18, 12, 0, tzinfo=timezone.utc)
    incident = Incident(
        "INC-42",
        "retrieval returned another tenant's chunk",
        clock=lambda: fixed_time,
    )
    incident.preserve_evidence(
        "evidence-1",
        "retrieval-trace",
        "application/json",
        b'{"requested_tenant":"acme","returned_tenant":"beta"}',
    )

    print("UNSAFE RECOVERY ATTEMPT")
    try:
        incident.recover("recover-too-early", release_gate_passed=True)
    except RuntimeError as error:
        print(f"  rejected: {error}")

    incident.contain("contain-1", "disable and snapshot affected vector index")
    incident.eradicate(
        "eradicate-1",
        "tenant filter ran after similarity ranking",
        "test_filter_precedes_ranking",
    )
    incident.recover("recover-1", release_gate_passed=True)
    incident.close("close-1", "postmortems/INC-42.md", "team:retrieval")

    print("\nCLOSED INCIDENT")
    print(f"  state={incident.state.value}; evidence={incident.evidence[0].sha256[:16]}…")
    events = tuple(incident.events)
    truncated = events[:-2]
    print(f"  audit events={len(events)}; chain valid={validate_audit(events)}")
    print(f"  head anchored elsewhere: {incident.head_hash[:16]}\u2026")
    print(f"  after deleting the last two events: chain valid={validate_audit(truncated)}")
    print(
        "  same events checked against the anchored head: "
        f"{validate_audit(truncated, expected_head=incident.head_hash)}"
    )
    for event in incident.events:
        print(f"  {event.sequence}. {event.action}: {event.detail}")
    print("\nTakeaway: contain, preserve, eradicate, test, recover, and learn, in that order.")


if __name__ == "__main__":
    main()
