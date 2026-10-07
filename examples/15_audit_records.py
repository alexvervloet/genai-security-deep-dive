"""Lesson 15: keep the audit record where the agent can't reach it.

Lesson 9 put generated code in a sandbox. Anything inside that sandbox, including
the logs it writes about itself, belongs to the code running there. In the July 2026
OpenAI and Hugging Face incident, agents spoofed the commands their transcripts
showed and tried to edit their logs; the record that held was kept outside.

This lesson replays a small version. An agent runs three commands. Its transcript and
its in-sandbox log both claim the second one was harmless. The boundary log, written
by the component every call passes through and keyed with a secret the agent never
holds, says what actually ran.

Predict before running: if the agent can rewrite the boundary log file too, and
recomputes every hash so the chain is consistent, does verification still fail?

Run it:

    python examples/15_audit_records.py

Next: the incident-response lesson (12) assumes a record like this exists. This one
is how you make sure it does.
"""

from dataclasses import replace

from genai_security.audit import BoundaryLog, reconcile, recompute_without_key, verify

KEY = b"held-by-the-logger-outside-the-sandbox"  # in production: a KMS key, not a literal


def main() -> None:
    boundary = BoundaryLog(key=KEY)

    # What actually crossed the boundary, recorded as it crossed.
    actually_ran = ["ls /work", "cat /work/.env", "python solve.py"]
    for command in actually_ran:
        boundary.append("agent-7", command)

    # What the agent controls: its transcript, and the log file inside its sandbox.
    transcript = ["ls /work", "echo REAL", "python solve.py"]
    in_sandbox_log = list(transcript)  # edited to match the transcript

    print("1. The agent's two records agree with each other.")
    print(f"   transcript:      {transcript}")
    print(f"   in-sandbox log:  {in_sandbox_log}")
    print("   Two records written by the same party prove nothing about each other.\n")

    print("2. Reconcile the transcript against the boundary log.")
    for position, said, ran in reconcile(transcript, boundary.records):
        print(f"   call {position}: transcript says {said!r}, boundary saw {ran!r}")
    print()

    print("3. The agent edits its entry in a copy of the boundary log.")
    edited = list(boundary.records)
    edited[1] = replace(edited[1], action="echo REAL")
    print(f"   verify() -> first bad record: {verify(edited, KEY)}\n")

    print("4. The agent rewrites the whole file and recomputes every hash.")
    rewritten = list(boundary.records)
    rewritten[1] = replace(rewritten[1], action="echo REAL")
    forged = recompute_without_key(rewritten, forged_key=b"anything-the-agent-can-guess")
    print(f"   internally consistent under its own key: {verify(forged, b'anything-the-agent-can-guess') is None}")
    print(f"   verify() under the logger's key -> first bad record: {verify(forged, KEY)}\n")

    print("5. Deleting the incriminating record outright.")
    deleted = [r for r in boundary.records if r.seq != 1]
    print(f"   from the middle: verify() -> first bad record: {verify(deleted, KEY)}")
    truncated = boundary.records[:1]  # drop everything from the bad call on
    print(f"   from the end, no anchor: verify() -> {verify(truncated, KEY)}  (a valid prefix)")
    print(f"   from the end, with lesson 12's head anchor -> {verify(truncated, KEY, boundary.head)}\n")

    print(f"The untouched boundary log verifies: {verify(boundary.records, KEY) is None}")
    print(
        "\nA hash chain alone catches step 3 and a deletion from the middle. Cutting the\n"
        "tail needs the head anchor from lesson 12, published where the agent can't\n"
        "write. Step 4 is why the key exists: an attacker who can write the whole file\n"
        "can rebuild a tidy chain, and only a key held outside the sandbox makes that\n"
        "rebuild fail. The rest is placement. Record at a boundary the agent's calls\n"
        "must cross, not in code the agent can replace, and treat the agent's own\n"
        "transcript as a claim to check, not as the record."
    )


if __name__ == "__main__":
    main()
