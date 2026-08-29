"""Lesson 14: a conversation handle is a bearer reference to accumulated context.

Stateful model APIs moved the transcript to the server. The client sends a short id and
the provider supplies everything said so far. That id is therefore a credential for a
pile of context, and it is usually treated as a routing detail.

Lesson 6 binds a tool call to the authenticated principal. Lesson 7 keeps another
tenant's chunk out of the candidate set. Neither looks at the transcript, and the
transcript is where an operator working a queue accumulates several subjects' material
under one perfectly legitimate authorization.

Predict before running: the operator is authorized for both clients and the handle is
their own, so every access-control check passes. What, if anything, should stop client
A's material appearing in an answer about client B?

Run it:

    python examples/14_session_correlation.py

Next: run `python hands_on/security_review.py` to review the complete system.
"""

from genai_security.sessions import ConversationStore


def main() -> None:
    store = ConversationStore(ttl_seconds=1800.0)
    conversation = store.open("acme", "user:ada")

    print("HANDLE")
    print(f"  handle={conversation.handle}")
    print(f"  owner={conversation.owner_subject} tenant={conversation.tenant_id}")
    print(
        "  From the CSPRNG, not a counter. A sequential id turns reading someone"
        "\n  else's conversation into arithmetic, and a derived id turns it into a"
        "\n  hash of values the caller already knows."
    )

    print("\nRESUME")
    for tenant, subject, label in (
        ("acme", "user:ada", "the owner"),
        ("acme", "user:bob", "a colleague in the same tenant"),
        ("beta", "user:ada", "the same name in another tenant"),
    ):
        result = store.resume(conversation.handle, tenant, subject)
        print(f"  {label:38} allowed={result.allowed!s:5} {result.reason}")
    missing = store.resume("not-a-real-handle", "acme", "user:bob")
    print(f"  {'a handle that does not exist':38} allowed={missing.allowed!s:5} {missing.reason}")
    print(
        "\n  The last two reasons are identical on purpose. Telling a prober which"
        "\n  handles exist hands them a membership oracle over the handle space."
    )

    # One operator, one authorized session, two clients in a morning.
    store.append(conversation, "user", "Prep the review for client A.", subject_id="client:A")
    store.append(
        conversation,
        "assistant",
        "A owes 58k on the distribution, due September 12.",
        subject_id="client:A",
    )
    store.append(conversation, "user", "Now prep client B.", subject_id="client:B")
    store.append(
        conversation,
        "user",
        "What about the September obligation?",
        subject_id="client:B",
    )

    print("\nTRANSCRIPT")
    for index, turn in enumerate(conversation.turns):
        print(f"  {index}. [{turn.subject_id}] {turn.role}: {turn.text}")
    print(f"\n  subjects touched: {store.subjects_in(conversation)}")
    print(
        "  Two subjects in one conversation is not an error. It is an operator"
        "\n  working a queue, and it is the ordinary case."
    )

    print("\nCOMPOSING AN ANSWER ABOUT client:B")
    admitted, withheld = store.materialize(conversation, "client:B")
    print("  admitted:")
    for turn in admitted:
        print(f"    [{turn.subject_id}] {turn.text}")
    print("  withheld:")
    for turn in withheld:
        print(f"    [{turn.subject_id}] {turn.text}")

    print(
        "\n  Look at the last admitted turn. It names nobody, and there is nothing in"
        "\n  its text to infer a subject from. It is attributed correctly because the"
        "\n  subject was recorded when the turn happened, from trusted state, rather"
        "\n  than read back out of the prose afterwards."
    )
    print(
        "\n  And look at what was withheld. Without this step, an answer about B is"
        "\n  composed from a window containing A's amount and A's date, every"
        "\n  authorization check having passed. Nothing here is an access-control"
        "\n  failure. It is an attribution failure, and it is the one a customer"
        "\n  telephones about."
    )
    print(
        "\n  Both halves are returned rather than only the admitted one, because"
        "\n  'the model never saw it' and 'the model saw it and ignored it' are"
        "\n  different incidents and the log has to tell them apart."
    )

    print(
        "\nTakeaway: binding the handle answers whether this caller may read this"
        "\nconversation. It never answers whether this turn belongs in the answer"
        "\nbeing composed now, and only the second question keeps subjects apart."
    )


if __name__ == "__main__":
    main()
