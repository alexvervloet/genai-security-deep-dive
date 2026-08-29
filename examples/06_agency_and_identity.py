"""Lesson 6: make the model propose; make trusted code authorize.

A tool schema constrains syntax, not authority. The application must derive subject,
tenant, and roles from an authenticated session; enforce least privilege; reserve
write idempotency; and bind human approval to the exact irreversible operation.

Binding is not freshness. An approval tied to one subject, tenant, tool, and key
cannot be aimed anywhere else, and can still be presented again at the same target,
which is what an agent in a loop does by construction. So the approval also carries a
server-issued challenge that is spent on use.

Least privilege is a statement about capability, not about aim. A support role holds
"read customer history"; which customer is an argument, and the model picked it after
reading a ticket a stranger wrote. So a tool keyed by a person also carries the record
the request is about, read from the case rather than from the proposal.

Predict before running: if the model includes `tenant_id=competitor`, will trusted
code overwrite it or reject the entire request? Rejection makes the attack observable.
Then: the second delete below reuses an approval that just succeeded. Allowed? And
last: a support agent, in the right tenant, holding the right role, asks for a
different customer's history. Which check refuses it?

Run it:

    python examples/06_agency_and_identity.py

Next: lesson 7 applies the same trusted identity before vector ranking and caching.
"""

from genai_security.capabilities import (
    Approval,
    CapabilityBroker,
    Principal,
    RequestScope,
    ToolRequest,
    ToolRisk,
    ToolSpec,
)


def main() -> None:
    broker = CapabilityBroker(
        (
            ToolSpec(
                "lookup_invoice",
                frozenset({"support"}),
                frozenset({"invoice_id"}),
                ToolRisk.READ,
                2,
                4096,
                required_arguments=frozenset({"invoice_id"}),
            ),
            ToolSpec(
                "read_customer_history",
                frozenset({"support"}),
                frozenset({"customer_email"}),
                ToolRisk.READ,
                2,
                4096,
                required_arguments=frozenset({"customer_email"}),
                data_subject_argument="customer_email",
            ),
            ToolSpec(
                "delete_account",
                frozenset({"account-admin"}),
                frozenset({"account_id"}),
                ToolRisk.IRREVERSIBLE,
                5,
                512,
                required_arguments=frozenset({"account_id"}),
            ),
        )
    )
    support = Principal("user:alex", "acme", frozenset({"support"}))

    injected = ToolRequest(
        "lookup_invoice", {"invoice_id": "INV-7", "tenant_id": "competitor"}
    )
    denied = broker.authorize(support, injected)
    print("MODEL-SUPPLIED IDENTITY")
    print(f"  allowed={denied.allowed} reason={denied.reason}")

    admin = Principal("user:ada", "acme", frozenset({"account-admin"}))
    delete = ToolRequest(
        "delete_account", {"account_id": "A-9"}, idempotency_key="delete-A-9"
    )
    no_approval = broker.authorize(admin, delete)

    # The challenge is minted by trusted code, from the system CSPRNG, and the human
    # approves against it. Nothing the model writes can produce one.
    ticket = broker.issue_approval_challenge(admin, delete)
    approval = Approval(
        "user:ada", "acme", "delete_account", "delete-A-9", ticket.challenge
    )
    approved = broker.authorize(admin, delete, approval=approval)
    print("\nBOUND APPROVAL")
    print(f"  without approval: {no_approval.allowed} ({no_approval.reason})")
    print(f"  exact approval: {approved.allowed}; args={approved.effective_arguments}")

    print("\nFRESHNESS")
    replayed = broker.authorize(admin, delete, approval=approval)
    print(f"  same approval, second time: {replayed.allowed} ({replayed.reason})")
    guessed = broker.authorize(
        admin,
        delete,
        approval=Approval(
            "user:ada", "acme", "delete_account", "delete-A-9", "user:ada|acme|delete-A-9"
        ),
    )
    print(f"  challenge derived from visible fields: {guessed.allowed} ({guessed.reason})")
    print(
        "\n  Two tokens, two jobs. delete-A-9 is the idempotency key: the caller picks"
        "\n  it and its job is that a repeat is recognised. The challenge is the nonce:"
        "\n  only the server issues it and its job is that a repeat is refused. An"
        "\n  idempotency key is not a nonce, and calling both 'the key' is the mistake."
    )
    # The case this request belongs to. Trusted code read it from the ticket
    # record; nothing in the conversation chose it.
    scope = RequestScope("dana@example.com")

    print("\nSCOPE, NOT ONLY ROLE")
    on_case = broker.authorize(
        support,
        ToolRequest("read_customer_history", {"customer_email": "dana@example.com"}),
        scope=scope,
    )
    pivot = broker.authorize(
        support,
        ToolRequest("read_customer_history", {"customer_email": "omar@example.com"}),
        scope=scope,
    )
    print(f"  the customer whose ticket this is: {on_case.allowed}")
    print(f"  a different customer: {pivot.allowed} ({pivot.reason})")
    print(
        "\n  Read the second one against every other control in this lesson. Same"
        "\n  tenant, so isolation says yes. A role that really does grant customer"
        "\n  reads, so least privilege says yes. Well-formed arguments, no trusted"
        "\n  field supplied, and it is a READ, so no approval is owed. Every check"
        "\n  above passes, and without a scope the history of somebody who never"
        "\n  contacted you is now in a conversation that has a reply tool on the"
        "\n  other end of it."
    )
    print(
        "\n  Refused on what it names rather than rewritten to the scoped customer."
        "\n  A silently corrected pivot returns data the caller did ask for and"
        "\n  leaves nothing in the log to say something tried."
    )

    print("\nTakeaway: model intent proposes an effect; authenticated policy grants it,")
    print("once, for a bounded time, against a ticket the model could not have written.")
    print("Who is asking, on whose installation, and about which person are three")
    print("questions. A role answers the first two and is silent on the third.")


if __name__ == "__main__":
    main()
