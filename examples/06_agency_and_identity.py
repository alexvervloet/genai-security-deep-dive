"""Lesson 6: make the model propose; make trusted code authorize.

A tool schema constrains syntax, not authority. The application must derive subject,
tenant, and roles from an authenticated session; enforce least privilege; reserve
write idempotency; and bind human approval to the exact irreversible operation.

Binding is not freshness. An approval tied to one subject, tenant, tool, and key
cannot be aimed anywhere else, and can still be presented again at the same target,
which is what an agent in a loop does by construction. So the approval also carries a
server-issued challenge that is spent on use.

Predict before running: if the model includes `tenant_id=competitor`, will trusted
code overwrite it or reject the entire request? Rejection makes the attack observable.
Then: the second delete below reuses an approval that just succeeded. Allowed?

Run it:

    python examples/06_agency_and_identity.py

Next: lesson 7 applies the same trusted identity before vector ranking and caching.
"""

from genai_security.capabilities import (
    Approval,
    CapabilityBroker,
    Principal,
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
    print("\nTakeaway: model intent proposes an effect; authenticated policy grants it,")
    print("once, for a bounded time, against a ticket the model could not have written.")


if __name__ == "__main__":
    main()
