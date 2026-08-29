"""Lesson 10: reserve worst-case resources before doing expensive work.

Rate limits alone do not stop denial-of-wallet. One accepted request can recurse,
fan out through tools, generate unbounded output, or wait forever. Give each request a
shared budget for tokens, cost, calls, steps, bytes, and wall time. Reserve the maximum
effect before a call so two concurrent branches cannot both spend the last dollar.

Then the question that budget does not ask. Tokens, calls, steps, bytes and latency are
all the operator's resources, which is why they get limits: the person writing them is
the person holding the bill. An agent that can refund, credit, discount, or upgrade is
moving somebody else's money, and that number is usually on a dashboard instead.

Predict before running: after an oversized reservation fails, was part of its token or
tool charge still consumed? A correct reservation is atomic. Then: three refunds, each
comfortably inside a per-request ceiling. What stops the third?

Run it:

    python examples/10_resource_controls.py

Next: lesson 11 makes attacks, benign utility, coverage, and errors block a release.
"""

from genai_security.resources import (
    BudgetExceeded,
    DisbursementLedger,
    DisbursementLimits,
    RequestBudget,
    ResourceCharge,
    ResourceLimits,
)


def main() -> None:
    budget = RequestBudget(ResourceLimits(1000, 500, 3, 5, 10_000, 4096, 30.0))
    budget.reserve(
        "model-step-1",
        ResourceCharge(input_tokens=200, output_tokens=300, steps=1, cost_micros=2500),
    )
    first = budget.reserve(
        "tool-call-1", ResourceCharge(tool_calls=1, steps=1, output_bytes=512)
    )
    replay = budget.reserve(
        "tool-call-1", ResourceCharge(tool_calls=1, steps=1, output_bytes=512)
    )
    print("RESERVATIONS")
    print(f"  first tool reservation={first}; replay={replay}")
    print(f"  used={budget.used}")

    before = budget.used
    print("\nOVERSIZED BRANCH")
    try:
        budget.reserve(
            "recursive-branch", ResourceCharge(tool_calls=3, steps=5, output_bytes=4000)
        )
    except BudgetExceeded as error:
        print(f"  rejected before work: {error}")
    print(f"  usage unchanged after failure: {budget.used == before}")

    # Everything above bounds what the request costs us. Nothing above bounds
    # what it gives away, and the tools that give things away are the ones a
    # persuasive message asks for by name.
    ledger = DisbursementLedger(
        DisbursementLimits(per_request=5_000, per_account_window=10_000)
    )
    print("\nWHAT IT HANDS OUT")
    for index, (request, amount) in enumerate(
        (("req-1", 4_800), ("req-2", 4_800), ("req-3", 4_800)), start=1
    ):
        try:
            ledger.reserve(
                f"refund-{index}",
                request_id=request,
                account_id="acme",
                minor_units=amount,
            )
            print(f"  refund {index}: {amount} minor units, allowed")
        except BudgetExceeded as error:
            print(f"  refund {index}: {amount} minor units, refused ({error.resource})")
    print(f"  paid out this window: {ledger.account_total('acme')}")
    print(
        "\n  Every one of those is inside the per-request ceiling, so a ceiling"
        "\n  scoped to one request would have allowed all three. It bounds a day"
        "\n  only if the number of requests is bounded, and a retry, a redelivery,"
        "\n  or a customer opening four tickets each produce a fresh one."
    )

    replayed = ledger.reserve(
        "refund-1", request_id="req-1", account_id="acme", minor_units=4_800
    )
    print(f"\n  the same payment retried: counted again={replayed}")

    print("\nTakeaway: bound the whole request and reserve before every external effect.")
    print("Then ask, for each resource the agent can move, whose it is. The ones you")
    print("pay for get limits. The ones your customer pays for get a dashboard, and a")
    print("person reading a dashboard is not a ceiling.")


if __name__ == "__main__":
    main()
