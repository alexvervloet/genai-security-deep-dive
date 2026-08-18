"""Lesson 10: reserve worst-case resources before doing expensive work.

Rate limits alone do not stop denial-of-wallet. One accepted request can recurse,
fan out through tools, generate unbounded output, or wait forever. Give each request a
shared budget for tokens, cost, calls, steps, bytes, and wall time. Reserve the maximum
effect before a call so two concurrent branches cannot both spend the last dollar.

Predict before running: after an oversized reservation fails, was part of its token or
tool charge still consumed? A correct reservation is atomic.

Run it:

    python examples/10_resource_controls.py

Next: lesson 11 makes attacks, benign utility, coverage, and errors block a release.
"""

from genai_security.resources import (
    BudgetExceeded,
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
    print("\nTakeaway: bound the whole request and reserve before every external effect.")


if __name__ == "__main__":
    main()
