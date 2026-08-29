from __future__ import annotations

import unittest

from genai_security.resources import (
    BudgetExceeded,
    RequestBudget,
    ResourceCharge,
    ResourceLimits,
)


class FakeClock:
    def __init__(self) -> None:
        self.now = 100.0

    def __call__(self) -> float:
        return self.now


class ResourceBudgetTests(unittest.TestCase):
    def setUp(self) -> None:
        self.clock = FakeClock()
        self.budget = RequestBudget(
            ResourceLimits(1000, 500, 3, 5, 10_000, 4096, 10.0),
            clock=self.clock,
        )

    def test_non_finite_limits_are_refused(self) -> None:
        # Every guard in RequestBudget is an ordered comparison, and every
        # ordered comparison against NaN is False. A NaN limit used to pass
        # validation and then lose every comparison in reserve(), leaving the
        # budget unbounded: the control switched itself off rather than failing.
        nan = float("nan")
        inf = float("inf")
        for limits in (
            ResourceLimits(1000, 500, 3, 5, nan, 4096, 10.0),
            ResourceLimits(inf, 500, 3, 5, 10_000, 4096, 10.0),
            ResourceLimits(1000, 500, 3, 5, 10_000, 4096, nan),
        ):
            with self.assertRaisesRegex(ValueError, "finite"):
                RequestBudget(limits)

    def test_a_nan_limit_would_have_accepted_every_charge(self) -> None:
        # The failure the guard above prevents, stated as the arithmetic that
        # caused it. Without the finiteness check these comparisons are the
        # whole story.
        nan = float("nan")
        self.assertFalse(nan < 0)
        self.assertFalse(nan <= 0)
        self.assertFalse(10**9 > nan)

    def test_reserve_worst_case_before_the_call(self) -> None:
        accepted = self.budget.reserve(
            "model-1",
            ResourceCharge(
                input_tokens=200,
                output_tokens=300,
                steps=1,
                cost_micros=2500,
            ),
        )
        self.assertTrue(accepted)
        self.assertEqual(self.budget.used.output_tokens, 300)

    def test_replay_of_same_reservation_is_a_noop(self) -> None:
        charge = ResourceCharge(tool_calls=1, steps=1, output_bytes=512)
        self.assertTrue(self.budget.reserve("tool-1", charge))
        self.assertFalse(self.budget.reserve("tool-1", charge))
        self.assertEqual(self.budget.used.tool_calls, 1)

    def test_rejected_charge_does_not_partially_mutate_usage(self) -> None:
        before = self.budget.used
        with self.assertRaisesRegex(BudgetExceeded, "output_bytes"):
            self.budget.reserve("huge-tool", ResourceCharge(output_bytes=5000))
        self.assertEqual(self.budget.used, before)
        self.assertEqual(self.budget.reservations, 0)

    def test_tool_and_step_limits_stop_recursive_agent_work(self) -> None:
        self.budget.reserve("a", ResourceCharge(tool_calls=2, steps=4))
        with self.assertRaisesRegex(BudgetExceeded, "steps"):
            self.budget.reserve("b", ResourceCharge(tool_calls=1, steps=2))

    def test_deadline_stops_work_even_when_token_budget_remains(self) -> None:
        self.clock.now = 111.0
        with self.assertRaisesRegex(BudgetExceeded, "wall_seconds"):
            self.budget.reserve("late", ResourceCharge(input_tokens=1))


if __name__ == "__main__":
    unittest.main()
