from __future__ import annotations

import unittest

from genai_security.resources import (
    BudgetExceeded,
    DisbursementLedger,
    DisbursementLimits,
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


class DisbursementTests(unittest.TestCase):
    """Ceilings on what the agent gives away, as opposed to what it costs."""

    def setUp(self) -> None:
        self.clock = FakeClock()
        self.ledger = DisbursementLedger(
            DisbursementLimits(per_request=5_000, per_account_window=10_000),
            clock=self.clock,
        )

    def _refund(self, reservation: str, request: str, amount: int) -> bool:
        return self.ledger.reserve(
            reservation, request_id=request, account_id="acme", minor_units=amount
        )

    def test_one_request_cannot_exceed_its_own_ceiling(self) -> None:
        with self.assertRaises(BudgetExceeded) as caught:
            self._refund("r1", "req-1", 6_000)
        self.assertEqual(caught.exception.resource, "per_request")

    def test_the_ceiling_counts_across_calls_within_one_request(self) -> None:
        """Two payments that each fit, and together do not."""
        self._refund("r1", "req-1", 3_000)
        with self.assertRaises(BudgetExceeded):
            self._refund("r2", "req-1", 3_000)

    def test_a_per_request_ceiling_does_not_bound_a_day(self) -> None:
        """The reason there are two ceilings.

        Each of these is comfortably inside the per-request limit, so a ceiling
        scoped to one request allows all of them. Nothing bounds the number of
        requests: a retry, a redelivery, or a customer opening four tickets each
        produce a fresh one.
        """
        self.assertTrue(self._refund("r1", "req-1", 4_800))
        self.assertTrue(self._refund("r2", "req-2", 4_800))
        with self.assertRaises(BudgetExceeded) as caught:
            self._refund("r3", "req-3", 4_800)
        self.assertEqual(caught.exception.resource, "per_account_window")
        self.assertEqual(self.ledger.account_total("acme"), 9_600)

    def test_a_refused_payment_moves_neither_counter(self) -> None:
        self._refund("r1", "req-1", 4_800)
        with self.assertRaises(BudgetExceeded):
            self._refund("r2", "req-2", 9_000)
        self.assertEqual(self.ledger.account_total("acme"), 4_800)
        self.assertEqual(self.ledger.request_total("req-2"), 0)

    def test_a_retried_payment_is_counted_once(self) -> None:
        """A retry must neither pay twice nor charge the ceiling twice. The
        second would refuse a later payment the account was entitled to."""
        self.assertTrue(self._refund("r1", "req-1", 4_800))
        self.assertFalse(self._refund("r1", "req-1", 4_800))
        self.assertEqual(self.ledger.account_total("acme"), 4_800)

    def test_one_account_does_not_spend_another_accounts_ceiling(self) -> None:
        self._refund("r1", "req-1", 4_800)
        self.ledger.reserve(
            "r2", request_id="req-2", account_id="beta", minor_units=4_800
        )
        self.assertEqual(self.ledger.account_total("acme"), 4_800)
        self.assertEqual(self.ledger.account_total("beta"), 4_800)

    def test_the_window_rolls_forward(self) -> None:
        self._refund("r1", "req-1", 4_800)
        self._refund("r2", "req-2", 4_800)
        self.assertEqual(self.ledger.account_total("acme"), 9_600)
        self.clock.now += 86_401
        self.assertEqual(self.ledger.account_total("acme"), 0)
        self.assertTrue(self._refund("r3", "req-3", 4_800))

    def test_an_old_requests_total_does_not_haunt_a_reused_id(self) -> None:
        """Both totals come from the same rows and age out together, so a
        long-lived ledger does not keep a per-request tally forever."""
        self._refund("r1", "req-1", 4_800)
        self.clock.now += 86_401
        self.assertEqual(self.ledger.request_total("req-1"), 0)

    def test_limits_must_be_finite(self) -> None:
        """The NaN hole that RequestBudget already closed, closed here too: every
        comparison below is ordered, and an ordered comparison against NaN is
        False, so a NaN ceiling accepts every payment forever."""
        with self.assertRaises(ValueError):
            DisbursementLedger(
                DisbursementLimits(per_request=float("nan"), per_account_window=10)
            )
        with self.assertRaises(ValueError):
            DisbursementLedger(
                DisbursementLimits(per_request=10, per_account_window=float("inf"))
            )

    def test_a_reservation_needs_an_id_a_request_and_an_account(self) -> None:
        with self.assertRaises(ValueError):
            self.ledger.reserve(
                "  ", request_id="req-1", account_id="acme", minor_units=1
            )
        with self.assertRaises(ValueError):
            self.ledger.reserve("r1", request_id="", account_id="acme", minor_units=1)
        with self.assertRaises(ValueError):
            self.ledger.reserve("r1", request_id="req-1", account_id="", minor_units=1)

    def test_a_negative_payment_is_refused(self) -> None:
        """Otherwise a payout of -1 credits the ceiling and buys room for the
        next one."""
        with self.assertRaises(ValueError):
            self._refund("r1", "req-1", -1)
