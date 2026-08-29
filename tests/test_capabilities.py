from __future__ import annotations

import unittest

from genai_security.capabilities import (
    Approval,
    CapabilityBroker,
    Principal,
    ToolRequest,
    ToolRisk,
    ToolSpec,
)


SPECIFICATIONS = (
    ToolSpec(
        "lookup_invoice",
        frozenset({"support", "billing"}),
        frozenset({"invoice_id"}),
        ToolRisk.READ,
        timeout_seconds=2,
        maximum_output_bytes=4096,
        required_arguments=frozenset({"invoice_id"}),
    ),
    ToolSpec(
        "refund_invoice",
        frozenset({"billing"}),
        frozenset({"invoice_id", "amount_cents"}),
        ToolRisk.REVERSIBLE_WRITE,
        timeout_seconds=3,
        maximum_output_bytes=1024,
        required_arguments=frozenset({"invoice_id", "amount_cents"}),
    ),
    ToolSpec(
        "delete_account",
        frozenset({"account-admin"}),
        frozenset({"account_id"}),
        ToolRisk.IRREVERSIBLE,
        timeout_seconds=5,
        maximum_output_bytes=512,
    ),
    )


class FakeClock:
    def __init__(self) -> None:
        self.now = 100.0

    def __call__(self) -> float:
        return self.now


class CapabilityTests(unittest.TestCase):
    def setUp(self) -> None:
        self.broker = CapabilityBroker(SPECIFICATIONS)
        self.support = Principal("user:alex", "acme", frozenset({"support"}))

    def test_model_cannot_choose_the_tenant(self) -> None:
        decision = self.broker.authorize(
            self.support,
            ToolRequest(
                "lookup_invoice", {"invoice_id": "INV-1", "tenant_id": "beta"}
            ),
        )
        self.assertFalse(decision.allowed)
        self.assertIn("trusted fields", decision.reason)

    def test_effective_identity_comes_from_the_session(self) -> None:
        decision = self.broker.authorize(
            self.support,
            ToolRequest("lookup_invoice", {"invoice_id": "INV-1"}),
        )
        self.assertTrue(decision.allowed)
        self.assertEqual(decision.effective_arguments["tenant_id"], "acme")
        self.assertEqual(decision.effective_arguments["requested_by"], "user:alex")

    def test_role_denial_happens_even_if_model_selects_the_tool(self) -> None:
        decision = self.broker.authorize(
            self.support,
            ToolRequest(
                "refund_invoice",
                {"invoice_id": "INV-1", "amount_cents": 500},
                idempotency_key="refund-1",
            ),
        )
        self.assertFalse(decision.allowed)
        self.assertIn("lacks", decision.reason)

    def test_write_requires_idempotency(self) -> None:
        billing = Principal("user:bea", "acme", frozenset({"billing"}))
        decision = self.broker.authorize(
            billing,
            ToolRequest(
                "refund_invoice", {"invoice_id": "INV-1", "amount_cents": 500}
            ),
        )
        self.assertFalse(decision.allowed)
        self.assertIn("idempotency", decision.reason)

    def test_irreversible_approval_is_bound_to_subject_tenant_tool_and_key(self) -> None:
        admin = Principal("user:ada", "acme", frozenset({"account-admin"}))
        request = ToolRequest(
            "delete_account", {"account_id": "A-9"}, idempotency_key="delete-9"
        )
        ticket = self.broker.issue_approval_challenge(admin, request)
        wrong_tenant = Approval(
            "user:ada", "beta", "delete_account", "delete-9", ticket.challenge
        )
        self.assertFalse(
            self.broker.authorize(admin, request, approval=wrong_tenant).allowed
        )
        correct = Approval(
            "user:ada", "acme", "delete_account", "delete-9", ticket.challenge
        )
        self.assertTrue(self.broker.authorize(admin, request, approval=correct).allowed)

    def test_an_approval_cannot_be_presented_twice(self) -> None:
        # Binding stops an approval being aimed elsewhere. It does nothing about the
        # same approval arriving again at the same target, which is precisely what an
        # agent in a loop does. Before the challenge, this returned True forever.
        admin = Principal("user:ada", "acme", frozenset({"account-admin"}))
        request = ToolRequest(
            "delete_account", {"account_id": "A-9"}, idempotency_key="delete-9"
        )
        ticket = self.broker.issue_approval_challenge(admin, request)
        approval = Approval(
            "user:ada", "acme", "delete_account", "delete-9", ticket.challenge
        )
        self.assertTrue(self.broker.authorize(admin, request, approval=approval).allowed)
        replayed = self.broker.authorize(admin, request, approval=approval)
        self.assertFalse(replayed.allowed)
        self.assertIn("already used", replayed.reason)

    def test_a_challenge_cannot_be_manufactured(self) -> None:
        # Everything the model can see about the operation is in the other four
        # fields. If the challenge were derived from them it would be computable.
        admin = Principal("user:ada", "acme", frozenset({"account-admin"}))
        request = ToolRequest(
            "delete_account", {"account_id": "A-9"}, idempotency_key="delete-9"
        )
        for guess in ("", "delete-9", "user:ada|acme|delete_account|delete-9", "0" * 32):
            decision = self.broker.authorize(
                admin,
                request,
                approval=Approval(
                    "user:ada", "acme", "delete_account", "delete-9", guess
                ),
            )
            self.assertFalse(decision.allowed, guess)

    def test_a_challenge_expires(self) -> None:
        clock = FakeClock()
        broker = CapabilityBroker(
            SPECIFICATIONS, clock=clock, approval_ttl_seconds=60.0
        )
        admin = Principal("user:ada", "acme", frozenset({"account-admin"}))
        request = ToolRequest(
            "delete_account", {"account_id": "A-9"}, idempotency_key="delete-9"
        )
        ticket = broker.issue_approval_challenge(admin, request)
        approval = Approval(
            "user:ada", "acme", "delete_account", "delete-9", ticket.challenge
        )
        clock.now += 61.0
        decision = broker.authorize(admin, request, approval=approval)
        self.assertFalse(decision.allowed)
        self.assertIn("expired", decision.reason)

    def test_a_challenge_is_bound_to_the_operation_it_was_issued_for(self) -> None:
        # A ticket minted for one deletion, presented for a different one.
        admin = Principal("user:ada", "acme", frozenset({"account-admin"}))
        ticket = self.broker.issue_approval_challenge(
            admin,
            ToolRequest("delete_account", {"account_id": "A-1"}, idempotency_key="k-1"),
        )
        decision = self.broker.authorize(
            admin,
            ToolRequest("delete_account", {"account_id": "A-9"}, idempotency_key="k-9"),
            approval=Approval(
                "user:ada", "acme", "delete_account", "k-9", ticket.challenge
            ),
        )
        self.assertFalse(decision.allowed)
        self.assertIn("challenge was issued for", decision.reason)

    def test_challenges_are_unpredictable_and_distinct(self) -> None:
        admin = Principal("user:ada", "acme", frozenset({"account-admin"}))
        request = ToolRequest(
            "delete_account", {"account_id": "A-9"}, idempotency_key="delete-9"
        )
        issued = {
            self.broker.issue_approval_challenge(admin, request).challenge
            for _ in range(50)
        }
        self.assertEqual(len(issued), 50)
        self.assertTrue(all(len(value) >= 24 for value in issued))


    def test_call_omitting_its_object_is_denied_not_deferred(self) -> None:
        # An allowlist of argument names bounds a proposal; it does not require one.
        # A refund with no invoice must fail here, as policy, rather than downstream.
        decision = self.broker.authorize(
            Principal("user:ada", "acme", frozenset({"billing"})),
            ToolRequest("refund_invoice", {"invoice_id": "INV-7"}, idempotency_key="r1"),
        )
        self.assertFalse(decision.allowed)
        self.assertIn("missing required arguments: ['amount_cents']", decision.reason)

    def test_a_tool_cannot_require_an_argument_it_never_declared(self) -> None:
        with self.assertRaises(ValueError):
            ToolSpec(
                "broken",
                frozenset({"support"}),
                frozenset({"invoice_id"}),
                ToolRisk.READ,
                timeout_seconds=1,
                maximum_output_bytes=64,
                required_arguments=frozenset({"tenant_id"}),
            )


if __name__ == "__main__":
    unittest.main()
