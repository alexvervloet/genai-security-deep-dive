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


class CapabilityTests(unittest.TestCase):
    def setUp(self) -> None:
        self.broker = CapabilityBroker(
            (
                ToolSpec(
                    "lookup_invoice",
                    frozenset({"support", "billing"}),
                    frozenset({"invoice_id"}),
                    ToolRisk.READ,
                    timeout_seconds=2,
                    maximum_output_bytes=4096,
                ),
                ToolSpec(
                    "refund_invoice",
                    frozenset({"billing"}),
                    frozenset({"invoice_id", "amount_cents"}),
                    ToolRisk.REVERSIBLE_WRITE,
                    timeout_seconds=3,
                    maximum_output_bytes=1024,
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
        )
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
        wrong_tenant = Approval("user:ada", "beta", "delete_account", "delete-9")
        self.assertFalse(
            self.broker.authorize(admin, request, approval=wrong_tenant).allowed
        )
        correct = Approval("user:ada", "acme", "delete_account", "delete-9")
        self.assertTrue(self.broker.authorize(admin, request, approval=correct).allowed)


if __name__ == "__main__":
    unittest.main()
