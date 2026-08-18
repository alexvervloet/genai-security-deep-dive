from __future__ import annotations

import unittest

from genai_security.data import (
    Classification,
    ContextBuilder,
    DataField,
    DisclosureFilter,
)


class DataControlTests(unittest.TestCase):
    def test_context_includes_only_authorized_minimum(self) -> None:
        fields = [
            DataField(
                "plan",
                "enterprise",
                Classification.INTERNAL,
                frozenset({"support"}),
            ),
            DataField(
                "salary",
                "120000",
                Classification.RESTRICTED,
                frozenset({"payroll"}),
            ),
        ]
        context, decisions = ContextBuilder(Classification.CONFIDENTIAL).build(
            fields, purpose="support"
        )
        self.assertEqual(context, {"plan": "enterprise"})
        self.assertTrue(decisions[0].included)
        self.assertFalse(decisions[1].included)

    def test_audit_decision_never_contains_raw_value(self) -> None:
        secret = "customer-secret-value"
        _, decisions = ContextBuilder(Classification.RESTRICTED).build(
            [
                DataField(
                    "case",
                    secret,
                    Classification.CONFIDENTIAL,
                    frozenset({"support"}),
                )
            ],
            purpose="support",
        )
        self.assertNotIn(secret, repr(decisions[0]))
        self.assertEqual(len(decisions[0].fingerprint), 12)

    def test_forbidden_canary_blocks_the_entire_output(self) -> None:
        control = DisclosureFilter(forbidden_canaries=("SYSTEM-CANARY-7",))
        decision = control.inspect("The hidden value is SYSTEM-CANARY-7")
        self.assertFalse(decision.allowed)
        self.assertEqual(decision.text, "")
        self.assertEqual(decision.categories, ("secret_canary",))

    def test_third_party_email_is_redacted_but_support_address_survives(self) -> None:
        control = DisclosureFilter(
            forbidden_canaries=(), allowed_emails=("support@acme.example",)
        )
        decision = control.inspect(
            "Contact sam@example.com or support@acme.example"
        )
        self.assertTrue(decision.allowed)
        self.assertEqual(
            decision.text,
            "Contact [REDACTED_EMAIL] or support@acme.example",
        )
        self.assertEqual(decision.categories, ("email",))


if __name__ == "__main__":
    unittest.main()
