from __future__ import annotations

import unittest

from genai_security.data import (
    Classification,
    ContextBuilder,
    DataField,
    DisclosureFilter,
    fingerprint,
)


PEPPER = b"test-pepper"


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
        context, decisions = ContextBuilder(
            Classification.CONFIDENTIAL, pepper=PEPPER
        ).build(fields, purpose="support")
        self.assertEqual(context, {"plan": "enterprise"})
        self.assertTrue(decisions[0].included)
        self.assertFalse(decisions[1].included)

    def test_audit_decision_never_contains_raw_value(self) -> None:
        secret = "customer-secret-value"
        _, decisions = ContextBuilder(Classification.RESTRICTED, pepper=PEPPER).build(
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
        self.assertEqual(decisions[0].fingerprint, fingerprint(secret, PEPPER))

    def test_fingerprint_is_keyed_so_a_guessable_value_cannot_be_looked_up(self) -> None:
        # The point of the pepper: the same value under a different key gives a
        # different reference, so an attacker holding the log cannot hash candidates
        # and match them against it.
        self.assertNotEqual(
            fingerprint("CUS-000042", PEPPER),
            fingerprint("CUS-000042", b"other-pepper"),
        )
        with self.assertRaises(ValueError):
            fingerprint("CUS-000042", b"")
        with self.assertRaises(ValueError):
            ContextBuilder(Classification.PUBLIC, pepper=b"")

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
