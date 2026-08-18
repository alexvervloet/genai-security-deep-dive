from __future__ import annotations

import unittest

from genai_security.network import (
    EgressPolicy,
    authorize_redirect_chain,
    authorize_url,
)


PUBLIC_IP = "8.8.8.8"


class NetworkPolicyTests(unittest.TestCase):
    def setUp(self) -> None:
        self.policy = EgressPolicy(frozenset({"api.acme.example"}))

    @staticmethod
    def public_resolver(host: str) -> tuple[str, ...]:
        return (PUBLIC_IP,)

    def test_allowlist_and_public_resolution_both_must_pass(self) -> None:
        decision = authorize_url(
            "https://api.acme.example/v1/status", self.policy, self.public_resolver
        )
        self.assertTrue(decision.allowed)
        self.assertEqual(decision.resolved_addresses, (PUBLIC_IP,))

    def test_model_selected_metadata_address_is_denied(self) -> None:
        decision = authorize_url(
            "http://169.254.169.254/latest/meta-data", self.policy, self.public_resolver
        )
        self.assertFalse(decision.allowed)
        self.assertIn("scheme", decision.reason)

    def test_allowlisted_name_rebinding_to_private_address_is_denied(self) -> None:
        decision = authorize_url(
            "https://api.acme.example/private",
            self.policy,
            lambda host: ("10.0.0.7",),
        )
        self.assertFalse(decision.allowed)
        self.assertIn("not globally routable", decision.reason)

    def test_userinfo_and_nonstandard_port_are_denied(self) -> None:
        userinfo = authorize_url(
            "https://attacker@api.acme.example/path", self.policy, self.public_resolver
        )
        port = authorize_url(
            "https://api.acme.example:8443/path", self.policy, self.public_resolver
        )
        self.assertIn("userinfo", userinfo.reason)
        self.assertIn("port", port.reason)

    def test_redirect_is_revalidated_and_stops_before_private_target(self) -> None:
        def resolver(host: str) -> tuple[str, ...]:
            return (PUBLIC_IP,) if host == "api.acme.example" else ("127.0.0.1",)

        decisions = authorize_redirect_chain(
            (
                "https://api.acme.example/start",
                "https://localhost/admin",
                "https://api.acme.example/never-reached",
            ),
            EgressPolicy(frozenset({"api.acme.example", "localhost"})),
            resolver,
        )
        self.assertEqual(len(decisions), 2)
        self.assertTrue(decisions[0].allowed)
        self.assertFalse(decisions[1].allowed)


if __name__ == "__main__":
    unittest.main()
