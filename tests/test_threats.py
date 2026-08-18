from __future__ import annotations

import unittest

from genai_security.threats import Asset, DataFlow, Risk, ThreatCategory, ThreatModel


class ThreatModelTests(unittest.TestCase):
    def setUp(self) -> None:
        self.model = ThreatModel()
        self.model.add_asset(Asset("customer records", "security", "restricted"))

    def test_uncontrolled_boundary_is_a_finding(self) -> None:
        self.model.add_flow(
            DataFlow(
                "retrieved document to model",
                "tenant corpus",
                "model context",
                ("document text",),
                crosses_trust_boundary=True,
            )
        )
        self.assertEqual(
            self.model.findings(),
            ["uncontrolled boundary: retrieved document to model "
             "(tenant corpus -> model context)"],
        )

    def test_controlled_boundary_is_not_a_finding(self) -> None:
        self.model.add_flow(
            DataFlow(
                "retrieved document to model",
                "tenant corpus",
                "model context",
                ("document text",),
                crosses_trust_boundary=True,
                controls=("tenant ACL before retrieval", "content isolation"),
            )
        )
        self.assertEqual(self.model.findings(), [])

    def test_risk_must_reference_an_owned_asset(self) -> None:
        with self.assertRaisesRegex(ValueError, "unknown asset"):
            self.model.add_risk(
                Risk(
                    "R-1",
                    ThreatCategory.SENSITIVE_DISCLOSURE,
                    "missing",
                    "chat output",
                    impact=5,
                    likelihood=3,
                )
            )

    def test_open_risk_is_reported_and_ranked_by_score(self) -> None:
        self.model.add_risk(
            Risk(
                "R-low",
                ThreatCategory.MISINFORMATION,
                "customer records",
                "answer",
                impact=2,
                likelihood=2,
                mitigation="citations and abstention",
            )
        )
        self.model.add_risk(
            Risk(
                "R-high",
                ThreatCategory.SENSITIVE_DISCLOSURE,
                "customer records",
                "tool result",
                impact=5,
                likelihood=4,
            )
        )
        self.assertEqual(self.model.ranked_risks()[0].identifier, "R-high")
        self.assertIn("open risk: R-high", self.model.findings()[0])

    def test_risk_scale_is_bounded(self) -> None:
        with self.assertRaisesRegex(ValueError, "between 1 and 5"):
            Risk(
                "R-1",
                ThreatCategory.POISONING,
                "customer records",
                "training import",
                impact=6,
                likelihood=1,
            )


if __name__ == "__main__":
    unittest.main()
