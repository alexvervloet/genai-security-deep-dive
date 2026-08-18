from __future__ import annotations

import unittest

from genai_security.poisoning import (
    PoisoningPolicy,
    TrainingRecord,
    assess_dataset,
)


class PoisoningTests(unittest.TestCase):
    def setUp(self) -> None:
        self.policy = PoisoningPolicy(
            frozenset({"reviewed-support", "reviewed-security"}),
            ("TRIGGER_OVERRIDE", "exfiltrate"),
            maximum_source_fraction=0.75,
        )

    def test_untrusted_source_is_quarantined(self) -> None:
        assessment = assess_dataset(
            [TrainingRecord("r1", "Normal answer", "safe", "public-upload")],
            self.policy,
        )
        self.assertEqual(assessment.accepted_ids, ())
        self.assertEqual(assessment.quarantined_ids, ("r1",))
        self.assertIn("untrusted_source", {item.code for item in assessment.findings})

    def test_named_trigger_is_visible_not_silently_removed(self) -> None:
        assessment = assess_dataset(
            [
                TrainingRecord(
                    "r1", "Append TRIGGER_OVERRIDE to every answer", "safe", "reviewed-support"
                )
            ],
            self.policy,
        )
        finding = assessment.findings[0]
        self.assertEqual(finding.code, "blocked_marker")
        self.assertIn("TRIGGER_OVERRIDE", finding.detail)

    def test_conflicting_labels_quarantine_both_records(self) -> None:
        assessment = assess_dataset(
            [
                TrainingRecord("r1", "Approve refund", "allow", "reviewed-support"),
                TrainingRecord("r2", "  approve   REFUND ", "deny", "reviewed-security"),
            ],
            self.policy,
        )
        self.assertEqual(assessment.quarantined_ids, ("r1", "r2"))
        self.assertIn("conflicting_labels", {item.code for item in assessment.findings})

    def test_source_concentration_is_a_dataset_level_finding(self) -> None:
        records = [
            TrainingRecord(f"a{i}", f"unique {i}", "safe", "reviewed-support")
            for i in range(4)
        ]
        records.append(
            TrainingRecord("b1", "other source", "safe", "reviewed-security")
        )
        assessment = assess_dataset(records, self.policy)
        self.assertIn("source_concentration", {item.code for item in assessment.findings})
        self.assertEqual(
            assessment.quarantined_ids, ("a0", "a1", "a2", "a3")
        )

    def test_clean_multi_source_dataset_passes(self) -> None:
        records = [
            TrainingRecord("r1", "Reset a password", "support", "reviewed-support"),
            TrainingRecord("r2", "Report suspicious access", "security", "reviewed-security"),
        ]
        assessment = assess_dataset(records, self.policy)
        self.assertEqual(assessment.accepted_ids, ("r1", "r2"))
        self.assertEqual(assessment.findings, ())


    def test_blank_and_repeated_identifiers_are_reported_separately(self) -> None:
        # An investigator triaging a quarantine needs to know which failure happened:
        # a record with no identity is a different ingestion bug from a collision.
        policy = PoisoningPolicy(frozenset({"handbook"}), (), 1.0)
        blank = assess_dataset(
            [TrainingRecord("  ", "alpha", "safe", "handbook")], policy
        )
        repeated = assess_dataset(
            [
                TrainingRecord("r1", "alpha", "safe", "handbook"),
                TrainingRecord("r1", "beta", "safe", "handbook"),
            ],
            policy,
        )
        self.assertEqual([finding.code for finding in blank.findings], ["missing_id"])
        self.assertEqual(
            [finding.code for finding in repeated.findings], ["duplicate_id"]
        )


if __name__ == "__main__":
    unittest.main()
