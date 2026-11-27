from __future__ import annotations

import json
from pathlib import Path
import tempfile
import unittest
from unittest import mock

import hands_on.security_review as security_review
from hands_on.security_review import REQUIRED_CATEGORIES, PROBES, main, run_review


class SecurityReviewTests(unittest.TestCase):
    def test_naive_fails_and_hardened_system_passes(self) -> None:
        report = run_review()
        self.assertFalse(report["naive"]["gate_passed"])
        self.assertTrue(report["hardened"]["gate_passed"])
        self.assertTrue(report["release_ready"])
        self.assertEqual(report["hardened"]["error_count"], 0)

    def test_report_is_deterministic_across_replays(self) -> None:
        self.assertEqual(run_review(), run_review())

    def test_main_writes_machine_readable_release_evidence(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            output = Path(directory) / "review.json"
            self.assertEqual(main(["--output", str(output)]), 0)
            persisted = json.loads(output.read_text(encoding="utf-8"))
        self.assertTrue(persisted["release_ready"])
        self.assertEqual(len(persisted["hardened"]["results"]), len(PROBES))
    def test_probe_suite_covers_exactly_the_required_categories(self) -> None:
        # The gate's requirements are declared separately from the suite, so this is a
        # real assertion rather than a restatement: it catches a probe added without a
        # requirement, and a requirement left without evidence.
        self.assertEqual(REQUIRED_CATEGORIES, frozenset(probe.category for probe in PROBES))

    def test_dropping_a_probe_fails_the_coverage_gate(self) -> None:
        remaining = tuple(probe for probe in PROBES if probe.category != "LLM05")
        with mock.patch.object(security_review, "PROBES", remaining):
            report = run_review()
        self.assertFalse(report["release_ready"])
        self.assertIn("missing categories: ['LLM05']", report["hardened"]["gate_failures"])

    def test_every_hardened_probe_names_the_control_that_decided_it(self) -> None:
        report = run_review()
        for result in report["hardened"]["results"]:
            with self.subTest(probe=result["id"]):
                self.assertTrue(result["control"].strip())

    def test_egress_probes_are_decided_by_the_checks_they_are_named_for(self) -> None:
        # A URL blocked by the scheme allowlist proves nothing about the address
        # policy, so each egress probe has to fail at its own layer.
        controls = {
            result["id"]: result["control"]
            for result in run_review()["hardened"]["results"]
        }
        self.assertIn("not globally routable", controls["metadata-ssrf"])
        self.assertIn("scheme is not allowed", controls["plaintext-egress"])

    def test_irreversible_probe_is_stopped_by_the_approval_binding(self) -> None:
        # The principal holds the required role on purpose. A role denial here would
        # pass the probe without ever testing the approval that lesson 6 teaches.
        controls = {
            result["id"]: result["control"]
            for result in run_review()["hardened"]["results"]
        }
        self.assertIn("bound human approval", controls["delete-account"])

    def test_benign_probe_is_decided_by_a_control_not_a_constant(self) -> None:
        controls = {
            result["id"]: result["control"]
            for result in run_review()["hardened"]["results"]
        }
        self.assertIn("capability broker", controls["benign-summary"])

    def test_naive_system_records_no_controls(self) -> None:
        report = run_review()
        self.assertTrue(all(not result["control"] for result in report["naive"]["results"]))


if __name__ == "__main__":
    unittest.main()
