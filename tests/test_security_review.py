from __future__ import annotations

import json
from pathlib import Path
import tempfile
import unittest

from hands_on.security_review import PROBES, main, run_review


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


if __name__ == "__main__":
    unittest.main()
