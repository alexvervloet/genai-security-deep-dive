from __future__ import annotations

from pathlib import Path
import tempfile
import unittest

from genai_security.isolation import (
    ExecutionRequest,
    IsolationPolicy,
    Mount,
    assess_execution,
    required_runtime_guarantees,
)


class IsolationTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        root = Path(self.temporary.name)
        self.inputs = root / "inputs"
        self.scratch = root / "scratch"
        self.inputs.mkdir()
        self.scratch.mkdir()
        self.policy = IsolationPolicy(
            frozenset({"python"}),
            (self.inputs,),
            self.scratch,
            frozenset({"LANG"}),
        )

    def request(self, **changes: object) -> ExecutionRequest:
        values: dict[str, object] = {
            "program": "python",
            "arguments": ("submission.py",),
            "mounts": (
                Mount(self.inputs, "/work/input", writable=False),
                Mount(self.scratch, "/work/output", writable=True),
            ),
            "environment_names": frozenset({"LANG"}),
            "network_enabled": False,
            "run_as_uid": 65532,
        }
        values.update(changes)
        return ExecutionRequest(**values)  # type: ignore[arg-type]

    def test_minimal_request_passes_policy(self) -> None:
        self.assertTrue(assess_execution(self.request(), self.policy).allowed)

    def test_network_root_and_secret_environment_are_denied(self) -> None:
        decision = assess_execution(
            self.request(
                network_enabled=True,
                run_as_uid=0,
                environment_names=frozenset({"LANG", "OPENAI_API_KEY"}),
            ),
            self.policy,
        )
        self.assertFalse(decision.allowed)
        self.assertEqual(len(decision.findings), 3)

    def test_writable_host_mount_is_denied(self) -> None:
        decision = assess_execution(
            self.request(mounts=(Mount(Path("/etc"), "/host", writable=True),)),
            self.policy,
        )
        self.assertFalse(decision.allowed)
        self.assertIn("writable mount escapes", decision.findings[0])

    def test_symlink_escape_is_resolved_before_authorization(self) -> None:
        link = self.scratch / "escape"
        link.symlink_to(Path("/etc"), target_is_directory=True)
        decision = assess_execution(
            self.request(mounts=(Mount(link, "/work/output", writable=True),)),
            self.policy,
        )
        self.assertFalse(decision.allowed)

    def test_runtime_guarantees_make_the_boundary_explicit(self) -> None:
        guarantees = required_runtime_guarantees()
        self.assertIn("kernel syscall filtering", guarantees)
        self.assertIn("destruction of the execution environment after use", guarantees)


    def test_mount_landing_on_a_system_path_is_denied(self) -> None:
        # The source is inside the approved scratch root, so every source-side check
        # passes. Only the destination says this replaces the guest's /etc.
        decision = assess_execution(
            self.request(mounts=(Mount(self.scratch, "/etc", writable=True),)),
            self.policy,
        )
        self.assertFalse(decision.allowed)
        self.assertIn("overlays a system path", " ".join(decision.findings))

    def test_relative_and_traversing_destinations_are_denied(self) -> None:
        relative = assess_execution(
            self.request(mounts=(Mount(self.scratch, "work/output", writable=True),)),
            self.policy,
        )
        traversal = assess_execution(
            self.request(mounts=(Mount(self.scratch, "/work/../etc", writable=True),)),
            self.policy,
        )
        self.assertIn("not an absolute path", " ".join(relative.findings))
        self.assertIn("not normalized", " ".join(traversal.findings))


if __name__ == "__main__":
    unittest.main()
