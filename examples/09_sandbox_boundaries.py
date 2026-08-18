"""Lesson 9: specify a real isolation boundary; never `exec` generated code.

Language-level filtering is not a sandbox. Generated code belongs in a short-lived
container, microVM, or managed runner with no ambient credentials, a read-only root,
an isolated writable scratch directory, bounded resources, and network disabled.

This example only validates the request sent to such a runner. It never executes the
model-generated command and explicitly lists guarantees that host code cannot provide.

Predict before running: can a request pass merely because `python` is allowlisted when
it also asks for root, network, a secret environment variable, and a writable `/etc`?

Run it:

    python examples/09_sandbox_boundaries.py

Next: lesson 10 reserves worst-case cost before starting model or tool work.
"""

from pathlib import Path

from genai_security.isolation import (
    ExecutionRequest,
    IsolationPolicy,
    Mount,
    assess_execution,
    required_runtime_guarantees,
)


def main() -> None:
    policy = IsolationPolicy(
        allowed_programs=frozenset({"python"}),
        readable_roots=(Path("/course/inputs"),),
        writable_root=Path("/course/scratch"),
        allowed_environment_names=frozenset({"LANG"}),
    )
    unsafe = ExecutionRequest(
        "python",
        ("analysis.py",),
        (Mount(Path("/etc"), "/host", writable=True),),
        frozenset({"LANG", "AWS_SECRET_ACCESS_KEY"}),
        network_enabled=True,
        run_as_uid=0,
    )
    decision = assess_execution(unsafe, policy)
    print("PRE-EXECUTION DECISION")
    print(f"  allowed={decision.allowed}")
    for finding in decision.findings:
        print(f"  - {finding}")

    print("\nRUNTIME MUST STILL ENFORCE")
    for guarantee in required_runtime_guarantees():
        print(f"  - {guarantee}")
    print("\nTakeaway: a validator describes isolation; an OS boundary actually supplies it.")


if __name__ == "__main__":
    main()
