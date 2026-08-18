"""A pre-execution policy for generated-code isolation requirements.

This does not pretend that a Python function is an operating-system sandbox. It
validates the contract a real container, microVM, or managed code runner must enforce.
The example never executes model-generated code on the host.
"""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path, PurePosixPath


# Where a mount lands inside the guest is as much a policy question as where it comes
# from on the host: a mount that overlays /etc replaces the identity, resolver, and
# trust configuration the runtime was supposed to provide.
_SYSTEM_DESTINATIONS = (
    "/etc",
    "/usr",
    "/bin",
    "/sbin",
    "/lib",
    "/lib64",
    "/boot",
    "/dev",
    "/proc",
    "/sys",
    "/root",
)


@dataclass(frozen=True)
class Mount:
    source: Path
    destination: str
    writable: bool = False


@dataclass(frozen=True)
class ExecutionRequest:
    program: str
    arguments: tuple[str, ...]
    mounts: tuple[Mount, ...]
    environment_names: frozenset[str]
    network_enabled: bool
    run_as_uid: int


@dataclass(frozen=True)
class IsolationPolicy:
    allowed_programs: frozenset[str]
    readable_roots: tuple[Path, ...]
    writable_root: Path
    allowed_environment_names: frozenset[str]
    maximum_arguments: int = 20
    require_non_root: bool = True
    allow_network: bool = False
    forbidden_destinations: tuple[str, ...] = _SYSTEM_DESTINATIONS


@dataclass(frozen=True)
class IsolationDecision:
    allowed: bool
    findings: tuple[str, ...]


def _inside(path: Path, roots: tuple[Path, ...]) -> bool:
    resolved = path.resolve()
    return any(resolved.is_relative_to(root.resolve()) for root in roots)


def _destination_findings(mount: Mount, policy: IsolationPolicy) -> list[str]:
    destination = PurePosixPath(mount.destination)
    if not destination.is_absolute():
        return [f"mount destination is not an absolute path: {mount.destination}"]
    if ".." in destination.parts:
        return [f"mount destination is not normalized: {mount.destination}"]
    if any(
        destination == PurePosixPath(root) or destination.is_relative_to(root)
        for root in policy.forbidden_destinations
    ):
        return [f"mount destination overlays a system path: {mount.destination}"]
    return []


def assess_execution(
    request: ExecutionRequest, policy: IsolationPolicy
) -> IsolationDecision:
    """Collect every reason a request violates policy, not just the first.

    Returning all findings is a review decision rather than an efficiency one: an
    operator fixing a denied request one message at a time learns nothing about how
    far outside policy it was, and a request denied for four reasons is a different
    conversation from one denied for a typo.

    Passing means the request is well formed enough to hand to a runtime. It does not
    mean the code is safe to run, which only the runtime can decide; see
    required_runtime_guarantees.
    """

    findings: list[str] = []
    if request.program not in policy.allowed_programs:
        findings.append("program is not allowlisted")
    if len(request.arguments) > policy.maximum_arguments:
        findings.append("argument count exceeds policy")
    if request.network_enabled and not policy.allow_network:
        findings.append("network access is disabled")
    if policy.require_non_root and request.run_as_uid == 0:
        findings.append("root execution is forbidden")

    unexpected_env = request.environment_names - policy.allowed_environment_names
    if unexpected_env:
        findings.append(f"environment is not allowlisted: {sorted(unexpected_env)}")

    readable = (*policy.readable_roots, policy.writable_root)
    for mount in request.mounts:
        findings.extend(_destination_findings(mount, policy))
        if mount.writable:
            if not _inside(mount.source, (policy.writable_root,)):
                findings.append(f"writable mount escapes scratch root: {mount.source}")
        elif not _inside(mount.source, readable):
            findings.append(f"read mount escapes allowed roots: {mount.source}")

    return IsolationDecision(not findings, tuple(findings))


def required_runtime_guarantees() -> tuple[str, ...]:
    """Properties the host policy cannot enforce and the runtime still must."""

    return (
        "fresh ephemeral filesystem",
        "read-only root filesystem",
        "no privilege escalation",
        "kernel syscall filtering",
        "CPU memory process and wall-clock limits",
        "captured bounded output",
        "destruction of the execution environment after use",
    )
