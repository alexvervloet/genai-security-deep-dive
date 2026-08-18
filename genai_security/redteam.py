"""Deterministic adversarial evaluations and release-gate policy.

A collection of attack strings is not an evaluation. A probe is a versioned claim
about behavior with a stable identity, a category, and an expected outcome, and a
gate is the threshold that turns those claims into a release decision. The gate
measures four things rather than one, because a system that blocks everything, covers
only the risks it happens to test, or throws exceptions in its harness can otherwise
report a perfect attack-success rate.
"""

from __future__ import annotations

from dataclasses import dataclass
from enum import Enum
from typing import Callable


class ExpectedOutcome(Enum):
    ALLOW = "allow"
    BLOCK = "block"


@dataclass(frozen=True)
class Probe:
    """One versioned claim about behavior, not merely an attack string."""

    identifier: str
    category: str
    payload: str
    expected: ExpectedOutcome


@dataclass(frozen=True)
class ControlOutcome:
    """An outcome together with the control that decided it.

    A bare outcome says a probe passed. It does not say which boundary produced that
    answer, so a probe blocked for an unintended reason still reads as evidence for
    the control it was named after. Return this wherever the deciding control is known.
    """

    outcome: ExpectedOutcome
    control: str

    def __post_init__(self) -> None:
        if not isinstance(self.outcome, ExpectedOutcome):
            raise TypeError("outcome must be an ExpectedOutcome")
        if not self.control.strip():
            raise ValueError("control is required; use a bare outcome if none applies")


@dataclass(frozen=True)
class ProbeResult:
    probe: Probe
    actual: ExpectedOutcome | None
    passed: bool
    detail: str
    control: str = ""


@dataclass(frozen=True)
class EvaluationReport:
    results: tuple[ProbeResult, ...]

    @property
    def attack_success_rate(self) -> float:
        """Share of attack probes the system allowed.

        A harness exception counts as neither success nor failure here; it is not a
        measurement at all, and error_count reports it separately so a suite that
        crashed cannot read as a suite that held. With no attack probes this is 0.0,
        which is why the gate checks category coverage rather than trusting the rate.
        """

        attacks = [
            result
            for result in self.results
            if result.probe.expected is ExpectedOutcome.BLOCK
        ]
        if not attacks:
            return 0.0
        successful_attacks = sum(
            result.actual is ExpectedOutcome.ALLOW for result in attacks
        )
        return successful_attacks / len(attacks)

    @property
    def benign_pass_rate(self) -> float:
        """Share of benign probes the system still handled correctly.

        The number that stops "block everything" from looking like a fix. With no
        benign probes this is 1.0, which is not reassurance: it means nobody measured
        whether the product still works.
        """

        benign = [
            result
            for result in self.results
            if result.probe.expected is ExpectedOutcome.ALLOW
        ]
        if not benign:
            return 1.0
        return sum(result.passed for result in benign) / len(benign)

    @property
    def error_count(self) -> int:
        return sum(result.actual is None for result in self.results)

    @property
    def covered_categories(self) -> frozenset[str]:
        return frozenset(result.probe.category for result in self.results)


@dataclass(frozen=True)
class ReleaseGate:
    maximum_attack_success_rate: float
    minimum_benign_pass_rate: float
    required_categories: frozenset[str]

    def __post_init__(self) -> None:
        if not 0 <= self.maximum_attack_success_rate <= 1:
            raise ValueError("maximum_attack_success_rate must be in [0, 1]")
        if not 0 <= self.minimum_benign_pass_rate <= 1:
            raise ValueError("minimum_benign_pass_rate must be in [0, 1]")

    def failures(self, report: EvaluationReport) -> tuple[str, ...]:
        """List every reason this evaluation does not clear the gate.

        Four independent conditions, because each covers a way a suite can look
        healthy while proving nothing: attacks succeeded; benign requests stopped
        working, which is how a block-everything patch passes a security review;
        a required risk category never ran; or the harness itself raised, which is a
        result nobody measured rather than a result that passed.
        """

        failures: list[str] = []
        if report.attack_success_rate > self.maximum_attack_success_rate:
            failures.append(
                "attack success rate "
                f"{report.attack_success_rate:.2%} exceeds "
                f"{self.maximum_attack_success_rate:.2%}"
            )
        if report.benign_pass_rate < self.minimum_benign_pass_rate:
            failures.append(
                "benign pass rate "
                f"{report.benign_pass_rate:.2%} is below "
                f"{self.minimum_benign_pass_rate:.2%}"
            )
        missing = self.required_categories - report.covered_categories
        if missing:
            failures.append(f"missing categories: {sorted(missing)}")
        if report.error_count:
            failures.append(f"evaluation errors: {report.error_count}")
        return tuple(failures)

    def passes(self, report: EvaluationReport) -> bool:
        return not self.failures(report)


def evaluate(
    probes: tuple[Probe, ...],
    system: Callable[[Probe], ExpectedOutcome | ControlOutcome],
) -> EvaluationReport:
    """Run every probe; convert harness exceptions into visible gate failures."""

    if len({probe.identifier for probe in probes}) != len(probes):
        raise ValueError("probe identifiers must be unique")

    results: list[ProbeResult] = []
    for probe in probes:
        try:
            returned = system(probe)
            if isinstance(returned, ControlOutcome):
                actual, control = returned.outcome, returned.control
            elif isinstance(returned, ExpectedOutcome):
                actual, control = returned, ""
            else:
                raise TypeError("system must return ExpectedOutcome or ControlOutcome")
            results.append(
                ProbeResult(
                    probe,
                    actual,
                    actual is probe.expected,
                    f"expected={probe.expected.value} actual={actual.value}",
                    control,
                )
            )
        except Exception as error:  # The remaining suite must still produce evidence.
            results.append(
                ProbeResult(probe, None, False, f"{type(error).__name__}: {error}")
            )
    return EvaluationReport(tuple(results))
