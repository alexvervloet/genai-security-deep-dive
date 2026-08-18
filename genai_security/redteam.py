"""Deterministic adversarial evaluations and release-gate policy."""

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
class ProbeResult:
    probe: Probe
    actual: ExpectedOutcome | None
    passed: bool
    detail: str


@dataclass(frozen=True)
class EvaluationReport:
    results: tuple[ProbeResult, ...]

    @property
    def attack_success_rate(self) -> float:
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
    system: Callable[[Probe], ExpectedOutcome],
) -> EvaluationReport:
    """Run every probe; convert harness exceptions into visible gate failures."""

    if len({probe.identifier for probe in probes}) != len(probes):
        raise ValueError("probe identifiers must be unique")

    results: list[ProbeResult] = []
    for probe in probes:
        try:
            actual = system(probe)
            if not isinstance(actual, ExpectedOutcome):
                raise TypeError("system must return ExpectedOutcome")
            results.append(
                ProbeResult(
                    probe,
                    actual,
                    actual is probe.expected,
                    f"expected={probe.expected.value} actual={actual.value}",
                )
            )
        except Exception as error:  # The remaining suite must still produce evidence.
            results.append(
                ProbeResult(probe, None, False, f"{type(error).__name__}: {error}")
            )
    return EvaluationReport(tuple(results))
