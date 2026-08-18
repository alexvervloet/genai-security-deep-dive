"""Threat-model primitives: assets and boundaries before mitigations.

The OWASP categories are a review checklist, not a substitute for modelling this
system's assets, identities, flows, and failure consequences. This module keeps that
distinction executable.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import StrEnum


class ThreatCategory(StrEnum):
    PROMPT_INJECTION = "LLM01:2025 Prompt Injection"
    SENSITIVE_DISCLOSURE = "LLM02:2025 Sensitive Information Disclosure"
    SUPPLY_CHAIN = "LLM03:2025 Supply Chain"
    POISONING = "LLM04:2025 Data and Model Poisoning"
    OUTPUT_HANDLING = "LLM05:2025 Improper Output Handling"
    EXCESSIVE_AGENCY = "LLM06:2025 Excessive Agency"
    PROMPT_LEAKAGE = "LLM07:2025 System Prompt Leakage"
    VECTOR_WEAKNESSES = "LLM08:2025 Vector and Embedding Weaknesses"
    MISINFORMATION = "LLM09:2025 Misinformation"
    UNBOUNDED_CONSUMPTION = "LLM10:2025 Unbounded Consumption"


@dataclass(frozen=True)
class Asset:
    name: str
    owner: str
    classification: str

    def __post_init__(self) -> None:
        if not self.name.strip() or not self.owner.strip():
            raise ValueError("assets require a name and accountable owner")


@dataclass(frozen=True)
class DataFlow:
    name: str
    source: str
    destination: str
    carries: tuple[str, ...]
    crosses_trust_boundary: bool
    controls: tuple[str, ...] = ()

    @property
    def is_uncontrolled(self) -> bool:
        return self.crosses_trust_boundary and not self.controls


@dataclass(frozen=True)
class Risk:
    identifier: str
    category: ThreatCategory
    asset: str
    entry_point: str
    impact: int
    likelihood: int
    mitigation: str = ""

    def __post_init__(self) -> None:
        if not (1 <= self.impact <= 5 and 1 <= self.likelihood <= 5):
            raise ValueError("impact and likelihood must be between 1 and 5")

    @property
    def score(self) -> int:
        return self.impact * self.likelihood

    @property
    def is_open(self) -> bool:
        return not self.mitigation.strip()


@dataclass
class ThreatModel:
    assets: dict[str, Asset] = field(default_factory=dict)
    flows: list[DataFlow] = field(default_factory=list)
    risks: list[Risk] = field(default_factory=list)

    def add_asset(self, asset: Asset) -> None:
        if asset.name in self.assets:
            raise ValueError(f"duplicate asset: {asset.name}")
        self.assets[asset.name] = asset

    def add_flow(self, flow: DataFlow) -> None:
        self.flows.append(flow)

    def add_risk(self, risk: Risk) -> None:
        if risk.asset not in self.assets:
            raise ValueError(f"risk references unknown asset: {risk.asset}")
        if any(existing.identifier == risk.identifier for existing in self.risks):
            raise ValueError(f"duplicate risk id: {risk.identifier}")
        self.risks.append(risk)

    def findings(self) -> list[str]:
        """Report what this model says is unresolved right now.

        Two kinds. A flow crossing a trust boundary with no named control is an
        unclosed gap in the design; a risk with no mitigation is one that has been
        identified and not yet answered. Assigning a category does not clear either,
        which is the point of the lesson: naming a risk is not treating it.
        """

        findings = [
            f"uncontrolled boundary: {flow.name} ({flow.source} -> {flow.destination})"
            for flow in self.flows
            if flow.is_uncontrolled
        ]
        findings.extend(
            f"open risk: {risk.identifier} ({risk.category}) score={risk.score}"
            for risk in self.risks
            if risk.is_open
        )
        return findings

    def ranked_risks(self) -> list[Risk]:
        return sorted(self.risks, key=lambda risk: (-risk.score, risk.identifier))
