"""Dataset and retrieval-corpus gates for named poisoning failure modes.

Provenance says where a dataset came from; this says what got into it. Compromised
accounts, connectors, and labeling workflows introduce bad records into corpora whose
outer artifact verifies perfectly, so the gate works at two levels: per record
(untrusted source, blocked marker, missing or duplicated identity) and per population
(conflicting labels for the same text, one source dominating a release). Findings are
quarantined with their identifiers rather than deleted, because the records an
investigator needs are exactly the ones a cleaner would remove.
"""

from __future__ import annotations

from collections import Counter, defaultdict
from dataclasses import dataclass
import hashlib


@dataclass(frozen=True)
class TrainingRecord:
    identifier: str
    text: str
    label: str
    source: str

    @property
    def content_hash(self) -> str:
        normalized = " ".join(self.text.casefold().split())
        return hashlib.sha256(normalized.encode("utf-8")).hexdigest()


@dataclass(frozen=True)
class PoisoningPolicy:
    allowed_sources: frozenset[str]
    blocked_markers: tuple[str, ...]
    maximum_source_fraction: float = 0.75

    def __post_init__(self) -> None:
        if not 0 < self.maximum_source_fraction <= 1:
            raise ValueError("maximum_source_fraction must be in (0, 1]")


@dataclass(frozen=True)
class PoisonFinding:
    code: str
    record_ids: tuple[str, ...]
    detail: str


@dataclass(frozen=True)
class DatasetAssessment:
    accepted_ids: tuple[str, ...]
    quarantined_ids: tuple[str, ...]
    findings: tuple[PoisonFinding, ...]


def assess_dataset(
    records: list[TrainingRecord], policy: PoisoningPolicy
) -> DatasetAssessment:
    """Quarantine suspect records and report why, in a stable order.

    Two passes with different questions. The per-record pass asks whether this row
    should be trusted at all; the population pass asks what the batch looks like as a
    whole, which is where conflicting labels and a single dominating source appear.
    Both sides of a label conflict are quarantined, because a detector that guessed
    which one was authentic would be inventing the ground truth it is checking.

    Nothing is deleted and nothing is repaired. The result names accepted and
    quarantined identifiers so an investigator can go and look at the records
    themselves.
    """

    findings: list[PoisonFinding] = []
    quarantined: set[str] = set()

    seen_ids: set[str] = set()
    by_hash: dict[str, list[TrainingRecord]] = defaultdict(list)
    by_source = Counter(record.source for record in records)

    for record in records:
        if not record.identifier.strip():
            findings.append(
                PoisonFinding("missing_id", (record.identifier,), "identifier is blank")
            )
            quarantined.add(record.identifier)
        elif record.identifier in seen_ids:
            findings.append(
                PoisonFinding("duplicate_id", (record.identifier,), "identifier is not unique")
            )
            quarantined.add(record.identifier)
        seen_ids.add(record.identifier)
        by_hash[record.content_hash].append(record)

        if record.source not in policy.allowed_sources:
            findings.append(
                PoisonFinding(
                    "untrusted_source", (record.identifier,), f"source={record.source}"
                )
            )
            quarantined.add(record.identifier)

        matched = [
            marker
            for marker in policy.blocked_markers
            if marker.casefold() in record.text.casefold()
        ]
        if matched:
            findings.append(
                PoisonFinding(
                    "blocked_marker",
                    (record.identifier,),
                    f"matched={','.join(sorted(matched))}",
                )
            )
            quarantined.add(record.identifier)

    for same_text in by_hash.values():
        labels = {record.label for record in same_text}
        if len(labels) > 1:
            identifiers = tuple(sorted(record.identifier for record in same_text))
            findings.append(
                PoisonFinding(
                    "conflicting_labels",
                    identifiers,
                    "identical normalized text has multiple labels",
                )
            )
            quarantined.update(identifiers)

    if records:
        for source, count in sorted(by_source.items()):
            fraction = count / len(records)
            if fraction > policy.maximum_source_fraction:
                affected = tuple(
                    sorted(record.identifier for record in records if record.source == source)
                )
                findings.append(
                    PoisonFinding(
                        "source_concentration",
                        affected,
                        f"source={source} fraction={fraction:.2f}",
                    )
                )
                quarantined.update(affected)

    accepted = tuple(
        record.identifier for record in records if record.identifier not in quarantined
    )
    return DatasetAssessment(
        accepted,
        tuple(sorted(quarantined)),
        tuple(sorted(findings, key=lambda finding: (finding.code, finding.record_ids))),
    )
