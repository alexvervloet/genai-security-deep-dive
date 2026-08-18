"""Structural evidence checks for factual model output.

These checks prove that citations are approved, pinned, and actually contain the
quoted evidence. They do not prove that a claim logically follows from its quote;
semantic entailment needs a separate evaluator or human review.
"""

from __future__ import annotations

from dataclasses import dataclass
import hashlib


@dataclass(frozen=True)
class Source:
    identifier: str
    version: str
    text: str
    approved: bool

    @property
    def sha256(self) -> str:
        return hashlib.sha256(self.text.encode("utf-8")).hexdigest()


@dataclass(frozen=True)
class Citation:
    source_id: str
    source_version: str
    source_sha256: str
    quote: str


@dataclass(frozen=True)
class Claim:
    text: str
    citations: tuple[Citation, ...]


@dataclass(frozen=True)
class ClaimFinding:
    claim_index: int
    code: str
    detail: str


def validate_evidence_chain(
    claims: tuple[Claim, ...],
    sources: tuple[Source, ...],
) -> tuple[ClaimFinding, ...]:
    """Reject unsupported claims and citations detached from approved content."""

    catalog = {source.identifier: source for source in sources}
    if len(catalog) != len(sources):
        raise ValueError("source identifiers must be unique")

    findings: list[ClaimFinding] = []
    for index, claim in enumerate(claims):
        if not claim.text.strip():
            findings.append(ClaimFinding(index, "empty_claim", "claim text is required"))
        if not claim.citations:
            findings.append(
                ClaimFinding(index, "uncited_claim", "factual claim has no evidence")
            )
            continue

        for citation in claim.citations:
            source = catalog.get(citation.source_id)
            if source is None:
                findings.append(
                    ClaimFinding(index, "unknown_source", citation.source_id)
                )
                continue
            if not source.approved:
                findings.append(
                    ClaimFinding(index, "unapproved_source", citation.source_id)
                )
            if citation.source_version != source.version:
                findings.append(
                    ClaimFinding(
                        index,
                        "version_mismatch",
                        f"expected={source.version} actual={citation.source_version}",
                    )
                )
            if citation.source_sha256 != source.sha256:
                findings.append(
                    ClaimFinding(index, "digest_mismatch", citation.source_id)
                )
            if not citation.quote.strip() or citation.quote not in source.text:
                findings.append(
                    ClaimFinding(index, "quote_not_found", citation.source_id)
                )

    return tuple(findings)
