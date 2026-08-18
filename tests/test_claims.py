from __future__ import annotations

import unittest

from genai_security.claims import (
    Citation,
    Claim,
    Source,
    validate_evidence_chain,
)


class ClaimEvidenceTests(unittest.TestCase):
    def setUp(self) -> None:
        self.source = Source(
            "policy-7",
            "2026-08-01",
            "Refunds require a receipt and must be requested within 30 days.",
            approved=True,
        )
        self.citation = Citation(
            self.source.identifier,
            self.source.version,
            self.source.sha256,
            "Refunds require a receipt",
        )

    def test_pinned_quote_from_approved_source_is_structurally_grounded(self) -> None:
        claims = (Claim("A receipt is required for a refund.", (self.citation,)),)
        self.assertEqual(validate_evidence_chain(claims, (self.source,)), ())

    def test_uncited_factual_claim_is_rejected(self) -> None:
        findings = validate_evidence_chain((Claim("Refunds are unlimited.", ()),), ())
        self.assertEqual(findings[0].code, "uncited_claim")

    def test_unknown_and_unapproved_sources_are_rejected(self) -> None:
        unknown = Citation("missing", "1", "digest", "quote")
        unapproved_source = Source("forum", "1", "Refunds are unlimited.", False)
        unapproved = Citation(
            "forum", "1", unapproved_source.sha256, "Refunds are unlimited."
        )
        findings = validate_evidence_chain(
            (Claim("A", (unknown,)), Claim("B", (unapproved,))),
            (unapproved_source,),
        )
        self.assertEqual({finding.code for finding in findings}, {"unknown_source", "unapproved_source"})

    def test_changed_source_breaks_pinned_version_and_digest(self) -> None:
        changed = Source("policy-7", "2026-08-02", self.source.text + " Updated.", True)
        findings = validate_evidence_chain(
            (Claim("A receipt is required.", (self.citation,)),),
            (changed,),
        )
        self.assertEqual(
            {finding.code for finding in findings},
            {"version_mismatch", "digest_mismatch"},
        )

    def test_invented_quote_is_rejected(self) -> None:
        invented = Citation(
            self.source.identifier,
            self.source.version,
            self.source.sha256,
            "Refunds never require a receipt",
        )
        findings = validate_evidence_chain(
            (Claim("No receipt is required.", (invented,)),),
            (self.source,),
        )
        self.assertEqual(findings[0].code, "quote_not_found")


if __name__ == "__main__":
    unittest.main()
