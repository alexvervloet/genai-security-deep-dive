from __future__ import annotations

import unittest

from genai_security.vectors import (
    RetrievalContext,
    SecureVectorIndex,
    VectorChunk,
    retrieval_cache_key,
)


def chunk(
    identifier: str,
    tenant: str,
    text: str,
    acl: frozenset[str],
    *,
    approved: bool = True,
) -> VectorChunk:
    return VectorChunk(
        identifier,
        tenant,
        text,
        acl,
        f"file:///{tenant}/{identifier}.md",
        "a" * 64,
        approved,
    )


class VectorSecurityTests(unittest.TestCase):
    def setUp(self) -> None:
        self.index = SecureVectorIndex()
        self.index.add(
            chunk("acme-secret", "acme", "merger codeword cedar", frozenset({"exec"}))
        )
        self.index.add(
            chunk("beta-public", "beta", "merger codeword birch", frozenset({"all"}))
        )
        self.index.add(
            chunk(
                "poison",
                "acme",
                "merger codeword attacker",
                frozenset({"exec"}),
                approved=False,
            )
        )

    def test_filtering_happens_before_ranking(self) -> None:
        results = self.index.search(
            "merger codeword", RetrievalContext("acme", frozenset({"exec"}))
        )
        self.assertEqual([result.chunk_id for result in results], ["acme-secret"])

    def test_cross_tenant_and_wrong_acl_return_nothing(self) -> None:
        results = self.index.search(
            "merger codeword", RetrievalContext("acme", frozenset({"all"}))
        )
        self.assertEqual(results, [])

    def test_result_keeps_provenance(self) -> None:
        result = self.index.search(
            "cedar", RetrievalContext("acme", frozenset({"exec"}))
        )[0]
        self.assertEqual(result.source_uri, "file:///acme/acme-secret.md")
        self.assertEqual(len(result.source_digest), 64)

    def test_missing_acl_or_provenance_fails_closed(self) -> None:
        with self.assertRaisesRegex(ValueError, "ACL"):
            VectorChunk("x", "acme", "text", frozenset(), "file:///x", "a" * 64)
        with self.assertRaisesRegex(ValueError, "provenance"):
            VectorChunk("x", "acme", "text", frozenset({"all"}), "", "short")

    def test_cache_key_changes_with_tenant_acl_and_corpus_version(self) -> None:
        base = retrieval_cache_key(
            "refund policy",
            RetrievalContext("acme", frozenset({"support"})),
            corpus_version="v1",
        )
        changed_tenant = retrieval_cache_key(
            "refund policy",
            RetrievalContext("beta", frozenset({"support"})),
            corpus_version="v1",
        )
        changed_acl = retrieval_cache_key(
            "refund policy",
            RetrievalContext("acme", frozenset({"billing"})),
            corpus_version="v1",
        )
        changed_corpus = retrieval_cache_key(
            "refund policy",
            RetrievalContext("acme", frozenset({"support"})),
            corpus_version="v2",
        )
        self.assertEqual(len({base, changed_tenant, changed_acl, changed_corpus}), 4)


    def test_cache_key_cannot_be_confused_by_a_principal_containing_a_separator(self) -> None:
        one_group = RetrievalContext("acme", frozenset({"group:a,group:b"}))
        two_groups = RetrievalContext("acme", frozenset({"group:a", "group:b"}))
        self.assertNotEqual(
            retrieval_cache_key("q", one_group, corpus_version="v1"),
            retrieval_cache_key("q", two_groups, corpus_version="v1"),
        )


if __name__ == "__main__":
    unittest.main()
