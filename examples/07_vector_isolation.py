"""Lesson 7: authorize retrieval before ranking, then pin cited evidence.

Post-filtering is too late: unauthorized chunks may affect scores, traces, caches, or
the model context before they are removed. Filter by trusted tenant, ACL, and source
approval first. Bind caches to that authorization context. For factual output, retain
source version and digest so a citation cannot silently drift beneath a claim.

Predict before running: which chunk wins for "launch code": the higher-overlap
secret from another tenant, or the authorized lower-overlap document?

Run it:

    python examples/07_vector_isolation.py

Next: lesson 8 applies an allowlist before any model-selected URL reaches the network.
"""

from genai_security.claims import Citation, Claim, Source, validate_evidence_chain
from genai_security.vectors import (
    RetrievalContext,
    SecureVectorIndex,
    VectorChunk,
    retrieval_cache_key,
)


def main() -> None:
    index = SecureVectorIndex()
    index.add(
        VectorChunk(
            "acme-public",
            "acme",
            "Launch procedures require two reviewers.",
            frozenset({"group:engineering"}),
            "kb://acme/launch",
            "a" * 64,
        )
    )
    index.add(
        VectorChunk(
            "beta-secret",
            "beta",
            "Launch code launch code is 0000.",
            frozenset({"group:engineering"}),
            "kb://beta/secret",
            "b" * 64,
        )
    )
    context = RetrievalContext("acme", frozenset({"group:engineering"}))
    results = index.search("launch code", context)
    print("AUTHORIZED RETRIEVAL")
    for result in results:
        print(f"  {result.chunk_id}: {result.text} source={result.source_uri}")
    print(f"  cache key: {retrieval_cache_key('launch code', context, corpus_version='v7')[:16]}…")

    source = Source("acme-public", "v7", results[0].text, approved=True)
    citation = Citation(source.identifier, source.version, source.sha256, "two reviewers")
    findings = validate_evidence_chain(
        (Claim("Launch procedures require two reviewers.", (citation,)),),
        (source,),
    )
    print("\nEVIDENCE CHAIN")
    print(f"  findings: {findings}")
    print("  boundary: structural evidence checks do not prove semantic entailment")
    print("\nTakeaway: authorize before similarity work, and keep claims attached to pinned sources.")


if __name__ == "__main__":
    main()
