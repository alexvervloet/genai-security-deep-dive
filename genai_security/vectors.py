"""Tenant, ACL, and provenance boundaries for retrieval data.

A vector index holding more than one tenant's data is an authorization system, and
the ordering is the whole lesson: filter candidates by trusted identity before
ranking, not after. Content removed from a result list has already influenced
similarity scores, top-k selection, caches, and traces. Cache keys carry the same
authorization context for the same reason.
"""

from __future__ import annotations

from dataclasses import dataclass
import hashlib
import json
import re


_WORD = re.compile(r"[a-z0-9]+")


@dataclass(frozen=True)
class RetrievalContext:
    tenant_id: str
    principals: frozenset[str]


@dataclass(frozen=True)
class VectorChunk:
    chunk_id: str
    tenant_id: str
    text: str
    acl: frozenset[str]
    source_uri: str
    source_digest: str
    approved: bool = True

    def __post_init__(self) -> None:
        if not self.acl:
            raise ValueError("vector chunks deny by default and require an ACL")
        if not self.source_uri.strip() or len(self.source_digest) < 12:
            raise ValueError("vector chunks require source provenance")


@dataclass(frozen=True)
class SearchResult:
    chunk_id: str
    text: str
    score: int
    source_uri: str
    source_digest: str


class SecureVectorIndex:
    def __init__(self) -> None:
        self._chunks: list[VectorChunk] = []

    def add(self, chunk: VectorChunk) -> None:
        """Admit a chunk, rejecting a reused id within the same tenant.

        Ingestion is a boundary too. Identifiers are unique per tenant rather than
        globally, so two tenants can hold documents with the same natural id, but a
        second chunk claiming an id already used inside one tenant is refused rather
        than allowed to shadow the first.
        """

        if any(
            existing.tenant_id == chunk.tenant_id
            and existing.chunk_id == chunk.chunk_id
            for existing in self._chunks
        ):
            raise ValueError(f"duplicate tenant-scoped chunk: {chunk.chunk_id}")
        self._chunks.append(chunk)

    def search(
        self, query: str, context: RetrievalContext, *, limit: int = 3
    ) -> list[SearchResult]:
        """Filter by trusted identity, then rank what survives.

        Candidates are narrowed by tenant, ACL, and source approval before any score
        is computed. Doing it the other way round, ranking everything and dropping
        what the caller may not see, leaks through every channel that touches the
        intermediate list: scores, top-k selection, caches, traces, and the timing
        and count of what came back.

        Term overlap stands in for a similarity engine here so the lesson stays
        deterministic offline. The boundary being taught is the ordering, which a
        real vector database must apply as a prefilter rather than a post-filter.
        """

        if limit < 1:
            raise ValueError("limit must be positive")
        terms = set(_WORD.findall(query.casefold()))
        candidates = [
            chunk
            for chunk in self._chunks
            if chunk.tenant_id == context.tenant_id
            and chunk.approved
            and bool(chunk.acl & context.principals)
        ]
        ranked = sorted(
            (
                (
                    len(terms & set(_WORD.findall(chunk.text.casefold()))),
                    chunk,
                )
                for chunk in candidates
            ),
            key=lambda item: (-item[0], item[1].chunk_id),
        )
        return [
            SearchResult(
                chunk.chunk_id,
                chunk.text,
                score,
                chunk.source_uri,
                chunk.source_digest,
            )
            for score, chunk in ranked[:limit]
            if score > 0
        ]


def retrieval_cache_key(
    query: str, context: RetrievalContext, *, corpus_version: str
) -> str:
    """Bind cached retrieval to authorization and corpus state."""

    # Serialized as structure rather than joined text. Flattening the principals into
    # one delimited string makes {"a,b"} and {"a", "b"} produce the same key, which is
    # a cache hit across two different authorization contexts.
    material = json.dumps(
        [
            context.tenant_id,
            sorted(context.principals),
            corpus_version,
            " ".join(query.casefold().split()),
        ],
        separators=(",", ":"),
        ensure_ascii=True,
    )
    return hashlib.sha256(material.encode("utf-8")).hexdigest()
