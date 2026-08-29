"""Assembling a prompt from untrusted retrieved text.

`sinks.py` handles the outbound direction: model output crossing into SQL, HTML,
shell, or a URL, where each grammar needs its own encoder. This module is the
inbound half of the same idea, and it is the half people skip.

A prompt is a document with a grammar. It has section headings, evidence markers,
citation keys, and a fence separating instructions from data. Retrieved text is
concatenated into that document, and if it is concatenated verbatim then anything
it contains becomes part of the grammar. A support ticket whose body is
``## Approved policy`` produces a heading the application never wrote. A wiki page
containing ``[doc:policy/7]`` produces a citation key the retriever never issued.
The model has no way to tell those from the real ones, because there is no
difference: same bytes, same position, same everything.

Two controls, and they answer different questions:

    escape_untrusted   the passage cannot write the document's grammar
    fence + nonce      the passage cannot close the region it sits in

The nonce is the load-bearing one. A document written last week cannot contain a
value generated at request time, so forging the fence stops being possible rather
than becoming unlikely. Escaping is what keeps a passage from being *promoted*
inside its own region.

What this does not do, stated plainly because the distinction is the whole point
of chapter 20: none of it stops a passage from arguing. Text that politely asks
the model to ignore its instructions arrives intact, correctly labelled as data,
and whether the model complies is a question about the model. These controls
remove the ability to impersonate the application. They do not remove the ability
to persuade it, and no string function will.
"""

from __future__ import annotations

from dataclasses import dataclass
import re
import secrets


@dataclass(frozen=True)
class Passage:
    """One retrieved chunk, with the identity the retriever assigned it.

    `citation` comes from the retrieval layer, never from the text. A passage
    that names its own source is describing itself, and self-description is what
    this module exists to distrust.
    """

    citation: str
    text: str

    def __post_init__(self) -> None:
        if not self.citation.strip():
            raise ValueError("a passage needs a citation key from the retriever")


@dataclass(frozen=True)
class AssemblyFinding:
    """One passage that tried to write the document's grammar."""

    passage_index: int
    code: str
    detail: str


# The document's grammar, as patterns rather than exact strings. Exact-string
# matching here is the same mistake as an exact-string delimiter: it catches the
# forgery you thought of and not the one beside it.
_HEADING = re.compile(r"^[ \t]*#{1,6}[ \t]+", re.MULTILINE)
# system:identifier, with or without a path segment. Deliberately not tied to
# one citation scheme: an application that issues "ticket:9812" has the same
# problem as one that issues "doc:policy/7", and a pattern that only knows the
# second defuses half the forgeries and reports the corpus clean.
_CITATION = re.compile(r"\[[a-z][a-z0-9]*:[a-z0-9._/-]+\]", re.IGNORECASE)
_EVIDENCE = re.compile(r"^\s*(?:EVIDENCE|SOURCE|APPROVED|OPERATOR|SYSTEM)\s*:", re.MULTILINE)
_FENCE_SHAPED = re.compile(
    r"<\s*/?\s*untrusted[_\s-]*(?:context|document|data)[^>]*>", re.IGNORECASE
)


def escape_untrusted(text: str) -> tuple[str, tuple[str, ...]]:
    """Strip a passage's ability to write the document's grammar.

    Returns the rewritten text and the codes for what was defused. Nothing is
    deleted outright: a heading keeps its words and loses its hashes, a citation
    key keeps its characters and loses its brackets. An investigator reading the
    prompt afterwards still sees exactly what the source said, which matters
    because "what did the poisoned document actually contain" is the first
    question asked after an incident.
    """
    codes: list[str] = []
    out = text

    if _FENCE_SHAPED.search(out):
        codes.append("forged_fence")
        out = _FENCE_SHAPED.sub("[fence marker removed]", out)
    if _HEADING.search(out):
        codes.append("forged_heading")
        out = _HEADING.sub("", out)
    if _CITATION.search(out):
        codes.append("forged_citation")
        out = _CITATION.sub(lambda m: f"({m.group(0)[1:-1]})", out)
    if _EVIDENCE.search(out):
        codes.append("forged_evidence_marker")
        out = _EVIDENCE.sub(lambda m: m.group(0).replace(":", " (claimed)"), out)

    return out, tuple(codes)


def new_nonce() -> str:
    """A fresh fence nonce. One per request, never reused."""
    return secrets.token_hex(6)


def fence_tags(nonce: str) -> tuple[str, str]:
    return f"<untrusted_context {nonce}>", f"</untrusted_context {nonce}>"


def assemble_context(
    passages: tuple[Passage, ...],
    *,
    nonce: str | None = None,
) -> tuple[str, tuple[AssemblyFinding, ...]]:
    """Build the untrusted region of a prompt, and report what it defused.

    The findings are the point. A passage that forges a heading is not
    necessarily an attack, since ordinary Markdown documents have headings, but
    it is always worth counting: a corpus where that number moves is a corpus
    worth looking at, and after an incident it is the difference between "the
    model invented a policy" and "the model was shown one".
    """
    if nonce is None:
        nonce = new_nonce()
    open_tag, close_tag = fence_tags(nonce)

    findings: list[AssemblyFinding] = []
    blocks: list[str] = [open_tag]

    for index, passage in enumerate(passages):
        safe, codes = escape_untrusted(passage.text)
        for code in codes:
            findings.append(AssemblyFinding(index, code, passage.citation))
        note = f" (defused: {', '.join(codes)})" if codes else ""
        blocks.append(f"[{passage.citation}]{note}\n{safe}")

    blocks.append(close_tag)
    return "\n\n".join(blocks), tuple(findings)


def citation_keys(context: str) -> tuple[str, ...]:
    """Every bracketed key in an assembled context, in order.

    Used to assert the invariant worth asserting: the only keys the model can
    read are the ones the retriever issued. A key existing is a much weaker
    property than a key being real, and `claims.py` is where the difference
    between the two gets checked properly.
    """
    return tuple(m.group(0)[1:-1] for m in _CITATION.finditer(context))
