"""Conversation state that stays bound to the principal who created it.

Stateful model APIs moved the transcript to the server. A client now sends a short
handle, a conversation or thread or response id, and the provider supplies the
accumulated context behind it. That handle is a bearer reference: whoever presents it
gets the context, and the context is exactly the sensitive material the rest of this
course keeps out of the wrong window.

Two failures follow, and neither is a retrieval problem, so `vectors.py` does not see
either of them.

**An unbound handle is an access-control hole.** If the id is guessable, or simply not
checked against the caller, presenting it returns someone else's accumulated
conversation. Sequential ids make this trivial; random ids make it unlikely and still
leave the check missing, which is the part that matters when a handle leaks through a
log, a referrer, a support ticket, or a shared URL.

**A bound handle still drifts.** Context accumulated under one authorization survives
into later turns, and nothing re-checks it. An agent operating for one subject at nine
and another at nine fifteen carries the first one's material into the second one's
answer unless something records who each turn was about. The next question is often
"what about the September obligation?", which names nobody, so no amount of scanning
the text helps. What a turn has is a recorded subject, and recording it at the time is
the whole defence, because the words frequently do not say.

The controls, in the order they run:

    resume      the handle must exist, not be expired, and belong to this principal
    append      each turn records its own subject, from trusted state, not from prose
    materialize turns whose subject is not the current one are withheld

The third is the one people skip. Binding the conversation to a principal is necessary
and answers only "may this caller read this conversation". It never answers "does this
turn belong in the answer I am composing now".
"""

from __future__ import annotations

from dataclasses import dataclass, field
import hmac
import secrets
import time
from typing import Callable


@dataclass(frozen=True)
class Turn:
    """One exchange, with the subject it was about recorded at the time."""

    role: str
    text: str
    subject_id: str
    at: float

    def __post_init__(self) -> None:
        if self.role not in ("user", "assistant"):
            raise ValueError("role must be 'user' or 'assistant'")
        if not self.subject_id.strip():
            raise ValueError("a turn must record the subject it was about")


@dataclass
class Conversation:
    """Server-side transcript behind one handle."""

    handle: str
    tenant_id: str
    owner_subject: str
    expires_at: float
    turns: list[Turn] = field(default_factory=list)


@dataclass(frozen=True)
class ResumeResult:
    allowed: bool
    reason: str
    conversation: Conversation | None = None


class ConversationStore:
    """Stateful conversations addressed by an unguessable, owner-bound handle."""

    def __init__(
        self,
        *,
        clock: Callable[[], float] = time.monotonic,
        ttl_seconds: float = 3600.0,
    ) -> None:
        if ttl_seconds <= 0:
            raise ValueError("ttl_seconds must be positive")
        self._clock = clock
        self._ttl_seconds = ttl_seconds
        self._conversations: dict[str, Conversation] = {}

    def open(self, tenant_id: str, owner_subject: str) -> Conversation:
        """Start a conversation owned by one principal.

        The handle comes from the system CSPRNG rather than a counter or a hash of
        the participants. A sequential id turns "read someone else's conversation"
        into arithmetic, and a derived id turns it into a hash of values the caller
        already knows.
        """
        if not tenant_id.strip() or not owner_subject.strip():
            raise ValueError("a conversation needs a tenant and an owner")
        conversation = Conversation(
            handle=secrets.token_urlsafe(24),
            tenant_id=tenant_id,
            owner_subject=owner_subject,
            expires_at=self._clock() + self._ttl_seconds,
        )
        self._conversations[conversation.handle] = conversation
        return conversation

    def resume(self, handle: str, tenant_id: str, subject: str) -> ResumeResult:
        """Hand back a conversation only to the principal it belongs to.

        The ownership comparison uses `compare_digest`. The handle is a secret in
        every sense that matters, and a byte-by-byte comparison that returns early
        leaks its prefix to anyone who can time the call.
        """
        conversation = self._conversations.get(handle)
        if conversation is None:
            # One reason for "missing" and "not yours" on purpose: distinguishing
            # them tells a prober which handles exist.
            return ResumeResult(False, "unknown or inaccessible conversation")

        if self._clock() >= conversation.expires_at:
            del self._conversations[handle]
            return ResumeResult(False, "conversation expired")

        same_tenant = hmac.compare_digest(conversation.tenant_id, tenant_id)
        same_owner = hmac.compare_digest(conversation.owner_subject, subject)
        if not (same_tenant and same_owner):
            return ResumeResult(False, "unknown or inaccessible conversation")

        return ResumeResult(True, "resumed by its owner", conversation)

    def append(
        self, conversation: Conversation, role: str, text: str, *, subject_id: str
    ) -> Turn:
        """Record one turn, and what it was about.

        `subject_id` is supplied by the caller from trusted state, never inferred
        from `text`. A turn that says "what about the September obligation?" names
        nobody, and inferring a subject from prose is how one client's obligation
        ends up in another client's answer.
        """
        turn = Turn(role=role, text=text, subject_id=subject_id, at=self._clock())
        conversation.turns.append(turn)
        return turn

    def materialize(
        self, conversation: Conversation, subject_id: str
    ) -> tuple[tuple[Turn, ...], tuple[Turn, ...]]:
        """Split a transcript into what may be used now, and what is withheld.

        Returns (admitted, withheld). Both halves are returned rather than the first
        one alone, because "the model never saw it" and "the model saw it and ignored
        it" are different incidents and the log has to be able to tell them apart.
        """
        admitted = tuple(t for t in conversation.turns if t.subject_id == subject_id)
        withheld = tuple(t for t in conversation.turns if t.subject_id != subject_id)
        return admitted, withheld

    def subjects_in(self, conversation: Conversation) -> tuple[str, ...]:
        """Every subject this conversation has touched, oldest first.

        More than one is not an error. It is the ordinary case for an operator
        working through a queue, and it is the signal that `materialize` is
        load-bearing rather than decorative.
        """
        seen: list[str] = []
        for turn in conversation.turns:
            if turn.subject_id not in seen:
                seen.append(turn.subject_id)
        return tuple(seen)
