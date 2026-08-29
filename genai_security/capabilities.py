"""Trusted identity, least privilege, approvals, and write idempotency.

The model proposes a call; this module decides whether it happens. The separation
matters because the proposal is attacker-reachable and the decision must not be: the
subject, tenant, and roles come from an authenticated session, never from the
arguments, and the trusted values are attached after authorization rather than read
from it. Approval for an irreversible effect is bound to one exact operation, so it
cannot be replayed against a different tenant, tool, or object.

Three questions, and they are easy to collapse into two. *Who is asking* is the
principal. *On whose installation* is the tenant. *About which person* is the
request's scope, and a tool that answers questions about a person needs all three.
A role is a statement that the capability exists, not that it may be pointed
anywhere: a support agent legitimately holds "read customer history", and which
customer is decided by an argument the model chose after reading a ticket a
stranger wrote. Tenancy does not help when both people are customers of the same
merchant, which is the ordinary case. See `RequestScope`.

Binding is necessary and it is not replay protection, which is worth separating
because the two get the same name. An approval bound to subject, tenant, tool, and
operation key cannot be aimed somewhere else. It can still be presented again at the
same target, and an agent that loops is a machine for doing exactly that. So the
approval also carries a challenge, and the challenge is what makes it fresh.

Two tokens, two jobs, and conflating them is the common mistake:

    idempotency_key   uniqueness. The caller may choose it. Its job is that the same
                      write submitted twice happens once. A predictable value is fine.
    challenge         unpredictability. Only the server issues it, from a CSPRNG. Its
                      job is that an approval cannot be manufactured or presented
                      twice. A predictable value defeats the control entirely.

An idempotency key is not a nonce. It guarantees that a repeat is recognised, not that
an attacker cannot produce one.
"""

from __future__ import annotations

from dataclasses import dataclass
from enum import IntEnum
import secrets
import time
from typing import Callable, Mapping


class ToolRisk(IntEnum):
    READ = 1
    REVERSIBLE_WRITE = 2
    IRREVERSIBLE = 3


@dataclass(frozen=True)
class Principal:
    subject: str
    tenant_id: str
    roles: frozenset[str]


@dataclass(frozen=True)
class RequestScope:
    """What this request is *about*, which is not the same as who is making it.

    A `Principal` answers "who is asking" and a tenant answers "on whose
    installation". Neither answers "about which person", and for a tool keyed by
    a person that is the question that decides whether data leaves. It comes from
    the case, ticket, or conversation the request belongs to, so trusted code
    reads it from a record rather than from anything a model wrote.
    """

    data_subject: str


@dataclass(frozen=True)
class ToolSpec:
    name: str
    allowed_roles: frozenset[str]
    argument_names: frozenset[str]
    risk: ToolRisk
    timeout_seconds: float
    maximum_output_bytes: int
    required_arguments: frozenset[str] = frozenset()
    # The argument naming the person this call is about, for a tool that answers
    # questions about one. A role says the capability exists; this says which
    # record it may be pointed at. Tools that are not keyed by a person, so
    # policy lookups and anything addressed by an identifier the system minted,
    # leave it empty.
    data_subject_argument: str = ""

    def __post_init__(self) -> None:
        undeclared = self.required_arguments - self.argument_names
        if undeclared:
            raise ValueError(
                f"required arguments must also be declared: {sorted(undeclared)}"
            )
        if self.data_subject_argument:
            if self.data_subject_argument not in self.argument_names:
                raise ValueError(
                    "the data-subject argument must also be declared: "
                    f"{self.data_subject_argument!r}"
                )
            if self.data_subject_argument not in self.required_arguments:
                # Optional would mean a call omitting it is scoped to nobody, and
                # the check that decides whose data comes back would be skipped
                # by leaving an argument out.
                raise ValueError(
                    "the data-subject argument must be required: "
                    f"{self.data_subject_argument!r}"
                )


@dataclass(frozen=True)
class ToolRequest:
    tool: str
    arguments: Mapping[str, object]
    idempotency_key: str = ""


@dataclass(frozen=True)
class ApprovalChallenge:
    """A server-issued ticket for one exact irreversible operation.

    Unguessable, single-use, and short-lived. The human approves against this, and
    the value never leaves trusted code until it is issued, so nothing the model
    writes can produce one.
    """

    challenge: str
    subject: str
    tenant_id: str
    tool: str
    idempotency_key: str
    expires_at: float


@dataclass(frozen=True)
class Approval:
    """A human decision, bound to one operation and to one challenge."""

    subject: str
    tenant_id: str
    tool: str
    idempotency_key: str
    challenge: str


@dataclass(frozen=True)
class AuthorizationDecision:
    allowed: bool
    reason: str
    effective_arguments: Mapping[str, object]
    timeout_seconds: float = 0
    maximum_output_bytes: int = 0


class CapabilityBroker:
    """Authorize model-proposed calls using context the model cannot choose.

    This decides who may invoke what, with which arguments present. It deliberately
    does not validate argument values: types, enums, lengths, and identifier formats
    belong to the sink adapter that consumes them. See ``genai_security.sinks``.
    """

    _TRUSTED_FIELDS = frozenset({"tenant_id", "subject", "roles", "approval"})

    def __init__(
        self,
        specifications: tuple[ToolSpec, ...],
        *,
        clock: Callable[[], float] = time.monotonic,
        approval_ttl_seconds: float = 300.0,
    ) -> None:
        self.specifications = {spec.name: spec for spec in specifications}
        if len(self.specifications) != len(specifications):
            raise ValueError("tool names must be unique")
        if approval_ttl_seconds <= 0:
            raise ValueError("approval_ttl_seconds must be positive")
        self._clock = clock
        self._approval_ttl_seconds = approval_ttl_seconds
        self._open_challenges: dict[str, ApprovalChallenge] = {}
        self._spent_challenges: set[str] = set()

    def issue_approval_challenge(
        self,
        principal: Principal,
        request: ToolRequest,
        *,
        ttl_seconds: float | None = None,
    ) -> ApprovalChallenge:
        """Mint a single-use ticket for one exact operation.

        `secrets.token_urlsafe` rather than anything derived from the request,
        because a challenge computed from values the model can see is a challenge
        the model can compute. The only unguessable input available here is the
        system CSPRNG.
        """
        ttl = self._approval_ttl_seconds if ttl_seconds is None else ttl_seconds
        if ttl <= 0:
            raise ValueError("ttl_seconds must be positive")
        challenge = ApprovalChallenge(
            challenge=secrets.token_urlsafe(24),
            subject=principal.subject,
            tenant_id=principal.tenant_id,
            tool=request.tool,
            idempotency_key=request.idempotency_key,
            expires_at=self._clock() + ttl,
        )
        self._open_challenges[challenge.challenge] = challenge
        return challenge

    def _consume_challenge(self, approval: Approval) -> str:
        """Spend the approval's challenge, or say why it cannot be spent.

        Returns an empty string when the challenge was valid and is now spent.

        Consumption happens at the authorization decision rather than after the
        effect succeeds. That direction is deliberate: a crash between the decision
        and the effect costs one re-approval, while the other direction leaves a
        live one-time token lying around after a failure, which is the case an
        attacker is most able to arrange.
        """
        if approval.challenge in self._spent_challenges:
            return "approval challenge was already used"

        issued = self._open_challenges.get(approval.challenge)
        if issued is None:
            return "unknown approval challenge"

        if self._clock() >= issued.expires_at:
            del self._open_challenges[approval.challenge]
            return "approval challenge expired"

        expected = Approval(
            issued.subject,
            issued.tenant_id,
            issued.tool,
            issued.idempotency_key,
            issued.challenge,
        )
        if approval != expected:
            return "approval does not match the operation its challenge was issued for"

        del self._open_challenges[approval.challenge]
        self._spent_challenges.add(approval.challenge)
        return ""

    def authorize(
        self,
        principal: Principal,
        request: ToolRequest,
        *,
        approval: Approval | None = None,
        scope: RequestScope | None = None,
    ) -> AuthorizationDecision:
        """Decide one proposed call, cheapest and most attacker-relevant checks first.

        The first check is the one that matters most: a proposal naming a trusted
        field is rejected outright rather than corrected, because silently
        overwriting it turns an attack into a successful call with no trace. What
        follows narrows in order: arguments the tool does not accept, arguments it
        requires, the role the principal holds, the record a subject-keyed tool may
        be pointed at, an idempotency key for anything that writes, and a human
        approval bound to this exact irreversible operation.

        Trusted values are attached to the returned arguments only after all of that,
        so a caller can never receive a tenant the model supplied.
        """

        spec = self.specifications.get(request.tool)
        if spec is None:
            return AuthorizationDecision(False, "unknown tool", {})

        supplied = frozenset(request.arguments)
        forbidden = supplied & self._TRUSTED_FIELDS
        if forbidden:
            return AuthorizationDecision(
                False,
                f"model supplied trusted fields: {sorted(forbidden)}",
                {},
            )
        unknown = supplied - spec.argument_names
        if unknown:
            return AuthorizationDecision(False, f"unknown arguments: {sorted(unknown)}", {})
        # An allowlist of names bounds what a proposal may contain, not what it must.
        # Without this, a call that omits its object authorizes and fails somewhere
        # further downstream, where the denial is no longer a policy decision.
        missing = spec.required_arguments - supplied
        if missing:
            return AuthorizationDecision(
                False, f"missing required arguments: {sorted(missing)}", {}
            )
        if not principal.roles & spec.allowed_roles:
            return AuthorizationDecision(False, "principal lacks an allowed role", {})

        # A role grants the capability. It does not say which record the
        # capability may be aimed at, and for a tool keyed by a person that is
        # the question that decides whose data leaves. Every check above passes
        # for a support agent reading a stranger's history: the tenant matches,
        # the role matches, the arguments are well formed. What does not match is
        # the case the request belongs to, and the model chose that argument after
        # reading text an attacker wrote.
        if spec.data_subject_argument:
            if scope is None:
                return AuthorizationDecision(
                    False, f"{spec.name} is subject-scoped and the request carries no scope", {}
                )
            requested = request.arguments[spec.data_subject_argument]
            if requested != scope.data_subject:
                # Refused on what it names rather than quietly rewritten to the
                # scoped subject. A silently corrected pivot returns data the
                # caller did ask for and leaves no evidence that something tried.
                return AuthorizationDecision(
                    False,
                    f"{spec.data_subject_argument} is outside this request's scope",
                    {},
                )

        if spec.risk >= ToolRisk.REVERSIBLE_WRITE and not request.idempotency_key.strip():
            return AuthorizationDecision(False, "write requires an idempotency key", {})

        if spec.risk is ToolRisk.IRREVERSIBLE:
            if approval is None:
                return AuthorizationDecision(
                    False, "irreversible action requires a bound human approval", {}
                )
            # Binding first, so a mis-aimed approval is refused on what it names
            # rather than on the freshness of its ticket. The two failures want
            # different reasons in the log: one is a confused deputy, the other is
            # a replay.
            expected = Approval(
                principal.subject,
                principal.tenant_id,
                request.tool,
                request.idempotency_key,
                approval.challenge,
            )
            if approval != expected:
                return AuthorizationDecision(
                    False, "irreversible action requires a bound human approval", {}
                )
            problem = self._consume_challenge(approval)
            if problem:
                return AuthorizationDecision(False, problem, {})

        effective = dict(request.arguments)
        effective["tenant_id"] = principal.tenant_id
        effective["requested_by"] = principal.subject
        return AuthorizationDecision(
            True,
            "authorized by trusted session context",
            effective,
            spec.timeout_seconds,
            spec.maximum_output_bytes,
        )
