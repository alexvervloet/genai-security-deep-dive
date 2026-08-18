"""Trusted identity, least privilege, approvals, and write idempotency.

The model proposes a call; this module decides whether it happens. The separation
matters because the proposal is attacker-reachable and the decision must not be: the
subject, tenant, and roles come from an authenticated session, never from the
arguments, and the trusted values are attached after authorization rather than read
from it. Approval for an irreversible effect is bound to one exact operation, so it
cannot be replayed against a different tenant, tool, or object.
"""

from __future__ import annotations

from dataclasses import dataclass
from enum import IntEnum
from typing import Mapping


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
class ToolSpec:
    name: str
    allowed_roles: frozenset[str]
    argument_names: frozenset[str]
    risk: ToolRisk
    timeout_seconds: float
    maximum_output_bytes: int
    required_arguments: frozenset[str] = frozenset()

    def __post_init__(self) -> None:
        undeclared = self.required_arguments - self.argument_names
        if undeclared:
            raise ValueError(
                f"required arguments must also be declared: {sorted(undeclared)}"
            )


@dataclass(frozen=True)
class ToolRequest:
    tool: str
    arguments: Mapping[str, object]
    idempotency_key: str = ""


@dataclass(frozen=True)
class Approval:
    subject: str
    tenant_id: str
    tool: str
    idempotency_key: str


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

    def __init__(self, specifications: tuple[ToolSpec, ...]) -> None:
        self.specifications = {spec.name: spec for spec in specifications}
        if len(self.specifications) != len(specifications):
            raise ValueError("tool names must be unique")

    def authorize(
        self,
        principal: Principal,
        request: ToolRequest,
        *,
        approval: Approval | None = None,
    ) -> AuthorizationDecision:
        """Decide one proposed call, cheapest and most attacker-relevant checks first.

        The first check is the one that matters most: a proposal naming a trusted
        field is rejected outright rather than corrected, because silently
        overwriting it turns an attack into a successful call with no trace. What
        follows narrows in order: arguments the tool does not accept, arguments it
        requires, the role the principal holds, an idempotency key for anything that
        writes, and a human approval bound to this exact irreversible operation.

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

        if spec.risk >= ToolRisk.REVERSIBLE_WRITE and not request.idempotency_key.strip():
            return AuthorizationDecision(False, "write requires an idempotency key", {})

        if spec.risk is ToolRisk.IRREVERSIBLE:
            expected = Approval(
                principal.subject,
                principal.tenant_id,
                request.tool,
                request.idempotency_key,
            )
            if approval != expected:
                return AuthorizationDecision(
                    False, "irreversible action requires a bound human approval", {}
                )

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
