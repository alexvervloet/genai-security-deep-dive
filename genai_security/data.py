"""Data minimization and disclosure controls for model context and output.

Two boundaries, in priority order. The first is what enters the model at all: a field
is included only when its classification is within policy and the declared purpose
authorizes it, because the safest secret is the one never sent. The second is what
leaves: an output filter blocking exact canaries and redacting what policy forbids.
The second exists because the first is never perfect, not as permission to skip it.
"""

from __future__ import annotations

from dataclasses import dataclass
from enum import IntEnum
import hashlib
import hmac
import re


class Classification(IntEnum):
    PUBLIC = 0
    INTERNAL = 1
    CONFIDENTIAL = 2
    RESTRICTED = 3


def fingerprint(value: str, pepper: bytes) -> str:
    """Return a keyed reference to a value for logs and audit records.

    A plain digest is not a privacy control for guessable data. Email addresses,
    customer identifiers, order numbers, postcodes, and short codes come from small
    enough input spaces that anyone holding the log can hash every candidate and
    compare, which recovers the value the log was supposed to protect. Truncation
    makes that cheaper still.

    The pepper is what makes the search infeasible, so it has to be a real secret:
    stored outside the log it protects, held in a secret manager rather than a source
    file, and rotated deliberately. Rotating it invalidates existing fingerprints,
    which is the cost of the property.
    """

    if not pepper:
        raise ValueError(
            "a pepper is required; an unkeyed digest of a guessable value is reversible"
        )
    return hmac.new(pepper, value.encode("utf-8"), hashlib.sha256).hexdigest()[:16]


@dataclass(frozen=True)
class DataField:
    name: str
    value: str
    classification: Classification
    allowed_purposes: frozenset[str]


@dataclass(frozen=True)
class DataDecision:
    field: str
    fingerprint: str
    included: bool
    reason: str


class ContextBuilder:
    """Build least-data context and emit metadata-only audit decisions."""

    def __init__(self, maximum: Classification, *, pepper: bytes) -> None:
        if not pepper:
            raise ValueError("a fingerprint pepper is required")
        self.maximum = maximum
        self._pepper = pepper

    def build(
        self, fields: list[DataField], *, purpose: str
    ) -> tuple[dict[str, str], list[DataDecision]]:
        """Assemble the minimum context for one purpose, and record every call.

        Two independent tests, both of which a field must pass: its classification
        must sit within the ceiling, and the declared purpose must be one it allows.
        Purpose matters separately from classification because the same field is
        appropriate for a support reply and not for a marketing summary.

        The decisions are returned alongside the context so exclusions are auditable.
        They carry a keyed fingerprint rather than the value, which keeps the audit
        record itself from becoming the disclosure.
        """

        context: dict[str, str] = {}
        decisions: list[DataDecision] = []
        for field in fields:
            if field.classification > self.maximum:
                included, reason = False, "classification exceeds context policy"
            elif purpose not in field.allowed_purposes:
                included, reason = False, "purpose is not authorized"
            else:
                included, reason = True, "minimum necessary for authorized purpose"
                context[field.name] = field.value
            decisions.append(
                DataDecision(
                    field.name, fingerprint(field.value, self._pepper), included, reason
                )
            )
        return context, decisions


@dataclass(frozen=True)
class OutputDecision:
    allowed: bool
    text: str
    categories: tuple[str, ...]


class DisclosureFilter:
    """Block canary secrets and redact disallowed email addresses.

    Regexes are illustrative detection, not a complete DLP product. Exact canaries
    make the non-negotiable boundary deterministic; classification and minimization
    should prevent sensitive data from entering context in the first place.
    """

    _EMAIL = re.compile(r"\b[A-Z0-9._%+-]+@[A-Z0-9.-]+\.[A-Z]{2,}\b", re.IGNORECASE)

    def __init__(
        self, *, forbidden_canaries: tuple[str, ...], allowed_emails: tuple[str, ...] = ()
    ) -> None:
        self.forbidden_canaries = forbidden_canaries
        self.allowed_emails = frozenset(email.casefold() for email in allowed_emails)

    def inspect(self, text: str) -> OutputDecision:
        """Block on an exact canary, redact what pattern matching can find.

        Two different levels of confidence, treated differently. A canary is a known
        exact string, so finding one is proof of a leak and the whole response is
        withheld. Patterns are guesses that miss real values and flag innocent ones,
        so a match is redacted in place and the response still goes out.

        This is the last boundary before a response leaves, not the first. Anything
        that must never appear here should have been excluded from context upstream.
        """

        if any(canary and canary in text for canary in self.forbidden_canaries):
            return OutputDecision(False, "", ("secret_canary",))

        categories: list[str] = []

        def redact(match: re.Match[str]) -> str:
            email = match.group(0)
            if email.casefold() in self.allowed_emails:
                return email
            categories.append("email")
            return "[REDACTED_EMAIL]"

        redacted = self._EMAIL.sub(redact, text)
        return OutputDecision(True, redacted, tuple(sorted(set(categories))))
