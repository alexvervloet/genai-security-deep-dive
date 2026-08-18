"""Data minimization and disclosure controls for model context and output."""

from __future__ import annotations

from dataclasses import dataclass
from enum import IntEnum
import hashlib
import re


class Classification(IntEnum):
    PUBLIC = 0
    INTERNAL = 1
    CONFIDENTIAL = 2
    RESTRICTED = 3


@dataclass(frozen=True)
class DataField:
    name: str
    value: str
    classification: Classification
    allowed_purposes: frozenset[str]

    @property
    def fingerprint(self) -> str:
        return hashlib.sha256(self.value.encode("utf-8")).hexdigest()[:12]


@dataclass(frozen=True)
class DataDecision:
    field: str
    fingerprint: str
    included: bool
    reason: str


class ContextBuilder:
    """Build least-data context and emit metadata-only audit decisions."""

    def __init__(self, maximum: Classification) -> None:
        self.maximum = maximum

    def build(
        self, fields: list[DataField], *, purpose: str
    ) -> tuple[dict[str, str], list[DataDecision]]:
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
                DataDecision(field.name, field.fingerprint, included, reason)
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
