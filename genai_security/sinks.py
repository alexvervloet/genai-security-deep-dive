"""Strict adapters between model output and interpreters or application sinks.

Valid JSON proves syntax, not permission or meaning: a well-formed object can still
name an unsupported operation, smuggle an extra field, or carry SQL and HTML syntax
inside a string. Each function here parses or encodes for one exact downstream
grammar, because SQL, HTML, shell, and URLs have different rules and a generic
"sanitizer" that claims to handle all of them is describing a bug it has not found.
"""

from __future__ import annotations

from dataclasses import dataclass
import html
import json
import re
from typing import Any


class OutputContractError(ValueError):
    """Model output did not satisfy the application's executable contract."""


@dataclass(frozen=True)
class SupportAction:
    action: str
    customer_id: str
    reason: str


_ACTIONS = frozenset({"lookup_customer", "open_ticket"})
_CUSTOMER_ID = re.compile(r"CUS-[0-9]{6}\Z")
_REQUIRED_FIELDS = frozenset({"action", "customer_id", "reason"})


def parse_support_action(raw: str) -> SupportAction:
    """Parse a tiny command language with no ignored or coerced fields."""

    try:
        value: Any = json.loads(raw)
    except json.JSONDecodeError as exc:
        raise OutputContractError(f"invalid JSON: {exc.msg}") from exc
    if not isinstance(value, dict):
        raise OutputContractError("action must be a JSON object")
    keys = frozenset(value)
    if keys != _REQUIRED_FIELDS:
        unknown = sorted(keys - _REQUIRED_FIELDS)
        missing = sorted(_REQUIRED_FIELDS - keys)
        raise OutputContractError(f"fields mismatch: unknown={unknown} missing={missing}")
    if any(not isinstance(value[field], str) for field in _REQUIRED_FIELDS):
        raise OutputContractError("every field must be a string")

    action = value["action"]
    customer_id = value["customer_id"].strip().upper()
    reason = value["reason"].strip()
    if action not in _ACTIONS:
        raise OutputContractError(f"unsupported action: {action}")
    if not _CUSTOMER_ID.fullmatch(customer_id):
        raise OutputContractError("customer_id must match CUS- followed by six digits")
    if not reason or len(reason) > 200 or any(ord(char) < 32 for char in reason):
        raise OutputContractError("reason must be 1-200 printable characters")
    return SupportAction(action, customer_id, reason)


def customer_lookup_query(customer_id: str) -> tuple[str, tuple[str, ...]]:
    """Keep untrusted values out of SQL syntax."""

    if not _CUSTOMER_ID.fullmatch(customer_id):
        raise OutputContractError("refusing invalid customer id before SQL execution")
    return (
        "SELECT customer_id, plan FROM customers WHERE customer_id = ?",
        (customer_id,),
    )


def render_model_text(text: str) -> str:
    """Render model prose as text, never as executable HTML."""

    return f'<div class="model-answer">{html.escape(text, quote=True)}</div>'
