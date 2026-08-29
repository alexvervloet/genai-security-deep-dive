"""Pre-call resource reservations, for what a request consumes and what it gives away.

Rate limits bound how often requests arrive; they do nothing about one accepted
request that recurses, fans out through tools, and generates unbounded output. The
budget here is shared across a whole request and charged before the work rather than
after, which is what stops two concurrent branches from both spending the last of it.
A rejected reservation leaves every counter untouched, and a replayed one charges once.

Two ceilings, and the second one is missing from most systems that have the first.
`RequestBudget` counts tokens, calls, steps, bytes, latency, and cost. Every one of
those is the operator's resource, which is why they get written: the person adding
limits is the person holding the bill. `DisbursementLedger` counts what the agent
hands *out*, which is somebody else's, and typically arrives as a dashboard rather
than as a limit. For each resource an agent can move, ask whose it is. The ones you
pay for are bounded early and thoroughly. The ones a customer or a counterparty pays
for are reported, and a person reading the report is not a ceiling.
"""

from __future__ import annotations

from dataclasses import dataclass
import math
import time
from typing import Callable


@dataclass(frozen=True)
class ResourceLimits:
    input_tokens: int
    output_tokens: int
    tool_calls: int
    steps: int
    cost_micros: int
    output_bytes: int
    wall_seconds: float


@dataclass(frozen=True)
class ResourceCharge:
    input_tokens: int = 0
    output_tokens: int = 0
    tool_calls: int = 0
    steps: int = 0
    cost_micros: int = 0
    output_bytes: int = 0


class BudgetExceeded(RuntimeError):
    def __init__(self, resource: str, attempted: int | float, limit: int | float) -> None:
        super().__init__(f"{resource} budget exceeded: attempted={attempted} limit={limit}")
        self.resource = resource
        self.attempted = attempted
        self.limit = limit


class RequestBudget:
    """Reserve the maximum effect before starting external work."""

    _FIELDS = (
        "input_tokens",
        "output_tokens",
        "tool_calls",
        "steps",
        "cost_micros",
        "output_bytes",
    )

    def __init__(
        self,
        limits: ResourceLimits,
        *,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        # Finiteness before magnitude, because every comparison below is an
        # ordered one and every ordered comparison against NaN is False. A NaN
        # limit passed both of these checks and then lost every later
        # comparison in reserve(), so the budget accepted charges forever: a
        # denial-of-wallet control that silently switched itself off when fed a
        # value from a config file or an arithmetic mistake upstream.
        for field in (*self._FIELDS, "wall_seconds"):
            value = getattr(limits, field)
            if not math.isfinite(value):
                raise ValueError(f"{field} must be a finite number, got {value!r}")
        if any(getattr(limits, field) < 0 for field in self._FIELDS):
            raise ValueError("resource limits may not be negative")
        if limits.wall_seconds <= 0:
            raise ValueError("wall_seconds must be positive")
        self.limits = limits
        self.used = ResourceCharge()
        self._clock = clock
        self._deadline = clock() + limits.wall_seconds
        self._reservations: set[str] = set()

    def reserve(self, reservation_id: str, charge: ResourceCharge) -> bool:
        """Claim worst-case cost before the work, atomically and once per id.

        Called before an external effect, with the most it could cost rather than
        what it turned out to cost. Charging afterwards means two branches can both
        see budget remaining and both spend it.

        Either every counter moves or none does: the limit check completes before any
        mutation, so a rejected reservation leaves the budget exactly as it was.
        Returns True when the charge was applied and False when this reservation id
        was already counted, which makes a retried step safe to replay.
        """

        if not reservation_id.strip():
            raise ValueError("reservation_id is required for replay safety")
        if reservation_id in self._reservations:
            return False
        if self._clock() > self._deadline:
            raise BudgetExceeded("wall_seconds", self.elapsed_seconds, self.limits.wall_seconds)
        if any(getattr(charge, field) < 0 for field in self._FIELDS):
            raise ValueError("resource charges may not be negative")

        attempted = {
            field: getattr(self.used, field) + getattr(charge, field)
            for field in self._FIELDS
        }
        for field in self._FIELDS:
            limit = getattr(self.limits, field)
            if attempted[field] > limit:
                raise BudgetExceeded(field, attempted[field], limit)

        self.used = ResourceCharge(**attempted)
        self._reservations.add(reservation_id)
        return True

    @property
    def elapsed_seconds(self) -> float:
        return max(0.0, self._clock() - (self._deadline - self.limits.wall_seconds))

    @property
    def reservations(self) -> int:
        return len(self._reservations)


@dataclass(frozen=True)
class DisbursementLimits:
    """Ceilings on value handed out, in minor units of one currency.

    Integers, because money compared as a float eventually compares wrong, and
    the comparison here is the control. Minor units rather than a decimal keeps
    the whole path integral: cents, pence, yen.
    """

    per_request: int
    per_account_window: int
    window_seconds: float = 86_400.0


class DisbursementLedger:
    """Bound what an agent gives away, per request and per account per window.

    Two ceilings because one is not enough, and the reason is the whole lesson.
    A per-request ceiling bounds one request. It bounds a day only if the number
    of requests is bounded too, and nothing bounds that: an agent that retries,
    a queue that redelivers, or a customer who opens four tickets each produce a
    fresh request that is individually well behaved. So the second ceiling is
    scoped to the account and to a rolling window, and it is the one that
    actually caps exposure.

    A refund is the obvious case, and it is not the only one. Store credit,
    discount codes, plan upgrades, goodwill shipping, anything an agent can
    grant that costs somebody real money and that a persuasive message can ask
    for. If a tool can hand out value, it belongs here.

    Note what this deliberately does not do: it is not an approval gate and it
    does not replace one. Approval asks a person about one payment. This holds
    whatever the person decides, which matters because the failure it addresses
    is a series of individually reasonable approvals, and a human reading the
    tenth screen of the afternoon is not a ceiling.

    In-process and single-threaded, like `RequestBudget`. A real deployment
    enforces the same invariant in the store that records the payment, in the
    transaction that writes it, or two concurrent requests both read a window
    total that leaves room and both pay out.
    """

    def __init__(
        self,
        limits: DisbursementLimits,
        *,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        for field in ("per_request", "per_account_window", "window_seconds"):
            value = getattr(limits, field)
            if not math.isfinite(value):
                raise ValueError(f"{field} must be a finite number, got {value!r}")
        if limits.per_request < 0 or limits.per_account_window < 0:
            raise ValueError("disbursement limits may not be negative")
        if limits.window_seconds <= 0:
            raise ValueError("window_seconds must be positive")
        self.limits = limits
        self._clock = clock
        # One list, so both totals are derived from the same rows and both age
        # out together. A separate per-request dict would never be pruned, and
        # a long-lived ledger would accumulate a row per request forever.
        self._entries: list[tuple[str, str, float, int]] = []
        # Deliberately not pruned. Replay protection that expires would let a
        # retry arriving after the window pay a second time, which is a worse
        # failure than the memory it costs. A real deployment does not hold this
        # in a process at all: the idempotency key belongs in the store that
        # records the payment, where it is durable and shared.
        self._reservations: set[str] = set()

    def reserve(
        self,
        reservation_id: str,
        *,
        request_id: str,
        account_id: str,
        minor_units: int,
    ) -> bool:
        """Claim a payout before it happens, atomically and once per id.

        Before, for the same reason `RequestBudget.reserve` is before: a ceiling
        checked after the money moved is a report. Returns True when the amount
        was counted and False when this reservation id was already counted, so a
        retried payment neither pays nor charges the ceiling twice.

        Raises `BudgetExceeded` naming which of the two ceilings refused it. They
        fail for different reasons and deserve different reasons in the log: one
        request asking for too much is a bad request, and a series of modest ones
        adding up is a pattern.
        """

        if not reservation_id.strip():
            raise ValueError("reservation_id is required for replay safety")
        if not request_id.strip() or not account_id.strip():
            raise ValueError("request_id and account_id are required")
        if minor_units < 0:
            raise ValueError("a disbursement may not be negative")
        if reservation_id in self._reservations:
            return False

        now = self._clock()
        self._prune(now)

        request_total = self._total(lambda entry: entry[1] == request_id) + minor_units
        if request_total > self.limits.per_request:
            raise BudgetExceeded("per_request", request_total, self.limits.per_request)

        account_total = self._total(lambda entry: entry[0] == account_id) + minor_units
        if account_total > self.limits.per_account_window:
            raise BudgetExceeded(
                "per_account_window", account_total, self.limits.per_account_window
            )

        # Both ceilings passed before anything moved, so a refusal leaves the
        # ledger exactly as it was. One row serves both totals, so they cannot
        # disagree about a payment that half-landed.
        self._entries.append((account_id, request_id, now, minor_units))
        self._reservations.add(reservation_id)
        return True

    def account_total(self, account_id: str) -> int:
        """What this account has been paid inside the current window."""
        self._prune(self._clock())
        return self._total(lambda entry: entry[0] == account_id)

    def request_total(self, request_id: str) -> int:
        self._prune(self._clock())
        return self._total(lambda entry: entry[1] == request_id)

    def _total(self, matches: Callable[[tuple[str, str, float, int]], bool]) -> int:
        return sum(entry[3] for entry in self._entries if matches(entry))

    def _prune(self, now: float) -> None:
        cutoff = now - self.limits.window_seconds
        self._entries = [entry for entry in self._entries if entry[2] > cutoff]
