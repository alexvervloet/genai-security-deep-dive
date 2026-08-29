"""Pre-call resource reservations for cost and denial-of-wallet controls.

Rate limits bound how often requests arrive; they do nothing about one accepted
request that recurses, fans out through tools, and generates unbounded output. The
budget here is shared across a whole request and charged before the work rather than
after, which is what stops two concurrent branches from both spending the last of it.
A rejected reservation leaves every counter untouched, and a replayed one charges once.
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
