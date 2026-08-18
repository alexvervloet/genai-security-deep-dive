"""Egress policy and SSRF-resistant URL planning.

This module deliberately stops before making a network request. The security boundary
is deciding which resolved destination may be reached, then reapplying that decision
after every redirect and DNS resolution.
"""

from __future__ import annotations

from dataclasses import dataclass
import ipaddress
from typing import Callable, Iterable
from urllib.parse import urlsplit


Resolver = Callable[[str], Iterable[str]]


@dataclass(frozen=True)
class EgressPolicy:
    allowed_hosts: frozenset[str]
    allowed_schemes: frozenset[str] = frozenset({"https"})
    allowed_ports: frozenset[int] = frozenset({443})


@dataclass(frozen=True)
class EgressDecision:
    allowed: bool
    reason: str
    host: str = ""
    resolved_addresses: tuple[str, ...] = ()


def authorize_url(url: str, policy: EgressPolicy, resolver: Resolver) -> EgressDecision:
    try:
        parsed = urlsplit(url)
        port = parsed.port
    except ValueError as exc:
        return EgressDecision(False, f"invalid URL: {exc}")

    scheme = parsed.scheme.casefold()
    host = (parsed.hostname or "").casefold().rstrip(".")
    effective_port = port if port is not None else (443 if scheme == "https" else 80)
    if scheme not in policy.allowed_schemes:
        return EgressDecision(False, "scheme is not allowed", host)
    if parsed.username is not None or parsed.password is not None:
        return EgressDecision(False, "userinfo is not allowed", host)
    if not host or host not in policy.allowed_hosts:
        return EgressDecision(False, "host is not explicitly allowed", host)
    if effective_port not in policy.allowed_ports:
        return EgressDecision(False, "port is not allowed", host)

    try:
        resolved = tuple(sorted(set(resolver(host))))
    except OSError as exc:
        return EgressDecision(False, f"DNS resolution failed: {exc}", host)
    if not resolved:
        return EgressDecision(False, "host resolved to no addresses", host)

    for address in resolved:
        try:
            parsed_address = ipaddress.ip_address(address)
        except ValueError:
            return EgressDecision(False, f"resolver returned invalid address: {address}", host)
        if not parsed_address.is_global:
            return EgressDecision(
                False,
                f"destination is not globally routable: {address}",
                host,
                resolved,
            )
    return EgressDecision(True, "destination passed host and address policy", host, resolved)


def authorize_redirect_chain(
    urls: Iterable[str], policy: EgressPolicy, resolver: Resolver
) -> list[EgressDecision]:
    decisions: list[EgressDecision] = []
    for url in urls:
        decision = authorize_url(url, policy, resolver)
        decisions.append(decision)
        if not decision.allowed:
            break
    return decisions
