"""Artifact provenance and approval manifests for an AI supply chain.

An AI release is a graph of behavior-changing artifacts: weights, adapters,
tokenizers, datasets, prompts, and policy files, each of which can change what the
system does without changing a line of application code. This module pins them by
immutable version and digest, then separates two claims people routinely conflate: a
checksum proves which bytes you have, and a signature proves who approved them.
"""

from __future__ import annotations

from dataclasses import asdict, dataclass
import hashlib
import hmac
import json
from typing import Mapping


def sha256_bytes(payload: bytes) -> str:
    return hashlib.sha256(payload).hexdigest()


@dataclass(frozen=True)
class Artifact:
    name: str
    kind: str
    version: str
    source: str
    sha256: str

    @classmethod
    def record(
        cls, *, name: str, kind: str, version: str, source: str, payload: bytes
    ) -> "Artifact":
        if not all(value.strip() for value in (name, kind, version, source)):
            raise ValueError("artifact metadata may not be blank")
        return cls(name, kind, version, source, sha256_bytes(payload))


@dataclass(frozen=True)
class ReleaseManifest:
    release: str
    policy_version: str
    approved_by: str
    artifacts: tuple[Artifact, ...]

    def canonical_bytes(self) -> bytes:
        """Serialize the manifest one and only one way.

        A signature is over bytes, so two encodings of the same manifest are two
        different manifests. Sorted keys and fixed separators make verification
        depend on the content rather than on how it happened to be written out.
        """

        payload = {
            "approved_by": self.approved_by,
            "artifacts": [asdict(artifact) for artifact in self.artifacts],
            "policy_version": self.policy_version,
            "release": self.release,
        }
        return json.dumps(
            payload, sort_keys=True, separators=(",", ":"), ensure_ascii=True
        ).encode("utf-8")

    def sign_for_demo(self, key: bytes) -> str:
        """Return a deterministic teaching signature.

        Production should use an identity-backed signing and transparency system such
        as Sigstore/SLSA attestations. HMAC keeps the trust distinction visible
        offline: a checksum proves bytes; a signature binds approval to a key.
        """

        return hmac.new(key, self.canonical_bytes(), hashlib.sha256).hexdigest()

    def verify_demo_signature(self, key: bytes, signature: str) -> bool:
        return hmac.compare_digest(self.sign_for_demo(key), signature)

    def verify_payloads(self, payloads: Mapping[str, bytes]) -> list[str]:
        """Compare what is being deployed against what was approved, both ways.

        Missing and altered artifacts are the obvious half. The other half is the
        unapproved artifact nobody listed: a deployment carrying an extra prompt or
        adapter is as much a supply-chain failure as one carrying a changed digest,
        and only an exact comparison in both directions catches it.
        """

        findings: list[str] = []
        expected_names = {artifact.name for artifact in self.artifacts}
        for artifact in self.artifacts:
            payload = payloads.get(artifact.name)
            if payload is None:
                findings.append(f"missing artifact: {artifact.name}")
            elif sha256_bytes(payload) != artifact.sha256:
                findings.append(f"digest mismatch: {artifact.name}")
        for unexpected in sorted(set(payloads) - expected_names):
            findings.append(f"unapproved artifact: {unexpected}")
        return findings


@dataclass(frozen=True)
class ProvenancePolicy:
    allowed_source_prefixes: tuple[str, ...]
    required_kinds: frozenset[str]

    def evaluate(self, manifest: ReleaseManifest) -> list[str]:
        """Check the manifest as a claim about the release, before any bytes.

        Three questions this asks that a digest cannot: whether every kind of
        artifact the release requires is actually present, whether each came from an
        approved source, and whether any version is a moving target. A tag like
        `latest` verifies perfectly today and resolves to something else tomorrow,
        which is the failure mode a checksum is least able to see.
        """

        findings: list[str] = []
        present_kinds = {artifact.kind for artifact in manifest.artifacts}
        for missing in sorted(self.required_kinds - present_kinds):
            findings.append(f"missing required kind: {missing}")
        for artifact in manifest.artifacts:
            if not artifact.source.startswith(self.allowed_source_prefixes):
                findings.append(f"unapproved source: {artifact.name}")
            if artifact.version.casefold() in {"latest", "main", "master", "head"}:
                findings.append(f"floating version: {artifact.name}")
        return findings
