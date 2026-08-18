from __future__ import annotations

import unittest

from genai_security.provenance import Artifact, ProvenancePolicy, ReleaseManifest


class ProvenanceTests(unittest.TestCase):
    def setUp(self) -> None:
        self.model = Artifact.record(
            name="answer-model",
            kind="model",
            version="sha256:abc123",
            source="registry.acme.example/models/answer",
            payload=b"approved model bytes",
        )
        self.prompt = Artifact.record(
            name="support-prompt",
            kind="prompt",
            version="git:4f08a9",
            source="git.acme.example/ai/prompts",
            payload=b"approved prompt",
        )
        self.manifest = ReleaseManifest(
            "2026.08.18",
            "security-v3",
            "release-bot",
            (self.model, self.prompt),
        )

    def test_digest_detects_tampered_model(self) -> None:
        findings = self.manifest.verify_payloads(
            {
                "answer-model": b"tampered model bytes",
                "support-prompt": b"approved prompt",
            }
        )
        self.assertEqual(findings, ["digest mismatch: answer-model"])

    def test_unlisted_artifact_is_rejected(self) -> None:
        findings = self.manifest.verify_payloads(
            {
                "answer-model": b"approved model bytes",
                "support-prompt": b"approved prompt",
                "mystery-adapter": b"unknown",
            }
        )
        self.assertEqual(findings, ["unapproved artifact: mystery-adapter"])

    def test_signature_binds_the_approval_manifest(self) -> None:
        key = b"offline-demo-release-key"
        signature = self.manifest.sign_for_demo(key)
        self.assertTrue(self.manifest.verify_demo_signature(key, signature))
        changed = ReleaseManifest(
            self.manifest.release,
            "security-v4",
            self.manifest.approved_by,
            self.manifest.artifacts,
        )
        self.assertFalse(changed.verify_demo_signature(key, signature))

    def test_policy_rejects_floating_versions_and_unknown_sources(self) -> None:
        floating = Artifact.record(
            name="embedder",
            kind="model",
            version="latest",
            source="downloads.example.net/models/embedder",
            payload=b"weights",
        )
        manifest = ReleaseManifest("r1", "p1", "alex", (floating,))
        policy = ProvenancePolicy(
            ("registry.acme.example/", "git.acme.example/"),
            frozenset({"model", "prompt"}),
        )
        self.assertEqual(
            policy.evaluate(manifest),
            [
                "missing required kind: prompt",
                "unapproved source: embedder",
                "floating version: embedder",
            ],
        )


if __name__ == "__main__":
    unittest.main()
