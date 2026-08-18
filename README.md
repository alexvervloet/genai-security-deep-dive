# GenAI Security: A Guided Deep Dive

Prompt injection is one attack. A production generative-AI system also has data,
models, dependencies, retrieval indexes, tools, identities, interpreters, networks,
budgets, logs, and operators. Every one is part of its security boundary.

This course builds a small security control plane around a deterministic, offline AI
application. It begins with a threat model and ends with a release review that attacks
the same naive and hardened system, contains an incident, and emits evidence an
engineer can inspect.

The one big idea:

> **Treat the model as an untrusted principal, not a security boundary.**

Model output is untrusted input. Model intent never grants authority. Enforceable
boundaries live in ordinary code: trusted identity, least privilege, validated sinks,
network policy, isolation, provenance, budgets, audit records, and tested recovery.

This is a bonus dive that follows
[Prompt Injection & Guardrails](https://github.com/alexvervloet/prompt-injection-deep-dive)
and [AI Data Engineering](https://github.com/alexvervloet/ai-data-engineering-deep-dive),
then feeds into
[Production](https://github.com/alexvervloet/ai-in-production-deep-dive). Prompt
injection remains the focused treatment of instruction/data confusion; this repository
covers the larger system that must remain safe when a model is wrong or compromised.

The complete course runs offline with Python's standard library. It makes no model
call, needs no API key, and contacts no external service. That is deliberate: the
controls must be testable independently of whichever model happens to sit inside them.

## Setup

Python 3.11 or newer is required.

```bash
python3 -m venv .venv
source .venv/bin/activate          # Windows: .venv\Scripts\activate
pip install -r requirements.txt
python check_setup.py
```

Run the complete offline verification at any time:

```bash
python -m unittest discover -v
```

## Learning path

| # | Lesson | Security question |
|---|--------|-------------------|
| 1 | Threat modelling | What are the assets, trust boundaries, entry points, and abuse cases? |
| 2 | Sensitive data | What data should never enter context, logs, or output? |
| 3 | Supply-chain provenance | Which exact model, dataset, prompt, and dependency artifact did we approve? |
| 4 | Poisoning | Can one untrusted record change the corpus or behavior without detection? |
| 5 | Output handling | Which parser or interpreter will consume model output next? |
| 6 | Agency and identity | Which principal authorizes a tool call, and what may it do? |
| 7 | Vector isolation | Can retrieval cross tenants, ACLs, or provenance boundaries? |
| 8 | Egress and SSRF | Which destinations can model-selected URLs reach? |
| 9 | Sandboxing | What remains reachable after generated code escapes its intended operation? |
| 10 | Resource controls | How much time, recursion, input, output, and money can one request consume? |
| 11 | Red-team gates | Do defenses reduce attack success without destroying benign utility? |
| 12 | Incident response | Can operators contain, preserve evidence, rotate, recover, and prove readiness? |

The hands-on capstone combines every layer and emits `security-report.json`, a local
release-evidence artifact ignored by Git.

## Standards baseline

The lesson map is anchored to the 2025 OWASP Top 10 for LLM and GenAI applications,
with agent identity and tool risks informed by OWASP's 2026 Agentic Top 10. Lifecycle
practice follows NIST SP 800-218A and the NIST AI RMF Generative AI Profile. Threat
language uses MITRE ATLAS and CWE where applicable; provenance follows the SLSA model.
These are dated baselines, not claims that a top-ten list is a complete threat model.

Detailed run instructions, expected observations, production boundaries, file maps,
and primary references are added alongside the executable lessons below.
