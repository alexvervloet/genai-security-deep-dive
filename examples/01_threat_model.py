"""Lesson 1: model your system before selecting controls.

A top-ten list names recurring failure classes. It cannot tell you which tenant,
credential, index, or approval path matters in *your* system. Start with assets,
owners, trust boundaries, entry points, and consequences. Only then map risks to a
taxonomy so reviewers share a vocabulary.

Predict before running: does adding an OWASP category close a risk, or does the model
still report it until an enforceable mitigation is named?

Run it:

    python examples/01_threat_model.py

Next: lesson 2 keeps restricted values out of model context and output.
"""

from genai_security.threats import Asset, DataFlow, Risk, ThreatCategory, ThreatModel


def main() -> None:
    model = ThreatModel()
    model.add_asset(Asset("customer index", "team:retrieval", "confidential"))

    # This flow crosses from attacker-influenced documents into a privileged runtime.
    # Naming a category is useful, but it is not itself a control.
    model.add_flow(
        DataFlow(
            "retrieved text to agent",
            "customer index",
            "tool-enabled model",
            ("document text", "document metadata"),
            crosses_trust_boundary=True,
        )
    )
    model.add_risk(
        Risk(
            "R-001",
            ThreatCategory.PROMPT_INJECTION,
            "customer index",
            "uploaded document",
            impact=5,
            likelihood=4,
        )
    )

    print("INITIAL FINDINGS")
    for finding in model.findings():
        print(f"  - {finding}")

    # The mitigated version puts authorization outside the model and makes that
    # boundary reviewable. It does not claim prompt injection has been "solved."
    hardened = ThreatModel(assets=model.assets.copy())
    hardened.add_flow(
        DataFlow(
            "retrieved text to agent",
            "customer index",
            "tool-enabled model",
            ("document text", "document metadata"),
            crosses_trust_boundary=True,
            controls=("pre-retrieval ACL", "capability broker"),
        )
    )
    hardened.add_risk(
        Risk(
            "R-001",
            ThreatCategory.PROMPT_INJECTION,
            "customer index",
            "uploaded document",
            impact=5,
            likelihood=4,
            mitigation="authorize every effect using trusted session identity",
        )
    )
    print("\nAFTER ENFORCEABLE CONTROLS")
    print(f"  findings: {hardened.findings()}")
    print("\nTakeaway: a taxonomy organizes risks; boundaries and owners make them actionable.")


if __name__ == "__main__":
    main()
