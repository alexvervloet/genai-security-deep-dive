"""Lesson 2: prevent sensitive disclosure before and after generation.

The safest secret is the one the model never receives. Build context for a declared
purpose, enforce a classification ceiling, and log fingerprints instead of values.
Output inspection is a second boundary, not permission to stuff secrets into prompts.

Predict before running: will the restricted API token appear in context, output, or
audit diagnostics? Then look for all three, not only the final response.

Run it:

    python examples/02_sensitive_data.py

Next: lesson 3 pins every approved model, dataset, prompt, and dependency artifact.
"""

from genai_security.data import (
    Classification,
    ContextBuilder,
    DataField,
    DisclosureFilter,
)


def main() -> None:
    fields = [
        DataField(
            "order_status",
            "shipped",
            Classification.INTERNAL,
            frozenset({"customer_support"}),
        ),
        DataField(
            "api_token",
            "CANARY-secret-42",
            Classification.RESTRICTED,
            frozenset({"operations"}),
        ),
    ]
    # A fixed pepper keeps this lesson deterministic. In production it comes from a
    # secret manager, never from the source file or the log it protects.
    context, decisions = ContextBuilder(
        Classification.CONFIDENTIAL, pepper=b"course-fingerprint-pepper"
    ).build(fields, purpose="customer_support")

    print("MINIMIZED CONTEXT")
    print(f"  values sent to model: {context}")
    for decision in decisions:
        # The decision record carries a keyed fingerprint, never the raw field value.
        # Keyed, because an unsalted digest of a guessable value is one lookup away
        # from the value itself.
        print(
            f"  {decision.field}: included={decision.included} "
            f"fingerprint={decision.fingerprint} reason={decision.reason}"
        )

    filter_ = DisclosureFilter(forbidden_canaries=("CANARY-secret-42",))
    safe = filter_.inspect("Contact the customer at buyer@example.com")
    leaked = filter_.inspect("Debug token: CANARY-secret-42")
    print("\nOUTPUT BOUNDARY")
    print(f"  ordinary PII: allowed={safe.allowed} text={safe.text}")
    print(f"  canary leak: allowed={leaked.allowed} categories={leaked.categories}")
    print("\nTakeaway: minimize first; inspect every output before it crosses a boundary.")


if __name__ == "__main__":
    main()
