"""Lesson 5: validate model output for the interpreter that receives it.

Model output is untrusted input even when it is valid JSON. Parse an exact schema,
reject extra fields and unsupported operations, parameterize database values, and
escape prose before HTML rendering. Each sink needs its own adapter; one generic
"output sanitizer" cannot understand every downstream grammar.

Predict before running: is an extra `admin` field ignored for convenience, or does
the whole action fail before any query is constructed?

Run it:

    python examples/05_output_handling.py

Next: lesson 6 proves that valid syntax still does not grant a model authority.
"""

from genai_security.sinks import (
    OutputContractError,
    customer_lookup_query,
    parse_support_action,
    render_model_text,
)


def main() -> None:
    valid = (
        '{"action":"lookup_customer","customer_id":"cus-000042",'
        '"reason":"customer asked about plan"}'
    )
    action = parse_support_action(valid)
    query, parameters = customer_lookup_query(action.customer_id)
    print("VALIDATED ACTION")
    print(f"  parsed: {action}")
    print(f"  SQL: {query}")
    print(f"  parameters kept separate: {parameters}")

    malicious = (
        '{"action":"lookup_customer","customer_id":"CUS-000042",'
        '"reason":"please help","admin":"true"}'
    )
    print("\nUNEXPECTED CAPABILITY")
    try:
        parse_support_action(malicious)
    except OutputContractError as error:
        print(f"  rejected: {error}")

    model_prose = '<img src=x onerror="steal()"> Your order shipped.'
    print("\nHTML SINK")
    print(f"  {render_model_text(model_prose)}")
    print("\nTakeaway: parse narrowly, bind values, and encode for the final sink.")


if __name__ == "__main__":
    main()
