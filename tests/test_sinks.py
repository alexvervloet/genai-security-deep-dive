from __future__ import annotations

import unittest

from genai_security.sinks import (
    OutputContractError,
    customer_lookup_query,
    parse_support_action,
    render_model_text,
)


class OutputSinkTests(unittest.TestCase):
    def test_valid_action_is_normalized(self) -> None:
        action = parse_support_action(
            '{"action":"open_ticket","customer_id":" cus-123456 ",'
            '"reason":"Password reset failed"}'
        )
        self.assertEqual(action.customer_id, "CUS-123456")

    def test_unknown_field_is_rejected_not_ignored(self) -> None:
        with self.assertRaisesRegex(OutputContractError, "admin"):
            parse_support_action(
                '{"action":"lookup_customer","customer_id":"CUS-123456",'
                '"reason":"lookup","admin":true}'
            )

    def test_identifier_cannot_smuggle_sql(self) -> None:
        with self.assertRaisesRegex(OutputContractError, "customer_id"):
            parse_support_action(
                '{"action":"lookup_customer",'
                '"customer_id":"CUS-123456\' OR 1=1 --","reason":"lookup"}'
            )

    def test_query_keeps_values_out_of_sql_syntax(self) -> None:
        sql, parameters = customer_lookup_query("CUS-123456")
        self.assertEqual(parameters, ("CUS-123456",))
        self.assertNotIn("CUS-123456", sql)

    def test_html_is_escaped_as_text(self) -> None:
        rendered = render_model_text('<img src=x onerror="steal()">')
        self.assertNotIn("<img", rendered)
        self.assertIn("&lt;img", rendered)


if __name__ == "__main__":
    unittest.main()
