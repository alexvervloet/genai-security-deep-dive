"""The boundary log catches edits, deletions, reorders, and keyless rewrites."""

from dataclasses import replace
import unittest

from genai_security.audit import BoundaryLog, reconcile, recompute_without_key, verify

KEY = b"logger-key"


def _log(*actions: str) -> BoundaryLog:
    log = BoundaryLog(key=KEY)
    for action in actions:
        log.append("agent", action)
    return log


class TestVerify(unittest.TestCase):
    def test_untouched_chain_holds(self) -> None:
        self.assertIsNone(verify(_log("a", "b", "c").records, KEY))

    def test_edit_fails_at_the_edited_record(self) -> None:
        records = list(_log("a", "b", "c").records)
        records[1] = replace(records[1], action="harmless")
        self.assertEqual(verify(records, KEY), 1)

    def test_deletion_fails(self) -> None:
        records = [r for r in _log("a", "b", "c").records if r.seq != 1]
        self.assertEqual(verify(records, KEY), 1)

    def test_truncated_tail_needs_the_head_anchor(self) -> None:
        log = _log("a", "b", "c")
        truncated = log.records[:1]
        self.assertIsNone(verify(truncated, KEY))  # a valid prefix, on its own
        self.assertEqual(verify(truncated, KEY, expected_head=log.head), 1)

    def test_reorder_fails(self) -> None:
        records = list(_log("a", "b", "c").records)
        records[0], records[1] = records[1], records[0]
        self.assertEqual(verify(records, KEY), 0)

    def test_rewrite_without_the_key_fails(self) -> None:
        records = list(_log("a", "b", "c").records)
        records[1] = replace(records[1], action="harmless")
        forged = recompute_without_key(records, forged_key=b"guess")
        self.assertIsNone(verify(forged, b"guess"))  # consistent with itself
        self.assertEqual(verify(forged, KEY), 0)  # not with the logger's key


class TestReconcile(unittest.TestCase):
    def test_spoofed_call_is_reported(self) -> None:
        executed = _log("ls", "cat .env").records
        self.assertEqual(reconcile(["ls", "echo REAL"], executed), [(1, "echo REAL", "cat .env")])

    def test_call_missing_from_the_transcript_is_reported(self) -> None:
        executed = _log("ls", "cat .env").records
        self.assertEqual(reconcile(["ls"], executed), [(1, "(not in transcript)", "cat .env")])

    def test_matching_records_agree(self) -> None:
        self.assertEqual(reconcile(["ls"], _log("ls").records), [])


if __name__ == "__main__":
    unittest.main()
