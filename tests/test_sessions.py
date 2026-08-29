from __future__ import annotations

import unittest

from genai_security.sessions import ConversationStore, Turn


class FakeClock:
    def __init__(self) -> None:
        self.now = 100.0

    def __call__(self) -> float:
        return self.now


class ConversationHandleTests(unittest.TestCase):
    def setUp(self) -> None:
        self.clock = FakeClock()
        self.store = ConversationStore(clock=self.clock, ttl_seconds=600.0)

    def test_handles_are_unguessable_and_distinct(self) -> None:
        handles = {self.store.open("acme", "user:ada").handle for _ in range(50)}
        self.assertEqual(len(handles), 50)
        self.assertTrue(all(len(h) >= 24 for h in handles))

    def test_owner_resumes_its_own_conversation(self) -> None:
        opened = self.store.open("acme", "user:ada")
        result = self.store.resume(opened.handle, "acme", "user:ada")
        self.assertTrue(result.allowed)
        self.assertIs(result.conversation, opened)

    def test_another_subject_in_the_same_tenant_cannot_resume(self) -> None:
        opened = self.store.open("acme", "user:ada")
        self.assertFalse(self.store.resume(opened.handle, "acme", "user:bob").allowed)

    def test_the_same_subject_in_another_tenant_cannot_resume(self) -> None:
        opened = self.store.open("acme", "user:ada")
        self.assertFalse(self.store.resume(opened.handle, "beta", "user:ada").allowed)

    def test_a_denied_resume_does_not_reveal_whether_the_handle_exists(self) -> None:
        # Distinguishing "no such conversation" from "not yours" hands a prober a
        # membership oracle over the handle space.
        opened = self.store.open("acme", "user:ada")
        not_yours = self.store.resume(opened.handle, "acme", "user:bob")
        no_such = self.store.resume("definitely-not-a-handle", "acme", "user:bob")
        self.assertEqual(not_yours.reason, no_such.reason)
        self.assertIsNone(not_yours.conversation)

    def test_a_conversation_expires(self) -> None:
        opened = self.store.open("acme", "user:ada")
        self.clock.now += 601.0
        result = self.store.resume(opened.handle, "acme", "user:ada")
        self.assertFalse(result.allowed)
        self.assertIn("expired", result.reason)

    def test_ttl_must_be_positive(self) -> None:
        with self.assertRaises(ValueError):
            ConversationStore(ttl_seconds=0)


class TurnSubjectTests(unittest.TestCase):
    def setUp(self) -> None:
        self.clock = FakeClock()
        self.store = ConversationStore(clock=self.clock)
        self.conversation = self.store.open("acme", "user:ada")
        self.store.append(
            self.conversation, "user", "Prep the review for A", subject_id="client:A"
        )
        self.store.append(
            self.conversation,
            "assistant",
            "A owes 58k, due September 12",
            subject_id="client:A",
        )
        self.store.append(
            self.conversation, "user", "Now prep B", subject_id="client:B"
        )

    def test_a_turn_must_record_its_subject(self) -> None:
        with self.assertRaises(ValueError):
            Turn(role="user", text="what about the September obligation?", subject_id="", at=1.0)

    def test_a_turn_role_is_constrained(self) -> None:
        with self.assertRaises(ValueError):
            Turn(role="system", text="x", subject_id="client:A", at=1.0)

    def test_material_from_another_subject_is_withheld(self) -> None:
        # The failure this module exists for. The conversation is legitimately the
        # operator's, every turn in it is one they were authorized to see, and the
        # answer being composed is about B.
        admitted, withheld = self.store.materialize(self.conversation, "client:B")
        self.assertEqual([t.text for t in admitted], ["Now prep B"])
        self.assertEqual(len(withheld), 2)
        self.assertTrue(all(t.subject_id == "client:A" for t in withheld))

    def test_withheld_turns_are_returned_rather_than_dropped(self) -> None:
        # "The model never saw it" and "the model saw it and ignored it" are
        # different incidents, and only one of them is a fence failure.
        _, withheld = self.store.materialize(self.conversation, "client:B")
        self.assertIn("September 12", " ".join(t.text for t in withheld))

    def test_a_turn_naming_nobody_is_still_correctly_attributed(self) -> None:
        # The whole reason the subject is recorded rather than inferred: there is
        # nothing in this text to infer it from.
        self.store.append(
            self.conversation,
            "user",
            "what about the September obligation?",
            subject_id="client:B",
        )
        admitted, _ = self.store.materialize(self.conversation, "client:B")
        self.assertEqual(len(admitted), 2)
        admitted_a, _ = self.store.materialize(self.conversation, "client:A")
        self.assertTrue(all("September obligation" not in t.text for t in admitted_a))

    def test_subjects_in_lists_every_subject_touched_oldest_first(self) -> None:
        self.assertEqual(
            self.store.subjects_in(self.conversation), ("client:A", "client:B")
        )

    def test_a_single_subject_conversation_withholds_nothing(self) -> None:
        clean = self.store.open("acme", "user:ada")
        self.store.append(clean, "user", "Prep A", subject_id="client:A")
        admitted, withheld = self.store.materialize(clean, "client:A")
        self.assertEqual(len(admitted), 1)
        self.assertEqual(withheld, ())


if __name__ == "__main__":
    unittest.main()
