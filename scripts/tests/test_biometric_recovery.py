"""Synthetic state-machine tests; physical reader interoperability is separate."""
import unittest
from hashlib import sha256

from biometric_recovery import Reply, TwicBiometricOperation, route
from piv_link_security import Channel


KEY = bytes(range(16))  # Public synthetic key.
TAG_BC = b"synthetic encrypted reference"
MATCH = Reply("PIVBIOMATCHR", 0, sha256(TAG_BC).digest())


class BiometricRoutingTests(unittest.TestCase):
    def test_admission_precedence(self):
        self.assertEqual(route(channel_ok=False, pd_supported=False,
                               invalid_parameters=True, biometric="no_match"),
                         None)
        self.assertEqual(route(channel_ok=False, protected_error_available=True),
                         Reply("PIVERROR", 0x0006))
        self.assertEqual(route(pd_supported=False, invalid_parameters=True), Reply("NAK", 3))
        self.assertEqual(route(modality_supported=False), Reply("NAK", 7))
        self.assertEqual(route(mode_supported=False), Reply("NAK", 9))
        self.assertEqual(route(invalid_parameters=True, biometric="no_match"),
                         Reply("PIVERROR", 5))

    def test_specific_outcomes_override_generic_errors(self):
        cases = [("match", 0), ("biometric_timeout", 1), ("no_match", 2),
                 ("pin_required", 3), ("removed", 4), ("pin_failed", 5),
                 ("pin_timeout", 6), ("tpk_unavailable", 7), ("decryption_failed", 7),
                 ("on_card_match", 9), ("reference_absent", 10), ("reference_unusable", 11)]
        for outcome, code in cases:
            with self.subTest(outcome=outcome):
                self.assertEqual(route(biometric=outcome, error="security_unsatisfied"),
                                 Reply("PIVBIOMATCHR", code))

    def test_other_errors_and_distinct_timeout_classes(self):
        for error, code in [("invalid_parameters", 5), ("credential_unsupported", 0x1020),
                            ("security_unsatisfied", 0x1023), ("vci_absent", 0x1025),
                            ("card_timeout", 2), ("malformed_reference", 0x1028)]:
            with self.subTest(error=error):
                self.assertEqual(route(error=error), Reply("PIVERROR", code))
        self.assertEqual(route(biometric="biometric_timeout"), Reply("PIVBIOMATCHR", 1))
        self.assertEqual(route(biometric="pin_timeout"), Reply("PIVBIOMATCHR", 6))


class TwicRecoveryTests(unittest.TestCase):
    def setUp(self):
        self.channel = Channel("session-a", "3.0", True)
        self.pd = TwicBiometricOperation(self.channel, "synthetic-card-a/TWIC")

    def load(self):
        self.assertEqual(self.pd.load(KEY, channel=self.channel, expected_presentation=1), Reply("ACK", 0))

    def begin(self, *, retrieve=None, **kwargs):
        reply = self.pd.begin(channel=self.channel, expected_presentation=1, **kwargs)
        if self.pd.active and reply == Reply("ACK", 0):
            self.pd.prepare(retrieve)
        return reply

    def poll(self):
        return self.pd.poll(channel=self.channel)

    def finish(self, **outcome):
        self.pd.finish(reference_value=TAG_BC, **outcome)
        return self.poll()

    def test_failure_timeout_reload_retry(self):
        for outcome, code in [("no_match", 2), ("biometric_timeout", 1), ("pin_timeout", 6)]:
            with self.subTest(outcome=outcome):
                self.load()
                held_key = self.pd.tpk
                self.assertEqual(self.begin(), Reply("ACK", 0))
                self.assertEqual(self.poll(), Reply("ACK", 0))
                self.assertEqual(self.finish(biometric=outcome), Reply("PIVBIOMATCHR", code))
                self.assertEqual(held_key, bytearray(16))
                self.assertEqual(self.pd.tpk, bytearray())
                before = self.pd.comparisons
                self.assertEqual(self.begin(), Reply("ACK", 0))
                self.assertEqual(self.poll(), Reply("PIVBIOMATCHR", 7))
                self.assertEqual(self.pd.comparisons, before)
                self.load()
                self.assertEqual(self.begin(), Reply("ACK", 0))
                self.assertEqual(self.finish(biometric="match"), MATCH)
                with self.assertRaises(ValueError):
                    self.pd.finish(biometric="no_match")

    def test_authorized_retrieval_is_fresh_and_bound_to_current_context(self):
        calls = []
        def retrieve(context):
            calls.append(context)
            return KEY
        for outcome in ["no_match", "biometric_timeout", "match"]:
            self.assertEqual(self.begin(retrieve=retrieve), Reply("ACK", 0))
            self.finish(biometric=outcome)
            self.assertEqual(self.pd.tpk, bytearray())
        self.assertEqual(calls, [self.pd.context] * 3)
        self.pd.invalidate(context="synthetic-card-b/TWIC")
        self.begin(retrieve=retrieve)
        self.assertEqual(calls[-1], "synthetic-card-b/TWIC")
        self.finish(biometric="match")

    def test_missing_or_invalid_retrieval_fails_before_comparison(self):
        for value in [None, b"", bytes(15), bytes(17)]:
            self.assertEqual(self.begin(retrieve=lambda context: value), Reply("ACK", 0))
            self.assertEqual(self.poll(), Reply("PIVBIOMATCHR", 7))
        self.assertEqual(self.pd.comparisons, 0)

    def test_every_terminal_outcome_clears_key(self):
        for options in [dict(biometric="match"), dict(biometric="pin_required"),
                        dict(biometric="removed"), dict(biometric="decryption_failed"),
                        dict(error="card_timeout"), dict(error="malformed_reference")]:
            with self.subTest(options=options):
                self.load()
                held_key = self.pd.tpk
                self.begin()
                self.finish(**options)
                self.assertEqual(held_key, bytearray(16))
                self.assertFalse(self.pd.active)

    def test_cancellation_and_context_changes_clear_active_and_idle_key(self):
        for event in ["abort", "removal", "application", "pivmode", "reset", "tamper"]:
            for active in [False, True]:
                with self.subTest(event=event, active=active):
                    self.load()
                    held_key = self.pd.tpk
                    if active:
                        self.begin()
                    self.pd.invalidate(context=event)
                    self.assertEqual(held_key, bytearray(16))
                    self.assertIsNone(self.pd.last_reply)
                    self.assertFalse(self.pd.active)
                    self.assertEqual(self.begin(), Reply("ACK", 0))
                    self.assertEqual(self.poll(), Reply("PIVBIOMATCHR", 7))

    def test_channel_failure_precedes_matching_retrieval_and_replay(self):
        for channel, protected in [(Channel(), True), (self.channel, False),
                                   (Channel("replacement", "3.0", True), True)]:
            self.load()
            held_key = self.pd.tpk
            self.assertEqual(self.pd.begin(channel=channel, expected_presentation=1, protected=protected),
                             None)
            with self.assertRaises(ValueError):
                self.pd.prepare(lambda context: self.fail("retrieval attempted"))
            self.assertEqual(held_key, bytearray(16))
            self.assertEqual(self.pd.comparisons, 0)
        self.load()
        self.begin()
        self.finish(biometric="no_match")
        self.assertIsNone(self.pd.replay(channel=self.channel, protected=False))
        self.assertIsNone(self.pd.last_reply)

    def test_poll_reply_replays_until_sequence_advances(self):
        self.load()
        self.begin()
        terminal = self.finish(biometric="no_match")
        for _ in range(3):
            self.assertEqual(self.pd.replay(channel=self.channel), terminal)
        self.assertEqual((self.pd.attempts, self.pd.comparisons), (1, 1))
        self.load()
        with self.assertRaises(ValueError):
            self.pd.replay(channel=self.channel)
        self.assertEqual(self.pd.tpk, bytearray(KEY))
        self.begin()
        self.finish(biometric="match")
        self.assertEqual((self.pd.attempts, self.pd.comparisons), (2, 2))

    def test_admission_rejection_preserves_next_operation_key(self):
        self.load()
        for options, expected in [(dict(pd_supported=False), Reply("NAK", 3)),
                                  (dict(invalid_parameters=True), Reply("PIVERROR", 5))]:
            self.assertEqual(self.begin(**options), expected)
            self.assertEqual(self.pd.tpk, bytearray(KEY))
            self.assertEqual(self.pd.attempts, 0)
        self.begin()
        self.assertEqual(self.begin(), Reply("NAK", 9))
        self.finish(biometric="no_match")

    def test_undelivered_outcome_blocks_new_work_and_can_be_cancelled(self):
        for cancelled_by in ("abort", "lost", "replaced"):
            with self.subTest(cancelled_by=cancelled_by):
                self.load()
                self.begin()
                self.pd.finish(biometric="match", reference_value=TAG_BC)
                self.assertEqual(self.begin(), Reply("NAK", 9))
                self.assertEqual(self.pd.load(KEY, channel=self.channel, expected_presentation=1), Reply("NAK", 9))
                if cancelled_by == "abort":
                    self.assertEqual(self.pd.abort(channel=self.channel), Reply("ACK", 0))
                else:
                    other = Channel() if cancelled_by == "lost" else Channel("new", "2.2", True)
                    self.assertIsNone(self.pd.poll(channel=other))
                self.assertEqual(self.poll(), Reply("ACK", 0))

    def test_protected_channel_error_can_be_returned_when_transport_allows(self):
        self.assertEqual(
            self.pd.poll(channel=self.channel, protected=False, protected_error_available=True),
            Reply("PIVERROR", 6),
        )
        self.assertIsNone(
            self.pd.poll(channel=Channel(), protected=False, protected_error_available=True)
        )

    def test_retrieval_is_deferred_until_after_acceptance(self):
        self.assertEqual(self.pd.begin(channel=self.channel, expected_presentation=1), Reply("ACK", 0))
        self.assertEqual(self.poll(), Reply("ACK", 0))
        calls = []
        self.pd.prepare(lambda context: calls.append(context) or None)
        self.assertEqual(calls, [self.pd.context])
        self.assertEqual(self.poll(), Reply("PIVBIOMATCHR", 7))

    def test_replacement_rejects_key_load_and_matching_for_old_presentation(self):
        self.pd.invalidate(context="synthetic-card-b/TWIC", presentation_id=2)
        self.assertEqual(self.pd.load(KEY, channel=self.channel, expected_presentation=1),
                         Reply("PIVERROR", 0x1026))
        self.assertEqual(self.begin(), Reply("ACK", 0))
        self.assertEqual(self.poll(), Reply("PIVBIOMATCHR", 4))
        self.assertEqual((self.pd.attempts, self.pd.comparisons), (0, 0))

    def test_mode4_comparison_uses_the_delivered_reference(self):
        self.assertEqual(self.begin(mode4=True), Reply("ACK", 0))
        self.assertEqual(self.poll(), Reply("PIVBIOMATCHR", 0x0A))
        self.pd.retain_mode4_reference(TAG_BC, expected_presentation=1)
        self.load()
        self.assertEqual(self.begin(mode4=True), Reply("ACK", 0))
        self.pd.finish(biometric="match", reference_value=b"later read")
        self.assertEqual(self.poll(), MATCH)

    def test_mode4_terminal_nonmatch_blocks_a_second_command(self):
        self.pd.retain_mode4_reference(TAG_BC, expected_presentation=1)
        self.load()
        self.assertEqual(self.begin(mode4=True), Reply("ACK", 0))
        self.assertEqual(self.finish(biometric="no_match"), Reply("PIVBIOMATCHR", 2))
        self.pd.abort(channel=self.channel)
        self.pd.retain_mode4_reference(TAG_BC, expected_presentation=1)
        self.load()
        self.assertEqual(self.begin(mode4=True), Reply("ACK", 0))
        self.assertEqual(self.poll(), Reply("PIVBIOMATCHR", 2))
        self.assertEqual(self.pd.comparisons, 1)
        self.assertFalse(self.pd.tpk)

    def test_on_card_match_requires_verified_response_in_credential_sm(self):
        for sm, verified in ((False, False), (True, False), (True, True)):
            with self.subTest(sm=sm, verified=verified):
                self.assertEqual(self.begin(on_card=True), Reply("ACK", 0))
                reply = self.finish(biometric="on_card_match", credential_sm=sm,
                                    verified_response=verified)
                self.assertEqual(reply, Reply("PIVBIOMATCHR", 9) if (sm and verified)
                                 else Reply("PIVERROR", 0x1023))
