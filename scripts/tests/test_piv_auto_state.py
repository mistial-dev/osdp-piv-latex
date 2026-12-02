import hashlib
import unittest

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric import ec

from piv_auto_apdu import (
    PIV_AUTO_TEMPLATE_PREFIX, PROFILES, derive_piv_auto_challenge,
    derive_twic_aca_challenge, profile_input, simulate_card_response, twic_aca_context,
)
from piv_auto_state import AttemptCounter, AutoStatus, ControllerConfiguration
from simulate_piv_auto import build_pivmode_payload, chunk_multipart_payload


CHALLENGE_KEY = bytes(range(32))
NEXT_CHALLENGE_KEY = bytes(reversed(CHALLENGE_KEY))


class AutoStateTests(unittest.TestCase):
    def test_resume_requires_delivered_failure_and_continuous_context(self):
        state = AttemptCounter()
        state.configure(1, 7, 42, CHALLENGE_KEY)
        self.assertEqual(state.reserve(1, "card"), (7, 42))
        with self.assertRaises(ValueError):
            state.resume(1, "card", (7, 42), 43, NEXT_CHALLENGE_KEY)
        state.delivered(prerequisite_missing=True)
        with self.assertRaisesRegex(ValueError, "already started"):
            state.reserve(1, "card")
        with self.assertRaises(ValueError):
            state.resume(1, "card", (7, 42), 43, NEXT_CHALLENGE_KEY, configuration=b"changed")
        for session, card, sequence in [(2, "card", 43), (1, "other", 43), (1, "card", 44)]:
            with self.assertRaises(ValueError):
                state.resume(session, card, (7, 42), sequence, NEXT_CHALLENGE_KEY)
        with self.assertRaisesRegex(ValueError, "Challenge Derivation Key"):
            state.resume(1, "card", (7, 42), 43, CHALLENGE_KEY)
        self.assertEqual(state.resume(1, "card", (7, 42), 43, NEXT_CHALLENGE_KEY), (7, 43))
        with self.assertRaises(ValueError):
            state.resume(1, "card", (7, 42), 43, NEXT_CHALLENGE_KEY)
        state.delivered(prerequisite_missing=True)
        state.presentation_ended()
        with self.assertRaises(ValueError):
            state.resume(1, "card", (7, 43), 44, CHALLENGE_KEY)

    def test_removal_after_accepted_resume_keeps_pending_counters(self):
        state = AttemptCounter()
        state.configure(1, 7, 42, CHALLENGE_KEY)
        state.reserve(1, "card")
        state.delivered(prerequisite_missing=True)
        state.resume(1, "card", (7, 42), 43, NEXT_CHALLENGE_KEY)
        self.assertEqual(state.presentation_ended(), (7, 43))
        with self.assertRaises(ValueError):
            state.reserve(1, "new-card")
        state.delivered(prerequisite_missing=True)
        self.assertIsNone(state.resume_from)
        self.assertEqual(state.reserve(1, "new-card"), (7, 44))

    def test_counter_exhaustion_and_session_replacement(self):
        state = AttemptCounter()
        state.configure(1, 7, 0xFFFFFFFF, CHALLENGE_KEY)
        self.assertEqual(state.reserve(1, "card"), (7, 0xFFFFFFFF))
        state.delivered()
        with self.assertRaises(ValueError):
            state.reserve(1, "next")
        state.end_session()
        with self.assertRaises(ValueError):
            state.configure(2, 7, 0, NEXT_CHALLENGE_KEY)
        state.configure(2, 8, 0, NEXT_CHALLENGE_KEY)
        self.assertEqual(state.reserve(2, "card"), (8, 0))

    def test_lost_ack_reuses_exact_candidate_until_outcome(self):
        controller = ControllerConfiguration("original")
        installed = build_pivmode_payload(7, 42, CHALLENGE_KEY, 0x9E)
        candidate = build_pivmode_payload(8, 0, NEXT_CHALLENGE_KEY, 0x9E)
        controller.propose(installed)
        controller.outcome("original", accepted=True)
        controller.propose(candidate)
        self.assertEqual(controller.retransmit(), candidate)
        self.assertEqual(controller.installed, installed)
        with self.assertRaises(ValueError):
            controller.outcome("replacement", accepted=True)
        controller.outcome("original", accepted=False)
        self.assertEqual(controller.installed, installed)
        controller.propose(candidate)
        controller.end_session()
        self.assertIsNone(controller.installed)
        self.assertIsNone(controller.pending)

    def test_reconstruct_and_verify_from_fragmented_piv_and_twic_status(self):
        key = ec.generate_private_key(ec.SECP384R1())
        profile = PROFILES["9e-ecp384"]
        for twic in (False, True):
            with self.subTest(twic=twic):
                fascn, uuid = bytes(range(1, 26)), bytes(16) if twic else bytes(range(16))
                body = b"\x07\x00\x00\x00\x2a\x00\x00\x00" + fascn + uuid + b"\x9e\x14"
                if twic:
                    message = derive_twic_aca_challenge(CHALLENGE_KEY, twic_aca_context(7, 42, fascn, 0x14))
                else:
                    message = derive_piv_auto_challenge(CHALLENGE_KEY, PIV_AUTO_TEMPLATE_PREFIX + body)
                digest = hashlib.sha384(message).digest()
                proof = simulate_card_response(profile, key, profile_input(profile, digest))[:-2]
                model = 2 if twic else 1
                payload = (bytes([0, 0, model]) + (1).to_bytes(4, "little") + body
                           + len(proof).to_bytes(2, "little") + proof)
                elapsed_time_us = None if twic else 180_400
                card_transmit_bit_rate = None if twic else 105_938
                if elapsed_time_us is not None:
                    payload += elapsed_time_us.to_bytes(4, "little") + card_transmit_bit_rate.to_bytes(4, "little")
                fragments = chunk_multipart_payload(
                    payload, len(payload) - 6, message="osdp_PIVSTATUS", message_code="0x89",
                )
                status = AutoStatus.from_fragments(fragments)
                self.assertEqual(status.elapsed_time_us, elapsed_time_us)
                self.assertEqual(status.card_transmit_bit_rate, card_transmit_bit_rate)
                if not twic:
                    for invalid_payload in (payload[:-4], payload[:-4] + bytes(4),
                                            payload[:-8] + bytes(4) + payload[-4:]):
                        invalid_fragments = chunk_multipart_payload(
                            invalid_payload, 17, message="osdp_PIVSTATUS", message_code="0x89",
                        )
                        with self.assertRaisesRegex(ValueError, "proof length|elapsed time"):
                            AutoStatus.from_fragments(invalid_fragments)
                kwargs = dict(expected_model=model, expected_presentation_id=1,
                              counters=(7, 42), challenge_key=CHALLENGE_KEY,
                              identity=(fascn, uuid), profile=profile, public_key=key.public_key())
                status.verify(**kwargs)
                with self.assertRaisesRegex(ValueError, "Presentation Identifier"):
                    status.verify(**(kwargs | {"expected_presentation_id": 2}))
                with self.assertRaisesRegex(ValueError, "Data Model"):
                    status.verify(**(kwargs | {"expected_model": 3 - model}))
                forged = chunk_multipart_payload(payload[:2] + b"\x00" + payload[3:], 17,
                                                 message="osdp_PIVSTATUS", message_code="0x89")
                with self.assertRaisesRegex(ValueError, "Data Model"):
                    AutoStatus.from_fragments(forged)
                with self.assertRaises(ValueError):
                    AutoStatus.from_fragments(fragments[:-1])
                with self.assertRaisesRegex(ValueError, "identity"):
                    status.verify(**(kwargs | {"identity": (fascn[::-1], uuid)}))
                with self.assertRaises(InvalidSignature):
                    status.verify(**(kwargs | {"challenge_key": NEXT_CHALLENGE_KEY}))
