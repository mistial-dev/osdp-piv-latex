import hashlib
import unittest
from datetime import datetime, timedelta, timezone

from cryptography import x509
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec, padding, rsa

from piv_auto_apdu import (
    derive_twic_aca_challenge, encode_tlv, general_authenticate_apdu,
    parse_dynamic_auth_response, parse_general_authenticate_apdu,
    simulate_card_response,
)
from twic_aca_examples import (
    AcaAttempt, ContactlessDecision, Mode4Attempts, TWIC_ACA_CAPABILITIES, TWIC_CARD_AUTH_OID,
    TWIC_CONTENT_SIGNING_OID, TWIC_FASCN_OID, TwicContactlessAdmission, application_for_aid,
    certificate_identity, certificate_profile, require_aca_certificate, require_mode4_match,
    require_mode4_reference,
    validate_configuration,
)
from simulate_piv_auto import chunk_multipart_payload

FASCN = bytes(range(1, 26))
CHALLENGE_KEY = bytes(range(32))
TWIC_ENTRY = bytes.fromhex("010D020209A000000367200000019E")
PIV_ENTRY = bytes.fromhex("01040102009E")


def configuration(entries=TWIC_ENTRY, count=1):
    return (bytes([1, count, 2]) + (7).to_bytes(4, "little")
            + (42).to_bytes(4, "little") + CHALLENGE_KEY + entries)


def certificate(key, fascn=FASCN, *, oid=TWIC_FASCN_OID, card_auth=False, content_signing=False):
    now = datetime.now(timezone.utc)
    name = x509.Name([x509.NameAttribute(x509.NameOID.COMMON_NAME, "TWIC ACA test")])
    builder = (x509.CertificateBuilder().subject_name(name).issuer_name(name)
               .public_key(key.public_key()).serial_number(1)
               .not_valid_before(now - timedelta(days=1)).not_valid_after(now + timedelta(days=1))
               .add_extension(x509.SubjectAlternativeName([
                   x509.OtherName(oid, encode_tlv(4, fascn))]), critical=False))
    if card_auth:
        builder = builder.add_extension(x509.KeyUsage(
            True, False, False, False, False, False, False, False, False,
        ), critical=True).add_extension(x509.ExtendedKeyUsage([TWIC_CARD_AUTH_OID]), critical=False)
    if content_signing:
        builder = builder.add_extension(x509.ExtendedKeyUsage([TWIC_CONTENT_SIGNING_OID]), critical=False)
    return builder.sign(key, hashes.SHA256())


class TwicAcaTests(unittest.TestCase):
    def test_interface_masks_match_fc13_physical_interface_bits(self):
        for mask in range(256):
            for field in ("global", "entry"):
                with self.subTest(mask=mask, field=field):
                    data = bytearray(configuration())
                    data[2] = mask if field == "global" else 0
                    data[46] = 0 if field == "global" else mask
                    if mask & ~0x13:
                        with self.assertRaises(ValueError):
                            validate_configuration(bytes(data), TWIC_ACA_CAPABILITIES)
                    else:
                        validate_configuration(bytes(data), TWIC_ACA_CAPABILITIES)

    @classmethod
    def setUpClass(cls):
        cls.rsa_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        cls.ec_key = ec.generate_private_key(ec.SECP384R1())
        cls.rsa_cert = certificate(cls.rsa_key)
        cls.ec_cert = certificate(cls.ec_key)

    def attempt(self, cert=None, **changes):
        values = dict(presentation=11, certificate=cert or self.rsa_cert, challenge_key=CHALLENGE_KEY,
                      series=7, sequence=42)
        values.update(changes)
        return AcaAttempt(**values)

    def test_known_answer_from_independent_openssl_cmac(self):
        template, challenge, _ = self.attempt().inputs()
        self.assertEqual(len(template), 0x32)
        self.assertEqual(template[23:48], FASCN)
        self.assertEqual(challenge.hex().upper(),
            "27508BD8F93AEF3D891D09E65F667F07C492FDE7860A0739B92F99C5EB4651D"
            "DA64351110EFA3F8168CE53102CD9890AB58D6C5E06CD96D1A6C4F7E81EEBEB"
            "7F33BB8FC7A9E205A95C8C1B5614814F68E824A9F0E8AEE17C5D5660A2F834"
            "6D730B28E6664D1925995CF7304D35144DD82C07A09D2CEA96FBE23D488D5E1ABD")
        self.assertEqual(hashlib.sha256(challenge).hexdigest().upper(),
                         "2512C7706CD4CE510F7F9D24A12C32665A1DEFF602C33188399309923B37C8B4")

    def test_rsa_and_ecc_proofs_verify_against_full_challenge_message(self):
        for key, cert in [(self.rsa_key, self.rsa_cert), (self.ec_key, self.ec_cert)]:
            with self.subTest(key=type(key).__name__):
                attempt = self.attempt(cert)
                profile = certificate_profile(cert)
                _, challenge, input_value = attempt.inputs()
                self.assertEqual(len(challenge), 127)
                apdu = general_authenticate_apdu(profile, input_value)
                parsed = parse_general_authenticate_apdu(apdu)
                self.assertEqual(parsed["key_ref"], 0x9E)
                self.assertEqual(parsed["algorithm_id"], profile.algorithm_id)
                self.assertEqual(len(parsed["input"]), 256 if profile.algorithm_id == 7 else 48)
                response = simulate_card_response(profile, key, input_value)
                # Independent verification hashes the complete challenge message itself.
                signature = parse_dynamic_auth_response(response)["82"]
                if isinstance(key, rsa.RSAPrivateKey):
                    key.public_key().verify(signature, challenge, padding.PKCS1v15(), hashes.SHA256())
                else:
                    key.public_key().verify(signature, challenge, ec.ECDSA(hashes.SHA384()))
                attempt.verify_proof(11, certificate(key), response)
                self.assertEqual(attempt.inputs(), self.attempt(cert).inputs())

    def test_counter_identity_and_seed_changes_invalidate_proof(self):
        attempt = self.attempt()
        profile = certificate_profile(self.rsa_cert)
        response = simulate_card_response(profile, self.rsa_key, attempt.inputs()[2])
        changed_cert = certificate(self.rsa_key, FASCN[::-1])
        for changes in [dict(series=8), dict(sequence=43), dict(challenge_key=bytes([255]) * 32),
                        dict(certificate=changed_cert)]:
            with self.subTest(changes=list(changes)):
                other = self.attempt(**changes)
                with self.assertRaises(InvalidSignature):
                    other.verify_proof(11, other.certificate, response)
        with self.assertRaises(InvalidSignature):
            attempt.verify_proof(11, changed_cert, response)

    def test_received_proof_requires_leaf_and_card_policy_checks(self):
        attempt = self.attempt()
        profile = certificate_profile(self.rsa_cert)
        proof = simulate_card_response(profile, self.rsa_key, attempt.inputs()[2])[:-2]
        payload = (b"\0\0\x02" + (11).to_bytes(4, "little")
                   + b"\x07\0\0\0\x2a\0\0\0" + FASCN + bytes(16) + b"\x9e\x07"
                   + len(proof).to_bytes(2, "little") + proof)
        fragments = chunk_multipart_payload(
            payload, 101, message="osdp_PIVSTATUS", message_code="0x89",
        )
        leaf = certificate(self.rsa_key, card_auth=True)
        now = datetime.now(timezone.utc)
        policy = dict(now=now, path_validated=True, canceled_fascns=set(), credential_unexpired=True)
        attempt.verify_status(11, leaf, fragments, **policy)
        for changes in (
            {"path_validated": False},
            {"credential_unexpired": False},
            {"crl_verified": False},
            {"canceled_fascns": {FASCN}},
            {"now": now + timedelta(days=2)},
        ):
            with self.subTest(changes=changes), self.assertRaises(ValueError):
                attempt.verify_status(11, leaf, fragments, **(policy | changes))
        with self.assertRaisesRegex(ValueError, "KU and EKU"):
            attempt.verify_status(11, self.rsa_cert, fragments, **policy)

    def test_retrieved_certificate_must_hold_the_proving_key(self):
        response = simulate_card_response(certificate_profile(self.rsa_cert), self.rsa_key,
                                         self.attempt().inputs()[2])
        different_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        with self.assertRaises(InvalidSignature):
            self.attempt().verify_proof(11, certificate(different_key), response)

    def test_presentation_loss_or_replacement_permanently_ends_attempt(self):
        for event in [None, 12]:
            with self.subTest(event=event):
                attempt = self.attempt()
                response = simulate_card_response(certificate_profile(self.rsa_cert), self.rsa_key,
                                                 attempt.inputs()[2])
                with self.assertRaises(ValueError):
                    attempt.verify_proof(event, self.rsa_cert, response)
                with self.assertRaises(ValueError):
                    attempt.verify_proof(11, self.rsa_cert, response)
                with self.assertRaises(ValueError):
                    attempt.inputs()

    def test_application_transition_preserves_same_presentation(self):
        attempt = self.attempt()
        self.assertEqual(application_for_aid(bytes.fromhex("A000000367200000010101")),
                         bytes.fromhex("A000000308000010000100"))
        attempt.check_continuity(11)
        self.assertEqual(application_for_aid(bytes.fromhex("A000000367200000010104")),
                         bytes.fromhex("A000000367200000010104"))
        attempt.check_continuity(11)
        self.assertEqual(len(attempt.inputs()[1]), 127)

    def test_v8_v10_and_unknown_minor_remain_in_twic_application(self):
        for minor in [3, 4, 5]:
            aid = bytes.fromhex("A0000003672000000101") + bytes([minor])
            self.assertEqual(application_for_aid(aid), aid)
        for suffix in [b"", b"\x01\x00", b"\x01\xff", b"\x02\x04"]:
            with self.assertRaises(ValueError):
                application_for_aid(bytes.fromhex("A00000036720000001") + suffix)

    def test_capability_gates_configuration(self):
        validate_configuration(configuration(), TWIC_ACA_CAPABILITIES)
        for missing in [4, 8, 16]:
            with self.assertRaises(ValueError):
                validate_configuration(configuration(), TWIC_ACA_CAPABILITIES & ~missing)

    def test_configuration_rejects_all_zero_challenge_key(self):
        data = bytearray(configuration())
        data[11:43] = bytes(32)
        with self.assertRaises(ValueError):
            validate_configuration(bytes(data), TWIC_ACA_CAPABILITIES)

    def test_twiconly_configuration_and_optional_resume(self):
        validate_configuration(configuration(TWIC_ENTRY * 2, 2), TWIC_ACA_CAPABILITIES)
        validate_configuration(configuration() + bytes.fromhex("02080700000029000000"),
                               TWIC_ACA_CAPABILITIES)
        for data in [configuration(TWIC_ENTRY + PIV_ENTRY, 2),
                     configuration(TWIC_ENTRY[:-1] + b"\x9a"),
                     configuration(count=2), configuration()[:-1],
                     b"\x05" + configuration()[1:],
                     configuration() + b"\x00", configuration() + TWIC_ENTRY]:
            with self.subTest(data=data.hex()):
                with self.assertRaises(ValueError):
                    validate_configuration(data, TWIC_ACA_CAPABILITIES)

    def test_certificate_identity_is_required_without_a_chuid(self):
        self.assertEqual(certificate_identity(self.rsa_cert), FASCN)
        for fascn in [b"", bytes(25), FASCN[:-1]]:
            with self.assertRaises(ValueError):
                certificate_identity(certificate(self.rsa_key, fascn))
        with self.assertRaises(ValueError):
            certificate_identity(certificate(self.rsa_key, oid=x509.ObjectIdentifier("1.2.3")))

    def test_unsupported_subject_key_fails_profile_discovery(self):
        for key in [ec.generate_private_key(ec.SECP256R1()),
                    rsa.generate_private_key(public_exponent=65537, key_size=3072)]:
            with self.assertRaises(ValueError):
                certificate_profile(certificate(key))

    def test_challenge_rejects_invalid_profile_inputs(self):
        template = self.attempt().inputs()[0]
        for offset, value in [(14, 2), (48, 0x9A), (49, 0x11)]:
            data = bytearray(template)
            data[offset] = value
            with self.assertRaises(ValueError):
                derive_twic_aca_challenge(CHALLENGE_KEY, bytes(data))
        for challenge_key, data in [(CHALLENGE_KEY[:-1], template), (bytes(32), template), (CHALLENGE_KEY, template[:-1])]:
            with self.assertRaises(ValueError):
                derive_twic_aca_challenge(challenge_key, data)


class TwicReaderProcedureTests(unittest.TestCase):
    def test_mode2_uses_certified_identity_and_mode4_requires_signed_identity(self):
        # TSA 4.4.2 and 4.7.5 use TCL/N-02; 4.7.13 uses TCL/N-17.
        key = ec.generate_private_key(ec.SECP384R1())
        other_key = ec.generate_private_key(ec.SECP384R1())
        leaf = certificate(key, card_auth=True)
        signer = certificate(key, content_signing=True)
        certified = require_aca_certificate(
            leaf, datetime.now(timezone.utc), path_validated=True,
            canceled_fascns={FASCN[::-1]}, credential_unexpired=True, crl_verified=True,
        )
        self.assertEqual(certified, FASCN)
        reference = b"synthetic encrypted tag BC value"
        evidence = dict(aca_fascn=certified, signed_fascn=FASCN,
                        chuid_signer=signer, cbeff_signer=signer,
                        signer_path_validated=True, cbeff_signature_verified=True,
                        encrypted_reference=reference)
        verified_hash = require_mode4_reference(**evidence)
        require_mode4_match(verified_hash, hashlib.sha256(reference).digest())
        with self.assertRaisesRegex(ValueError, "different biometric reference"):
            require_mode4_match(verified_hash, hashlib.sha256(b"another reference").digest())
        for changes, reason in (
            (dict(signed_fascn=FASCN[::-1]), "FASC-N"),
            (dict(signer_path_validated=False), "signer validation"),
            (dict(cbeff_signature_verified=False), "signature"),
            (dict(cbeff_signer=certificate(other_key, content_signing=True)), "CHUID signer"),
            (dict(chuid_signer=leaf, cbeff_signer=leaf), "content-signing EKU"),
            (dict(encrypted_reference=b""), "reference is required"),
        ):
            with self.subTest(changes=list(changes)), self.assertRaisesRegex(ValueError, reason):
                require_mode4_reference(**(evidence | changes))

    def test_mode4_accepts_last_attempt_and_locks_after_maximum_nonmatches(self):
        # TSA 4.7.3 and 4.7.4 count total comparisons, including the first.
        for maximum in (1, 3):
            with self.subTest(maximum=maximum):
                attempts = Mode4Attempts(maximum)
                for _ in range(maximum - 1):
                    self.assertIsNone(attempts.submit(False))
                self.assertTrue(attempts.submit(True))
                locked = Mode4Attempts(maximum)
                for _ in range(maximum - 1):
                    self.assertIsNone(locked.submit(False))
                self.assertFalse(locked.submit(False))
                with self.assertRaisesRegex(ValueError, "already finished"):
                    locked.submit(True)

    def test_contactless_rejects_multiple_cards_and_requires_continuous_clear_time(self):
        # TSA 4.10.1 and 4.10.2; times are synthetic monotonic reader observations.
        self.assertEqual(TwicContactlessAdmission().observe(0, 2), ContactlessDecision.MULTIPLE_CARDS)
        for elapsed, expected in ((999, ContactlessDecision.WAIT), (1000, ContactlessDecision.READ)):
            with self.subTest(elapsed=elapsed):
                gate = TwicContactlessAdmission()
                self.assertEqual(gate.observe(0, 1), ContactlessDecision.READ)
                self.assertEqual(gate.observe(2, 2), ContactlessDecision.MULTIPLE_CARDS)
                self.assertEqual(gate.observe(3, 1), ContactlessDecision.WAIT)
                self.assertEqual(gate.observe(10, 0), ContactlessDecision.WAIT)
                self.assertEqual(gate.observe(10 + elapsed, 1), expected)
                self.assertEqual(gate.observe(11 + elapsed, 1), ContactlessDecision.WAIT)

if __name__ == "__main__":
    unittest.main()
