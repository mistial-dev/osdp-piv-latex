import unittest
from datetime import datetime, timezone
from pathlib import Path
from uuid import UUID

from cryptography import x509
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec

from piv_identity import PIV_FASCN_OID, require_piv_identity


CARD_ID = UUID("09d49c7e-fdd0-432e-acea-268ae905274c")
HOLDER_ID = UUID("5e44bb4a-4ef6-4bab-8859-e56a07108c64")
FASCN = bytes.fromhex("D13810D828AB6C10C339E5A1685A08C92ADE0A6184E739C3E7")
ROOT = Path(__file__).resolve().parents[2]


class PivIdentityTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        key = ec.generate_private_key(ec.SECP256R1())
        name = x509.Name([x509.NameAttribute(x509.NameOID.COMMON_NAME, "Test PIV Card")])
        cls.cert_builder = (x509.CertificateBuilder()
                            .subject_name(name).issuer_name(name).public_key(key.public_key())
                            .serial_number(1).not_valid_before(datetime(2026, 1, 1, tzinfo=timezone.utc))
                            .not_valid_after(datetime(2027, 1, 1, tzinfo=timezone.utc)))
        cls.key = key

    def certificate(self, *identifiers, fascn=True):
        names = [x509.UniformResourceIdentifier(identifier.urn) for identifier in identifiers]
        if fascn:
            names.append(x509.OtherName(PIV_FASCN_OID, b"\x04\x19" + FASCN))
        return self.cert_builder.add_extension(x509.SubjectAlternativeName(names), critical=False).sign(
            self.key, hashes.SHA256()
        )

    def test_bound_uuid_and_fascn_must_both_match(self):
        certificate = self.certificate(CARD_ID)
        self.assertEqual(require_piv_identity(certificate, FASCN, CARD_ID.bytes), "card_uuid")
        with self.assertRaisesRegex(ValueError, "reported Card UUID"):
            require_piv_identity(certificate, FASCN, HOLDER_ID.bytes)
        with self.assertRaisesRegex(ValueError, "reported FASC-N"):
            require_piv_identity(certificate, bytes(25), CARD_ID.bytes)

    def test_piv_i_can_bind_uuid_without_certified_fascn(self):
        certificate = self.certificate(CARD_ID, fascn=False)
        self.assertEqual(require_piv_identity(certificate, bytes(25), CARD_ID.bytes), "card_uuid")

    def test_cardholder_uuid_does_not_substitute_for_card_uuid(self):
        certificate = self.certificate(CARD_ID, HOLDER_ID)
        with self.assertRaisesRegex(ValueError, "unambiguous issuer binding"):
            require_piv_identity(certificate, FASCN, CARD_ID.bytes)
        with self.assertRaisesRegex(ValueError, "unambiguous issuer binding"):
            require_piv_identity(certificate, FASCN, HOLDER_ID.bytes, issuer_bound_uuid=CARD_ID.bytes)
        self.assertEqual(require_piv_identity(certificate, FASCN, CARD_ID.bytes,
                                              issuer_bound_uuid=CARD_ID.bytes), "card_uuid")

    def test_legacy_fixture_fascn_policy_does_not_verify_uuid(self):
        certificate = x509.load_pem_x509_certificate(
            (ROOT / "test-vectors/piv-auto-demo/certs/card-auth.crt").read_bytes()
        )
        with self.assertRaisesRegex(ValueError, "no bound Card UUID"):
            require_piv_identity(certificate, FASCN, CARD_ID.bytes)
        self.assertEqual(require_piv_identity(certificate, FASCN, CARD_ID.bytes,
                                              allow_legacy_fascn=True), "pivfascn")
