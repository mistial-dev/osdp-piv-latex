"""Executable TWIC ACA profile examples for the proposal's configuration and proof rules."""
from dataclasses import dataclass
from enum import Enum, auto
import hashlib
import hmac

from cryptography import x509
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric import ec, rsa

from piv_auto_apdu import (
    PROFILES, derive_twic_aca_challenge, profile_input, read_tlv, twic_aca_context,
    validate_challenge_key, verify_card_response,
)
from piv_auto_state import AutoStatus

TWIC_FASCN_OID = x509.ObjectIdentifier("1.3.6.1.4.1.29138.6.6")
TWIC_CONTENT_SIGNING_OID = x509.ObjectIdentifier("1.3.6.1.4.1.29138.6.7")
TWIC_CARD_AUTH_OID = x509.ObjectIdentifier("1.3.6.1.4.1.29138.6.8")
TWIC_ACA_CAPABILITIES = 0x04 | 0x08 | 0x10
PIVMODE_INTERFACE_MASK = 0x01 | 0x02 | 0x10


def validate_configuration(data: bytes, capabilities: int) -> None:
    """Validate a reassembled TWIC-only Auto configuration before installation."""
    if capabilities & TWIC_ACA_CAPABILITIES != TWIC_ACA_CAPABILITIES:
        raise ValueError("TWIC ACA capability is required")
    if len(data) < 49 or not data[0] & 0x01 or data[0] & ~0x03:
        raise ValueError("invalid Auto configuration header")
    count, global_mask = data[1:3]
    if not 1 <= count <= 32 or global_mask & ~PIVMODE_INTERFACE_MASK:
        raise ValueError("invalid count or interface mask")
    validate_challenge_key(data[11:43])
    offset = 43
    for _ in range(count):
        if offset + 2 > len(data) or data[offset + 1] > 20:
            raise ValueError("truncated or invalid Configuration Entry")
        tag, entry, _, offset = read_tlv(data, offset)
        if tag != b"\x01" or len(entry) < 4:
            raise ValueError("invalid Configuration Entry")
        model, mask, aid_length = entry[:3]
        if model != 2 or entry[-1] != 0x9E:
            raise ValueError("TWIC ACA configuration requires TWIC entries with key 9E")
        if aid_length > 16 or len(entry) != 4 + aid_length:
            raise ValueError("invalid AID length")
        if mask & ~PIVMODE_INTERFACE_MASK or (global_mask and mask & ~global_mask):
            raise ValueError("invalid entry interface mask")
    if offset < len(data):
        if offset + 2 > len(data) or data[offset + 1] != 8:
            raise ValueError("invalid Resume TLV")
        tag, resume, _, offset = read_tlv(data, offset)
        if tag != b"\x02" or len(resume) != 8:
            raise ValueError("invalid Resume TLV")
    if offset != len(data):
        raise ValueError("trailing configuration data")


def certificate_identity(certificate: x509.Certificate) -> bytes:
    """Extract the certified twicFASC-N OtherName's 25-byte OCTET STRING."""
    try:
        san = certificate.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
    except x509.ExtensionNotFound as exc:
        raise ValueError("certified twicFASC-N is required") from exc
    entries = [name.value for name in san.get_values_for_type(x509.OtherName)
               if name.type_id == TWIC_FASCN_OID]
    if len(entries) != 1:
        raise ValueError("one certified twicFASC-N is required")
    try:
        tag, fascn, _, end = read_tlv(entries[0])
    except (IndexError, ValueError) as exc:
        raise ValueError("invalid certified FASC-N encoding") from exc
    if tag != b"\x04" or end != len(entries[0]) or len(fascn) != 25 or not any(fascn):
        raise ValueError("invalid certified FASC-N")
    return fascn


def certificate_profile(certificate: x509.Certificate):
    key = certificate.public_key()
    if isinstance(key, rsa.RSAPublicKey) and key.key_size == 2048:
        return PROFILES["9e-rsa2048"]
    if isinstance(key, ec.EllipticCurvePublicKey) and isinstance(key.curve, ec.SECP384R1):
        return PROFILES["9e-ecp384"]
    raise ValueError("unsupported TWIC ACA subject key")


def require_aca_certificate(certificate, now, *, path_validated, canceled_fascns,
                            credential_unexpired, crl_verified: bool | None = None):
    """Check the leaf and card policy after external path and revocation validation.

    Path validation includes issuer policy and critical extensions. CCL
    freshness and card expiration come from the ACU's deployment policy.
    A None CRL verdict indicates that CRL checking is not configured.
    """
    if not path_validated or not credential_unexpired:
        raise ValueError("TWIC trust path or card expiration check failed")
    if crl_verified is False:
        raise ValueError("TWIC certificate revocation check failed")
    if not certificate.not_valid_before_utc <= now <= certificate.not_valid_after_utc:
        raise ValueError("TWIC certificate is outside its validity period")
    try:
        usage = certificate.extensions.get_extension_for_class(x509.KeyUsage).value
        eku = certificate.extensions.get_extension_for_class(x509.ExtendedKeyUsage).value
    except x509.ExtensionNotFound as exc:
        raise ValueError("TWIC card authentication certificate requires KU and EKU") from exc
    if not usage.digital_signature or TWIC_CARD_AUTH_OID not in eku:
        raise ValueError("TWIC card authentication certificate has incorrect KU or EKU")
    fascn = certificate_identity(certificate)
    if fascn in canceled_fascns:
        raise ValueError("TWIC credential is canceled")
    return fascn


def application_for_aid(aid: bytes) -> bytes:
    prefix = bytes.fromhex("A00000036720000001")
    if len(aid) != 11 or not aid.startswith(prefix) or aid[9] != 1 or aid[10] in (0, 255):
        raise ValueError("full supported TWIC major-version evidence is required")
    if aid[10] == 1:
        return bytes.fromhex("A000000308000010000100")
    return aid


@dataclass
class AcaAttempt:
    presentation: int
    certificate: x509.Certificate
    challenge_key: bytes
    series: int
    sequence: int
    active: bool = True

    def check_continuity(self, presentation: int | None) -> None:
        if not self.active or presentation != self.presentation:
            self.active = False
            raise ValueError("credential presentation ended")

    def inputs(self) -> tuple[bytes, bytes, bytes]:
        if not self.active:
            raise ValueError("credential presentation ended")
        profile = certificate_profile(self.certificate)
        template = twic_aca_context(
            self.series, self.sequence, certificate_identity(self.certificate), profile.algorithm_id,
        )
        challenge = derive_twic_aca_challenge(self.challenge_key, template)
        digest = hashlib.new(profile.digest_name, challenge).digest()
        return template, challenge, profile_input(profile, digest)

    def verify_proof(self, presentation: int | None, certificate: x509.Certificate,
                     response: bytes) -> None:
        """Check continuity and reconstruct the proof using a freshly retrieved certificate."""
        self.check_continuity(presentation)
        original_profile = certificate_profile(self.certificate)
        profile = certificate_profile(certificate)
        if (profile.algorithm_id != original_profile.algorithm_id
                or not hmac.compare_digest(certificate_identity(certificate),
                                           certificate_identity(self.certificate))):
            raise InvalidSignature("certificate identity or algorithm differs from status")
        _, _, input_value = self.inputs()
        verify_card_response(profile, certificate.public_key(), input_value, response)

    def verify_status(self, presentation, certificate, fragments, *, now,
                      path_validated, canceled_fascns, credential_unexpired, crl_verified=None):
        """Verify received status under the proposed ACA profile and ACU policy."""
        self.check_continuity(presentation)
        fascn = require_aca_certificate(
            certificate, now, path_validated=path_validated,
            canceled_fascns=canceled_fascns, credential_unexpired=credential_unexpired,
            crl_verified=crl_verified,
        )
        status = AutoStatus.from_fragments(fragments)
        status.verify(expected_model=2, expected_presentation_id=presentation,
                      counters=(self.series, self.sequence), challenge_key=self.challenge_key,
                      identity=(fascn, bytes(16)), profile=certificate_profile(certificate),
                      public_key=certificate.public_key())


def require_mode4_reference(*, aca_fascn, signed_fascn, chuid_signer,
                            cbeff_signer, signer_path_validated,
                            cbeff_signature_verified, encrypted_reference) -> bytes:
    """Check reference binding using independently parsed and verified CMS evidence."""
    if not signer_path_validated or not cbeff_signature_verified or chuid_signer != cbeff_signer:
        raise ValueError("TWIC biometric signature or CHUID signer validation failed")
    try:
        usage = chuid_signer.extensions.get_extension_for_class(x509.ExtendedKeyUsage).value
    except x509.ExtensionNotFound as exc:
        raise ValueError("TWIC content-signing EKU is required") from exc
    if TWIC_CONTENT_SIGNING_OID not in usage:
        raise ValueError("TWIC content-signing EKU is required")
    if len(aca_fascn) != 25 or not any(aca_fascn) or not hmac.compare_digest(aca_fascn, signed_fascn):
        raise ValueError("TWIC biometric FASC-N differs from the ACA identity")
    if not encrypted_reference:
        raise ValueError("TWIC encrypted reference is required")
    return hashlib.sha256(encrypted_reference).digest()


def require_mode4_match(verified_reference_hash, reported_hash):
    if len(verified_reference_hash) != 32 or not hmac.compare_digest(verified_reference_hash, reported_hash):
        raise ValueError("TWIC comparison used a different biometric reference")


@dataclass
class Mode4Attempts:
    """Count total comparisons within one admitted biometric operation."""
    maximum: int
    attempts: int = 0
    result: bool | None = None

    def __post_init__(self):
        if self.maximum < 1:
            raise ValueError("at least one TWIC comparison is required")

    def submit(self, matched: bool) -> bool | None:
        if self.result is not None:
            raise ValueError("TWIC biometric operation has already finished")
        self.attempts += 1
        if matched or self.attempts == self.maximum:
            self.result = matched
        return self.result


class ContactlessDecision(Enum):
    WAIT = auto()
    READ = auto()
    MULTIPLE_CARDS = auto()


@dataclass
class TwicContactlessAdmission:
    """Model new transactions from timestamped RF-field observations."""
    needs_clear_field: bool = False
    empty_since_ms: int | None = None
    last_observation_ms: int | None = None

    def observe(self, now_ms: int, cards: int) -> ContactlessDecision:
        if cards < 0 or now_ms < 0 or (
            self.last_observation_ms is not None and now_ms < self.last_observation_ms
        ):
            raise ValueError("RF-field observations must be nonnegative and chronological")
        self.last_observation_ms = now_ms
        if cards == 0:
            if self.empty_since_ms is None:
                self.empty_since_ms = now_ms
            return ContactlessDecision.WAIT
        cleared = self.empty_since_ms is not None and now_ms - self.empty_since_ms >= 1000
        self.empty_since_ms = None
        if cards > 1:
            self.needs_clear_field = True
            return ContactlessDecision.MULTIPLE_CARDS
        if self.needs_clear_field and not cleared:
            return ContactlessDecision.WAIT
        self.needs_clear_field = True
        return ContactlessDecision.READ
