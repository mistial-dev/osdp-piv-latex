#!/usr/bin/env python3
"""Simulate the proposed OSDP PIV Auto flow with real cryptography.

This is a readable protocol demonstration, not an OSDP packet parser. The log
shows representative ACU, PD, and card actions while every cryptographic claim
in the flow is actually computed and verified:

* the ACU configures fixed-width PIV Auto counters and a synthetic Challenge Derivation Key;
* the PD validates a CVC chain using a loaded trust anchor and an intermediate
  CVC;
* the PD derives a PIV Auto challenge with AES-CMAC, then hashes it with SHA-2; and
* the card signs the challenge with the card authentication private key.

The card-authentication keys and certificates are reusable demonstration
material copied from GSA FICAM's gsa-icam-card-builder. CVC and trust-anchor
bytes are imported from NIST test-card VCI captures. None of these fixtures
must be used for production systems.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from cryptography import x509
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, padding, rsa
from cryptography.hazmat.primitives.serialization import pkcs12
from cryptography.x509.oid import ExtensionOID

from piv_auto_apdu import (
    INFORMATIVE_LEGACY_PROFILE_IDS,
    PROFILES,
    PIV_AUTO_CHALLENGE_LABEL,
    PIV_AUTO_PROFILE_IDS,
    PIV_AUTO_TEMPLATE_PREFIX,
    derive_piv_auto_challenge,
    general_authenticate_apdu,
    parse_dynamic_auth_response,
    profile_input,
    simulate_card_response,
    validate_challenge_key,
    verify_card_response,
)
from piv_auto_state import AttemptCounter, AutoStatus, ControllerConfiguration
from piv_identity import require_piv_identity
from validate_vci_chain import parse_cvc, verify_signature as validate_cvc_signature


SCRIPT_DIR = Path(__file__).resolve().parent
REPO_ROOT = SCRIPT_DIR.parent
DEFAULT_FIXTURE_DIR = REPO_ROOT / "test-vectors" / "piv-auto-demo"
DEFAULT_CVC_VECTOR_DIR = REPO_ROOT / "test-vectors" / "vci-trust-anchors" / "card-16-intermediate"

FASCN = bytes.fromhex("D13810D828AB6C10C339E5A1685A08C92ADE0A6184E739C3E7")
UUID = bytes.fromhex("09D49C7EFDD0432EACEA268AE905274C")
DEMO_PRESENTATION_ID = 1
DEFAULT_CHALLENGE_KEY = bytes.fromhex(
    "00112233445566778899AABBCCDDEEFF"
    "102132435465768798A9BACBDCEDFE0F"
)

OID_ECDSA_SHA256 = "1.2.840.10045.4.3.2"
OID_ECDSA_SHA384 = "1.2.840.10045.4.3.3"
OID_RSA_SHA256 = "1.2.840.113549.1.1.11"
OID_RSA_SHA384 = "1.2.840.113549.1.1.12"
OID_EC_P256 = "1.2.840.10045.3.1.7"
OID_EC_P384 = "1.3.132.0.34"


class SimulationFailure(RuntimeError):
    """Expected failure raised by negative demonstration modes."""


@dataclass(frozen=True)
class KeyMaterial:
    """PKCS#12 key material used by one simulated party."""

    name: str
    private_key: object
    certificate: x509.Certificate


def encode_len(length: int) -> bytes:
    """Encode the definite BER/DER length used by the compact demo TLVs."""
    if length < 0:
        raise ValueError("negative length")
    if length < 0x80:
        return bytes([length])
    raw = length.to_bytes((length.bit_length() + 7) // 8, "big")
    return bytes([0x80 | len(raw)]) + raw


def encode_tlv(tag: bytes, value: bytes) -> bytes:
    """Build one BER-TLV object."""
    return tag + encode_len(len(value)) + value


def read_len(data: bytes, offset: int) -> tuple[int, int]:
    """Read a definite BER/DER length."""
    first = data[offset]
    offset += 1
    if first < 0x80:
        return first, offset
    count = first & 0x7F
    if count == 0:
        raise ValueError("indefinite lengths are not used in this demo")
    return int.from_bytes(data[offset : offset + count], "big"), offset + count


def read_tlv(data: bytes, offset: int = 0) -> tuple[bytes, bytes, bytes, int]:
    """Read one TLV and return tag, value, original encoded TLV, next offset."""
    start = offset
    tag = [data[offset]]
    offset += 1
    if tag[0] & 0x1F == 0x1F:
        while True:
            tag.append(data[offset])
            more = data[offset] & 0x80
            offset += 1
            if not more:
                break
    length, value_offset = read_len(data, offset)
    end = value_offset + length
    return bytes(tag), data[value_offset:end], data[start:end], end


def children(data: bytes) -> list[tuple[bytes, bytes, bytes]]:
    """Decode all child TLVs from a constructed TLV value."""
    out: list[tuple[bytes, bytes, bytes]] = []
    offset = 0
    while offset < len(data):
        tag, value, tlv, offset = read_tlv(data, offset)
        out.append((tag, value, tlv))
    return out


def encode_oid(oid: str) -> bytes:
    """Encode a dotted OBJECT IDENTIFIER value."""
    parts = [int(part) for part in oid.split(".")]
    encoded = bytearray([parts[0] * 40 + parts[1]])
    for number in parts[2:]:
        stack = [number & 0x7F]
        number >>= 7
        while number:
            stack.append(0x80 | (number & 0x7F))
            number >>= 7
        encoded.extend(reversed(stack))
    return bytes(encoded)


def hexstr(data: bytes) -> str:
    """Return upper-case hex for stable JSON output."""
    return data.hex().upper()


def display_path(path: Path) -> str:
    """Return a stable repo-relative path when possible."""
    try:
        return str(path.relative_to(REPO_ROOT))
    except ValueError:
        return str(path)


def cert_label(cert: x509.Certificate) -> str:
    """Return a compact certificate subject for log output."""
    return cert.subject.rfc4514_string()


def load_pkcs12(path: Path, name: str) -> KeyMaterial:
    """Load one no-password PKCS#12 fixture."""
    private_key, certificate, _additional = pkcs12.load_key_and_certificates(path.read_bytes(), None)
    if private_key is None or certificate is None:
        raise ValueError(f"{path} does not contain a private key and certificate")
    return KeyMaterial(name=name, private_key=private_key, certificate=certificate)


def ski(cert: x509.Certificate) -> bytes:
    """Return the certificate Subject Key Identifier extension value."""
    return cert.extensions.get_extension_for_oid(ExtensionOID.SUBJECT_KEY_IDENTIFIER).value.digest


def iin(cert: x509.Certificate) -> bytes:
    """Return the eight-byte selector used by the proposal."""
    return ski(cert)[:8]


def key_algorithm(public_key: object) -> str:
    """Return a readable key algorithm name."""
    if isinstance(public_key, rsa.RSAPublicKey):
        return f"RSA-{public_key.key_size}"
    if isinstance(public_key, ec.EllipticCurvePublicKey):
        return f"EC-{public_key.curve.name}"
    return public_key.__class__.__name__


def make_trust_anchor_record(cert: x509.Certificate) -> bytes:
    """Build the same 7F50 trust-anchor record as make_vci_trust_anchor.py."""
    spki = cert.public_key().public_bytes(
        serialization.Encoding.DER,
        serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    body = b"".join(
        [
            encode_tlv(b"\x80", b"\x01"),
            encode_tlv(b"\x42", iin(cert)),
            encode_tlv(b"\x7f\x49", spki),
        ]
    )
    return encode_tlv(b"\x7f\x50", body)


def sign_bytes(private_key: object, data: bytes) -> tuple[str, bytes]:
    """Sign bytes with either RSA/SHA-256 or ECDSA/SHA-256."""
    if isinstance(private_key, rsa.RSAPrivateKey):
        return OID_RSA_SHA256, private_key.sign(data, padding.PKCS1v15(), hashes.SHA256())
    if isinstance(private_key, ec.EllipticCurvePrivateKey):
        return OID_ECDSA_SHA256, private_key.sign(data, ec.ECDSA(hashes.SHA256()))
    raise TypeError(f"unsupported private key: {private_key.__class__.__name__}")


def make_signature_object(algorithm_oid: str, signature: bytes) -> bytes:
    """Create the proposal's DigitalSignature object.

    The object is DER SEQUENCE { AlgorithmIdentifier, BIT STRING }. RSA includes
    the conventional NULL parameter; ECDSA omits parameters.
    """
    oid_tlv = encode_tlv(b"\x06", encode_oid(algorithm_oid))
    if algorithm_oid == OID_RSA_SHA256:
        alg_id = encode_tlv(b"\x30", oid_tlv + encode_tlv(b"\x05", b""))
    else:
        alg_id = encode_tlv(b"\x30", oid_tlv)
    bit_string = encode_tlv(b"\x03", b"\x00" + signature)
    return encode_tlv(b"\x30", alg_id + bit_string)


def load_vector_cvc_material(vector_dir: Path) -> dict[str, bytes]:
    """Load CVC chain material imported from the checked-in VCI vector set."""
    trust_anchor = vector_dir / "vci-trust-anchor-record.bin"
    secure_cvc = vector_dir / "secure-messaging-cvc-7f21.bin"
    smcs = vector_dir / "smcs-5fc122.bin"
    missing = [str(path) for path in [trust_anchor, secure_cvc, smcs] if not path.exists()]
    if missing:
        raise FileNotFoundError(f"missing imported CVC vector material: {', '.join(missing)}")

    smcs_data = smcs.read_bytes()
    tag, value, _tlv, end = read_tlv(smcs_data, 0)
    body = value if tag == b"\x53" and end == len(smcs_data) else smcs_data
    intermediate_cvc = None
    content_signing_certificate = None
    for child_tag, child_value, child_tlv in children(body):
        if child_tag == b"\x70":
            content_signing_certificate = child_value
        elif child_tag == b"\x7f\x21":
            intermediate_cvc = child_tlv
    if intermediate_cvc is None:
        raise ValueError(f"{smcs} does not contain an Intermediate CVC")

    return {
        "trust_anchor": trust_anchor.read_bytes(),
        "secure_cvc": secure_cvc.read_bytes(),
        "smcs": smcs_data,
        "intermediate_cvc": intermediate_cvc,
        "content_signing_certificate": content_signing_certificate or b"",
    }


def verify_cert_signed_by(child: x509.Certificate, issuer: x509.Certificate) -> None:
    """Verify an X.509 certificate signature with its issuer public key."""
    public_key = issuer.public_key()
    if isinstance(public_key, rsa.RSAPublicKey):
        public_key.verify(child.signature, child.tbs_certificate_bytes, padding.PKCS1v15(), child.signature_hash_algorithm)
        return
    if isinstance(public_key, ec.EllipticCurvePublicKey):
        public_key.verify(child.signature, child.tbs_certificate_bytes, ec.ECDSA(child.signature_hash_algorithm))
        return
    raise TypeError(f"unsupported issuer key: {public_key.__class__.__name__}")


def fixed_width_template(
    *,
    series_counter: int,
    sequence_counter: int,
    key_ref: int = 0x9E,
    algorithm_id: int = 0x07,
) -> bytes:
    """Build the version 2 PIV Auto KDF context in wire-field order."""
    return PIV_AUTO_TEMPLATE_PREFIX + b"".join(
        [
            series_counter.to_bytes(4, "little"),
            sequence_counter.to_bytes(4, "little"),
            FASCN,
            UUID,
            bytes([key_ref]),
            bytes([algorithm_id]),
        ]
    )


def sign_piv_challenge(card_auth_key: object, challenge: bytes) -> bytes:
    """Simulate GENERAL AUTHENTICATE for the demo's RSA-2048 credential."""
    if isinstance(card_auth_key, rsa.RSAPrivateKey):
        profile = PROFILES["9e-rsa2048"]
        response = simulate_card_response(profile, card_auth_key, profile_input(profile, challenge))
        return response[:-2]
    raise TypeError(f"unsupported card key: {card_auth_key.__class__.__name__}")


def chunk_multipart_payload(
    payload: bytes,
    fragment_size: int,
    *,
    message: str,
    message_code: str,
) -> list[dict[str, Any]]:
    """Represent one logical payload using the generic OSDP multipart fields."""
    if fragment_size <= 0:
        raise ValueError("fragment size must be greater than zero")
    fragments = []
    for offset in range(0, len(payload), fragment_size):
        chunk = payload[offset : offset + fragment_size]
        fragments.append(
            {
                "message": message,
                "message_code": message_code,
                "MpSizeTotal": len(payload),
                "MpOffset": offset,
                "MpFragmentSize": len(chunk),
                "fragment_data_hex": hexstr(chunk),
            }
        )
    return fragments


def build_pivmode_payload(
    series_counter: int, sequence_counter: int, challenge_key: bytes, key_ref: int
) -> bytes:
    """Build a complete PIVMODE logical payload with one PIV Auto configuration."""
    validate_challenge_key(challenge_key)
    if key_ref not in (0x9A, 0x9E):
        raise ValueError("PIV Auto key reference must be 0x9A or 0x9E")
    entry = encode_tlv(b"\x01", bytes([0x01, 0x03, 0x00, key_ref]))
    return b"".join(
        [
            b"\x01",  # PIV Auto enabled.
            b"\x01",  # One Configuration Entry TLV.
            b"\x03",  # Contact and contactless globally permitted.
            series_counter.to_bytes(4, "little"),
            sequence_counter.to_bytes(4, "little"),
            challenge_key,
            entry,
        ]
    )


def build_vciloada_payload(trust_anchor_record: bytes, anchor_iin: bytes, anchor_id: int = 1) -> bytes:
    """Build a complete PIVVCILOADTA load/replace logical payload."""
    if not 1 <= anchor_id <= 128:
        raise ValueError("trust anchor ID must be in the range 1-128")
    if len(anchor_iin) != 8:
        raise ValueError("trust anchor IIN must be exactly eight bytes")
    return b"".join(
        [
            b"\x00",  # Load or replace.
            bytes([anchor_id]),
            anchor_iin,
            len(trust_anchor_record).to_bytes(2, "little"),
            trust_anchor_record,
        ]
    )


def build_status_payload(series_counter: int, sequence_counter: int, signed_response: bytes,
                         *, presentation_id: int, elapsed_time_us: int,
                         card_transmit_bit_rate: int) -> bytes:
    """Build the proposed PIVSTATUSR payload before multi-part wrapping."""
    if UUID == b"\x00" * 16:
        raise SimulationFailure("PIV Auto rejected: credential UUID is unavailable")
    fixed = b"".join(
        [
            b"\x00",  # Result: success.
            b"\x00",  # Detail: none.
            b"\x01",  # Data Model: PIV.
            presentation_id.to_bytes(4, "little"),
            series_counter.to_bytes(4, "little"),
            sequence_counter.to_bytes(4, "little"),
            FASCN,
            UUID,
            b"\x9e",  # Key reference: Card Authentication.
            b"\x07",  # RSA-2048 signature.
            len(signed_response).to_bytes(2, "little"),
        ]
    )
    if not (1 <= elapsed_time_us <= 0xFFFFFFFF and 1 <= card_transmit_bit_rate <= 0xFFFFFFFF):
        raise SimulationFailure("successful PIVSTATUS requires representable, nonzero elapsed time and bit rate")
    return (fixed + signed_response + elapsed_time_us.to_bytes(4, "little")
            + card_transmit_bit_rate.to_bytes(4, "little"))


def load_pem_private_key(path: Path) -> object:
    """Load an unencrypted PEM private key."""
    return serialization.load_pem_private_key(path.read_bytes(), password=None)


def profile_key_material(profile_id: str, fixture_dir: Path) -> tuple[object, str]:
    """Load deterministic committed key material for a PIV Auto profile."""
    yubikey_dir = REPO_ROOT / "test-vectors" / "piv-auto-yubikey-material"
    profile_dir = yubikey_dir / profile_id
    if profile_dir.exists():
        return (
            load_pem_private_key(profile_dir / "private-key.pem"),
            f"Committed YubiKey loader material in {display_path(profile_dir)}.",
        )
    if profile_id in {"9a-rsa2048", "9e-rsa2048"}:
        material = load_pkcs12(fixture_dir / "source-p12" / "card-auth.p12", "card_authentication")
        return (
            material.private_key,
            "Committed RSA-2048 card-authentication key in test-vectors/piv-auto-demo/source-p12, originally imported from GSA FICAM card-builder.",
        )
    if profile_id in {"9a-ecp256", "9e-ecp256"}:
        material = load_pkcs12(
            fixture_dir / "source-p12" / "intermediate-cvc-signer-p256.p12",
            "demo_ec_p256_signer",
        )
        return (
            material.private_key,
            "Committed P-256 signing key in test-vectors/piv-auto-demo/source-p12, originally imported from GSA FICAM card-builder.",
        )
    raise ValueError(f"no committed deterministic key material for {profile_id}")


def run_profile_crypto(
    profile_id: str,
    challenge_key: bytes,
    series_counter: int,
    sequence_counter: int,
    fixture_dir: Path,
) -> dict[str, Any]:
    """Run APDU-perfect profile crypto with committed deterministic key material."""
    profile = PROFILES[profile_id]
    key, key_source = profile_key_material(profile_id, fixture_dir)
    template = fixed_width_template(
        series_counter=series_counter,
        sequence_counter=sequence_counter,
        key_ref=profile.key_ref,
        algorithm_id=profile.algorithm_id,
    )
    message = derive_piv_auto_challenge(challenge_key, template)
    digest = hashlib.new(profile.digest_name, message).digest()
    input_value = profile_input(profile, digest)
    command = general_authenticate_apdu(profile, input_value)
    response = simulate_card_response(profile, key, input_value)
    verify_card_response(profile, key.public_key(), input_value, response)
    fields = parse_dynamic_auth_response(response)
    return {
        "profile": profile.profile_id,
        "label": profile.label,
        "current": profile.current,
        "piv_auto": profile.piv_auto,
        "source": key_source,
        "profile_note": profile.source_note,
        "algorithm_id": f"0x{profile.algorithm_id:02X}",
        "key_ref": f"0x{profile.key_ref:02X}",
        "challenge_message_hex": hexstr(message),
        "challenge_digest_hex": hexstr(digest),
        "general_authenticate_command_hex": hexstr(command),
        "dynamic_auth_response_hex": hexstr(response),
        "response_82_length": len(fields["82"]),
        "verified": True,
    }


def run_simulation(args: argparse.Namespace) -> dict[str, Any]:
    """Run the positive flow or one selected negative demonstration."""
    fixture_dir = args.fixture_dir
    cvc_vector_dir = args.cvc_vector_dir.resolve()
    root = load_pkcs12(fixture_dir / "source-p12" / "root-ca.p12", "root_ca")
    intermediate_ca = load_pkcs12(
        fixture_dir / "source-p12" / "intermediate-ca-rsa2048.p12",
        "intermediate_ca_loaded_in_pd",
    )
    cvc_signer = load_pkcs12(
        fixture_dir / "source-p12" / "intermediate-cvc-signer-p256.p12",
        "intermediate_cvc_signer",
    )
    card_auth = load_pkcs12(fixture_dir / "source-p12" / "card-auth.p12", "card_authentication")

    challenge_key = bytes.fromhex(args.challenge_key)
    validate_challenge_key(challenge_key)
    factory_keys_in_use = args.negative == "factory-key"

    series_counter = args.series_counter
    sequence_counter = args.sequence_counter
    profile_ids = (PIV_AUTO_PROFILE_IDS + INFORMATIVE_LEGACY_PROFILE_IDS) if args.all_profiles else [args.profile]
    attempts = AttemptCounter()

    log: dict[str, Any] = {
        "summary": {
            "status": "running",
            "profile": "PIV Auto demonstration",
        },
        "fixtures": {
            "source": "test-vectors/piv-auto-demo",
            "warning": "Reusable demonstration keys and imported CVC vectors are not production material.",
            "key_certificate_source": "Committed repository demonstration keys originally imported from GSA FICAM card-builder; generated YubiKey material covers live-capture profiles not present in that source set.",
            "cvc_source": display_path(cvc_vector_dir),
            "cvc_source_note": "CVCs and VCI trust-anchor bytes are imported from NIST test-card VCI capture artifacts.",
            "parties": [
                {"name": root.name, "subject": cert_label(root.certificate), "algorithm": key_algorithm(root.certificate.public_key())},
                {
                    "name": intermediate_ca.name,
                    "subject": cert_label(intermediate_ca.certificate),
                    "algorithm": key_algorithm(intermediate_ca.certificate.public_key()),
                },
                {
                    "name": cvc_signer.name,
                    "subject": cert_label(cvc_signer.certificate),
                    "algorithm": key_algorithm(cvc_signer.certificate.public_key()),
                },
                {
                    "name": card_auth.name,
                    "subject": cert_label(card_auth.certificate),
                    "algorithm": key_algorithm(card_auth.certificate.public_key()),
                },
            ],
        },
        "acu_configuration": {
            "command": "osdp_PIVMODE",
            "piv_auto_enabled": True,
            "compatible_secure_channel_versions": ["2.2", "3.0"],
            "factory_keys_in_use": factory_keys_in_use,
            "series_counter": series_counter,
            "sequence_counter": sequence_counter,
            "synthetic_challenge_derivation_key_hex": hexstr(challenge_key),
        },
    }

    if factory_keys_in_use:
        raise SimulationFailure("PIV Auto rejected: Secure Channel is using factory/default key material")
    pivmode_payload = build_pivmode_payload(series_counter, sequence_counter, challenge_key, 0x9E)
    controller = ControllerConfiguration("demo-session")
    controller.propose(pivmode_payload)
    attempts.configure("demo-session", series_counter, sequence_counter, challenge_key)
    controller.outcome("demo-session", accepted=True)
    pd_series, pd_sequence = attempts.reserve("demo-session", DEMO_PRESENTATION_ID)
    if args.negative == "duplicate-counter":
        try:
            attempts.configure("demo-session", series_counter, sequence_counter, challenge_key)
        except ValueError as exc:
            raise SimulationFailure("PIV Auto rejected: repeated Series") from exc

    verify_cert_signed_by(intermediate_ca.certificate, root.certificate)
    verify_cert_signed_by(cvc_signer.certificate, intermediate_ca.certificate)
    vector_material = load_vector_cvc_material(cvc_vector_dir)
    trust_anchor_record = vector_material["trust_anchor"]
    intermediate_cvc = vector_material["intermediate_cvc"]
    secure_cvc = vector_material["secure_cvc"]
    smcs = vector_material["smcs"]

    if args.negative == "wrong-anchor":
        wrong_anchor_cert = root.certificate
        loaded_anchor_iin = iin(wrong_anchor_cert)
        loaded_anchor_key = wrong_anchor_cert.public_key()
    else:
        tag, anchor_value, _tlv, end = read_tlv(trust_anchor_record, 0)
        if tag != b"\x7f\x50" or end != len(trust_anchor_record):
            raise ValueError("imported trust anchor must be a single 7F50 record")
        anchor_fields = {tag: value for tag, value, _ in children(anchor_value)}
        loaded_anchor_iin = anchor_fields[b"\x42"]
        loaded_anchor_key = serialization.load_der_public_key(anchor_fields[b"\x7f\x49"])

    parsed_intermediate = parse_cvc(intermediate_cvc, "Intermediate CVC", intermediate=True)
    parsed_secure = parse_cvc(secure_cvc, "Secure CVC")
    if args.negative == "missing-intermediate-cvc":
        raise SimulationFailure("PD cannot validate secure CVC: intermediate CVC evidence is missing")

    if parsed_intermediate["iin"] != loaded_anchor_iin:
        raise SimulationFailure("PD rejected intermediate CVC: issuer IIN does not match loaded trust anchor")
    valid, error = validate_cvc_signature(
        loaded_anchor_key,
        parsed_intermediate["signature_algorithm_oid"],
        parsed_intermediate["signature"],
        parsed_intermediate["tbs"],
    )
    if not valid:
        raise SimulationFailure(f"PD rejected intermediate CVC: {error}")
    if parsed_secure["iin"] != parsed_intermediate["subject_identifier"]:
        raise SimulationFailure("PD rejected secure CVC: issuer IIN does not match intermediate CVC subject")
    valid, error = validate_cvc_signature(
        parsed_intermediate["public_key"],
        parsed_secure["signature_algorithm_oid"],
        parsed_secure["signature"],
        parsed_secure["tbs"],
    )
    if not valid:
        raise SimulationFailure(f"PD rejected secure CVC: {error}")

    template = fixed_width_template(
        series_counter=pd_series,
        sequence_counter=pd_sequence,
    )
    challenge_message = derive_piv_auto_challenge(challenge_key, template)
    challenge = hashlib.sha256(challenge_message).digest()
    signed_response = sign_piv_challenge(card_auth.private_key, challenge)
    if args.negative == "tampered-response":
        signed_response = signed_response[:-1] + bytes([signed_response[-1] ^ 0x01])
    status_payload = build_status_payload(
        pd_series, pd_sequence, signed_response, presentation_id=DEMO_PRESENTATION_ID,
        elapsed_time_us=180_400,  # Illustrative card exchange, including a 20 ms wait.
        card_transmit_bit_rate=105_938,
    )
    vciloada_payload = build_vciloada_payload(trust_anchor_record, loaded_anchor_iin)
    status_fragments = chunk_multipart_payload(
        status_payload,
        args.fragment_size,
        message="osdp_PIVSTATUS",
        message_code="0x89",
    )
    status = AutoStatus.from_fragments(status_fragments)
    identity_binding = require_piv_identity(
        card_auth.certificate, status.fascn, status.uuid, allow_legacy_fascn=True,
    )
    try:
        status.verify(expected_model=controller.installed[45],
                      expected_presentation_id=DEMO_PRESENTATION_ID,
                      counters=(series_counter, sequence_counter),
                      challenge_key=controller.installed[11:43], identity=(FASCN, UUID),
                      profile=PROFILES["9e-rsa2048"], public_key=card_auth.certificate.public_key())
    except InvalidSignature as exc:
        raise SimulationFailure("ACU rejected signed response: card authentication signature is invalid") from exc
    signature = parse_dynamic_auth_response(status.proof)["82"]
    attempts.delivered()

    generated_dir = fixture_dir / "generated"
    generated_dir.mkdir(parents=True, exist_ok=True)
    (generated_dir / "loaded-intermediate-ca-trust-anchor.bin").write_bytes(trust_anchor_record)
    (generated_dir / "intermediate-cvc-7f21.bin").write_bytes(intermediate_cvc)
    (generated_dir / "secure-card-cvc-7f21.bin").write_bytes(secure_cvc)
    (generated_dir / "smcs-5fc122.bin").write_bytes(smcs)
    if vector_material["content_signing_certificate"]:
        (generated_dir / "content-signing-certificate.der").write_bytes(vector_material["content_signing_certificate"])
    (generated_dir / "pivstatusr-payload.bin").write_bytes(status_payload)
    (generated_dir / "pivmode-payload.bin").write_bytes(pivmode_payload)
    (generated_dir / "pivvciloadta-payload.bin").write_bytes(vciloada_payload)

    log.update(
        {
            "pd_validation": {
                "loaded_anchor": {
                    "source_vector": display_path(cvc_vector_dir),
                    "iin": hexstr(loaded_anchor_iin),
                    "trust_anchor_record_length": len(trust_anchor_record),
                    "algorithm": key_algorithm(loaded_anchor_key),
                },
                "intermediate_cvc": {
                    "present": True,
                    "issuer_iin": hexstr(parsed_intermediate["iin"]),
                    "subject_identifier": hexstr(parsed_intermediate["subject_identifier"]),
                    "role": f"0x{parsed_intermediate['role'].hex().upper()}",
                    "signature_verified_with_loaded_anchor": True,
                    "length": parsed_intermediate["length"],
                },
                "secure_cvc": {
                    "issuer_iin": hexstr(parsed_secure["iin"]),
                    "subject_identifier": hexstr(parsed_secure["subject_identifier"]),
                    "signature_verified_with_intermediate_cvc": True,
                    "length": parsed_secure["length"],
                },
                "scope": "PD validates the direct or intermediate CVC chain needed for VCI establishment.",
            },
            "kdf": {
                "challenge_algorithm": "SP 800-108 counter-mode AES-256-CMAC",
                "challenge_label": PIV_AUTO_CHALLENGE_LABEL.decode("ascii"),
                "fixed_template_hex": hexstr(template),
                "challenge_message_hex": hexstr(challenge_message),
                "challenge_digest_algorithm": "SHA-256",
                "challenge_digest_hex": hexstr(challenge),
            },
            "card_operation": {
                "apdu": "GENERAL AUTHENTICATE, key reference 0x9E, RSA-2048",
                "general_authenticate_command_hex": hexstr(general_authenticate_apdu(PROFILES["9e-rsa2048"], profile_input(PROFILES["9e-rsa2048"], challenge))),
                "fascn_hex": hexstr(FASCN),
                "uuid": "09d49c7e-fdd0-432e-acea-268ae905274c",
                "signed_response_hex": hexstr(signed_response),
                "signed_response_length": len(signed_response),
                "response_82_hex": hexstr(signature),
                "response_82_length": len(signature),
            },
            "profile_coverage": [
                run_profile_crypto(profile_id, challenge_key, series_counter, sequence_counter, fixture_dir)
                for profile_id in profile_ids
            ],
            "poll_response": {
                "reply": "osdp_PIVSTATUS",
                "reply_code": "0x89",
                "data_model": f"0x{status.data_model:02X}",
                "presentation_id": status.presentation_id,
                "elapsed_time_us": status.elapsed_time_us,
                "card_transmit_bit_rate": status.card_transmit_bit_rate,
                "multi_part_fragment_size": args.fragment_size,
                "payload_length": len(status_payload),
                "fragments": status_fragments,
            },
            "multipart_commands": {
                "pivmode": {
                    "command": "osdp_PIVMODE",
                    "command_code": "0xAE",
                    "payload_length": len(pivmode_payload),
                    "fragments": chunk_multipart_payload(
                        pivmode_payload,
                        args.fragment_size,
                        message="osdp_PIVMODE",
                        message_code="0xAE",
                    ),
                },
                "pivvciloadta": {
                    "command": "osdp_PIVVCILOADTA",
                    "command_code": "0xAF",
                    "trust_anchor_id": 1,
                    "issuer_identifier_number_hex": hexstr(loaded_anchor_iin),
                    "anchor_length": len(trust_anchor_record),
                    "payload_length": len(vciloada_payload),
                    "fragments": chunk_multipart_payload(
                        vciloada_payload,
                        args.fragment_size,
                        message="osdp_PIVVCILOADTA",
                        message_code="0xAF",
                    ),
                },
            },
            "acu_validation": {
                "x509_path": [
                    {"certificate": "certs/root-ca.crt", "subject": cert_label(root.certificate), "trusted_root": True},
                    {
                        "certificate": "certs/intermediate-ca-rsa2048.crt",
                        "subject": cert_label(intermediate_ca.certificate),
                        "signature_verified_by": "root-ca.crt",
                    },
                    {
                        "certificate": "certs/intermediate-cvc-signer-p256.crt",
                        "subject": cert_label(cvc_signer.certificate),
                        "signature_verified_by": "intermediate-ca-rsa2048.crt",
                    },
                    {
                        "certificate": "certs/card-auth.crt",
                        "subject": cert_label(card_auth.certificate),
                        "deployment_path_validation_performed": False,
                        "note": (
                            "The secure messaging CVC evidence and the PIV Auto card-authentication "
                            "key are separate fixture sources. The ACU accepts the PIV Auto response "
                            "only after applying its normal PIV certificate path, time, policy, and "
                            "revocation checks to the card-authentication certificate."
                        ),
                    },
                ],
                "time_policy_revocation_note": (
                    "The ACU, not the PD, is responsible for certificate validity time, policy/EKU, "
                    "and revocation decisions before accepting the establishment result."
                ),
                "card_response_signature_verified": True,
                "status_counters_match_expected_attempt": True,
                "identity_binding": identity_binding,
                "uuid_source": "Synthetic fixture identity. The legacy certificate binds only FASC-N.",
            },
            "generated_files": {
                "trust_anchor": "test-vectors/piv-auto-demo/generated/loaded-intermediate-ca-trust-anchor.bin",
                "intermediate_cvc": "test-vectors/piv-auto-demo/generated/intermediate-cvc-7f21.bin",
                "secure_cvc": "test-vectors/piv-auto-demo/generated/secure-card-cvc-7f21.bin",
                "smcs": "test-vectors/piv-auto-demo/generated/smcs-5fc122.bin",
                "content_signing_certificate": "test-vectors/piv-auto-demo/generated/content-signing-certificate.der",
                "pivstatusr_payload": "test-vectors/piv-auto-demo/generated/pivstatusr-payload.bin",
                "pivmode_payload": "test-vectors/piv-auto-demo/generated/pivmode-payload.bin",
                "pivvciloadta_payload": "test-vectors/piv-auto-demo/generated/pivvciloadta-payload.bin",
            },
            "result": {"passed": True, "failure_reason": None},
        }
    )
    log["summary"]["status"] = "passed"
    log["summary"]["message"] = "PIV Auto challenge, CVC validation, poll response, and ACU validation completed."
    return log


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--fixture-dir", type=Path, default=DEFAULT_FIXTURE_DIR)
    parser.add_argument(
        "--cvc-vector-dir",
        type=Path,
        default=DEFAULT_CVC_VECTOR_DIR,
        help="Directory containing imported VCI CVC/trust-anchor vector artifacts",
    )
    parser.add_argument("--series-counter", type=int, default=7)
    parser.add_argument("--sequence-counter", type=int, default=42)
    parser.add_argument("--fragment-size", type=int, default=96)
    parser.add_argument("--profile", choices=sorted(PIV_AUTO_PROFILE_IDS + INFORMATIVE_LEGACY_PROFILE_IDS), default="9e-rsa2048")
    parser.add_argument(
        "--all-profiles",
        action="store_true",
        help="Exercise supported PIV Auto profiles plus informative legacy RSA-1024 test-only profiles",
    )
    parser.add_argument(
        "--challenge-derivation-key", "--challenge-seed", dest="challenge_key",
        default=hexstr(DEFAULT_CHALLENGE_KEY),
        help="32-byte nonzero synthetic derivation key in hex. It appears in the report and payload. Never supply production secrets.",
    )
    parser.add_argument(
        "--negative",
        choices=["factory-key", "duplicate-counter", "tampered-response", "wrong-anchor", "missing-intermediate-cvc"],
        help="Run one expected failure scenario",
    )
    parser.add_argument("--output", type=Path, help="Optional path to write the JSON log")
    args = parser.parse_args()

    try:
        report = run_simulation(args)
        text = json.dumps(report, indent=2)
        if args.output:
            args.output.write_text(text + "\n", encoding="utf-8")
        print(text)
        return 0
    except SimulationFailure as exc:
        report = {
            "summary": {"status": "failed", "message": str(exc)},
            "result": {"passed": False, "failure_reason": str(exc)},
        }
        text = json.dumps(report, indent=2)
        if args.output:
            args.output.write_text(text + "\n", encoding="utf-8")
        print(text)
        return 2
    except Exception as exc:  # noqa: BLE001 - command-line diagnostics
        print(json.dumps({"summary": {"status": "error"}, "error": repr(exc)}, indent=2), file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
