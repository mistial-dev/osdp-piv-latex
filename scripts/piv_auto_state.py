"""Logical PIV Auto transaction and independent status verification helpers."""

from dataclasses import dataclass

from cryptography.hazmat.primitives.asymmetric import ec, padding, rsa

from piv_auto_apdu import (
    PIV_AUTO_TEMPLATE_PREFIX, children, derive_piv_auto_challenge,
    derive_twic_aca_challenge, digest_algorithm, read_tlv, twic_aca_context,
    validate_challenge_key,
)


@dataclass(frozen=True)
class AutoStatus:
    data_model: int
    presentation_id: int
    series: int
    sequence: int
    fascn: bytes
    uuid: bytes
    key_ref: int
    algorithm: int
    proof: bytes
    elapsed_time_us: int | None
    card_transmit_bit_rate: int | None

    @classmethod
    def from_fragments(cls, fragments):
        payload = bytearray()
        total = None
        for fragment in fragments:
            data = bytes.fromhex(fragment["fragment_data_hex"])
            declared_total = fragment["MpSizeTotal"]
            if total is None:
                total = declared_total
            if (fragment["message_code"] != "0x89" or not 60 <= total <= 0xFFFF
                    or declared_total != total or fragment["MpOffset"] != len(payload)
                    or not data or fragment["MpFragmentSize"] != len(data)
                    or len(payload) + len(data) > total):
                raise ValueError("invalid PIVSTATUS fragment")
            payload.extend(data)
        if total is None or len(payload) != total or payload[:2] != bytes(2):
            raise ValueError("incomplete or unsuccessful PIVSTATUS")
        if payload[2] not in (1, 2):
            raise ValueError("unsupported PIVSTATUS Data Model")
        if not any(payload[3:7]):
            raise ValueError("successful PIVSTATUS requires a Presentation Identifier")
        proof_length = int.from_bytes(payload[58:60], "little")
        proof_end = 60 + proof_length
        timing_length = 8 if payload[2] == 1 else 0
        if not proof_length or len(payload) != proof_end + timing_length:
            raise ValueError("invalid PIVSTATUS proof length")
        elapsed_time_us = card_transmit_bit_rate = None
        if timing_length:
            elapsed_time_us = int.from_bytes(payload[proof_end:proof_end + 4], "little")
            card_transmit_bit_rate = int.from_bytes(payload[proof_end + 4:], "little")
            if not elapsed_time_us or not card_transmit_bit_rate:
                raise ValueError("successful PIVSTATUS requires nonzero elapsed time and bit rate")
        return cls(
            payload[2],
            int.from_bytes(payload[3:7], "little"),
            int.from_bytes(payload[7:11], "little"),
            int.from_bytes(payload[11:15], "little"),
            bytes(payload[15:40]), bytes(payload[40:56]),
            payload[56], payload[57], bytes(payload[60:proof_end]), elapsed_time_us,
            card_transmit_bit_rate,
        )

    def verify(self, *, expected_model, expected_presentation_id, counters,
               challenge_key, identity, profile, public_key):
        if not self.presentation_id or self.presentation_id != expected_presentation_id:
            raise ValueError("PIVSTATUS does not match the current Presentation Identifier")
        if self.data_model not in (1, 2) or self.data_model != expected_model:
            raise ValueError("PIVSTATUS Data Model does not match the installed entry")
        twic = self.data_model == 2
        if (self.series, self.sequence) != counters:
            raise ValueError("unexpected Auto counters")
        if (self.fascn, self.uuid) != identity or (self.uuid == bytes(16)) != twic:
            raise ValueError("PIVSTATUS identity does not match trusted credential data")
        if not profile.piv_auto or (self.key_ref, self.algorithm) != (profile.key_ref, profile.algorithm_id):
            raise ValueError("PIVSTATUS key does not match the configured certificate profile")
        if twic and (self.key_ref != 0x9E or self.algorithm not in (0x07, 0x14)):
            raise ValueError("unsupported TWIC ACA profile")
        if twic:
            message = derive_twic_aca_challenge(
                challenge_key, twic_aca_context(self.series, self.sequence, self.fascn, self.algorithm),
            )
        else:
            context = (PIV_AUTO_TEMPLATE_PREFIX + self.series.to_bytes(4, "little")
                       + self.sequence.to_bytes(4, "little") + self.fascn + self.uuid
                       + bytes([self.key_ref, self.algorithm]))
            message = derive_piv_auto_challenge(challenge_key, context)
        tag, value, _, end = read_tlv(self.proof)
        fields = children(value)
        if tag != b"\x7c" or end != len(self.proof) or len(fields) != 1 or fields[0][0] != b"\x82":
            raise ValueError("invalid Auto authentication response template")
        signature = fields[0][1]
        digest = digest_algorithm(profile.digest_name)
        if isinstance(public_key, rsa.RSAPublicKey) and (
            (self.algorithm, public_key.key_size) in ((0x07, 2048), (0x05, 3072))
        ):
            public_key.verify(signature, message, padding.PKCS1v15(), digest)
        elif isinstance(public_key, ec.EllipticCurvePublicKey) and (
            (self.algorithm == 0x11 and isinstance(public_key.curve, ec.SECP256R1))
            or (self.algorithm == 0x14 and isinstance(public_key.curve, ec.SECP384R1))
        ):
            public_key.verify(signature, message, ec.ECDSA(digest))
        else:
            raise ValueError("certificate public key does not match Auto profile")


class ControllerConfiguration:
    """Retain both configurations while a protected outcome is outstanding."""

    def __init__(self, session):
        if session is None:
            raise ValueError("a Secure Channel session is required")
        self.session = session
        self.installed = self.pending = None

    def propose(self, payload):
        if self.session is None or self.pending is not None:
            raise ValueError("configuration is unresolved or channel has ended")
        if len(payload) < 49 or not payload[0] & 1:
            raise ValueError("Auto PIVMODE is required")
        if payload[0] & ~0x03:
            raise ValueError("PIVMODE contains reserved flags")
        validate_challenge_key(payload[11:43])
        self.pending = bytes(payload)

    def retransmit(self):
        if self.pending is None:
            raise ValueError("no unresolved configuration")
        return self.pending

    def outcome(self, session, *, accepted):
        if session is None or session != self.session or self.pending is None:
            raise ValueError("no configuration awaits this session outcome")
        if accepted:
            self.installed = self.pending
        self.pending = None

    def end_session(self):
        self.session = self.installed = self.pending = None


class AttemptCounter:
    """Reference allocation and Resume transitions for one PD.

    The transport supplies an authenticated session identity and filters OSDP
    retransmissions before calling these logical transitions. The presentation
    token identifies the continuous card, application, interface, and entry.
    Configuration holds the validated header and entries that Resume must keep.
    """

    def __init__(self):
        self.used_series = set()
        self.end_session()

    def end_session(self):
        self.session = None
        self.series = None
        self.next_sequence = None
        self.challenge_key = None
        self.configuration = None
        self.pending = None
        self.resume_from = None
        self.last_presentation = None
        self.removed = False

    def configure(self, session, series, sequence, challenge_key, *, configuration=b""):
        validate_challenge_key(challenge_key)
        if (session is None or not 0 <= series <= 0xFFFFFFFF
                or not 0 <= sequence <= 0xFFFFFFFF or series in self.used_series
                or (session == self.session and self.pending is not None)):
            raise ValueError("invalid Auto configuration or reused Series")
        self.end_session()
        self.used_series.add(series)
        self.session, self.series = session, series
        self.next_sequence, self.challenge_key = sequence, challenge_key
        self.configuration = bytes(configuration)

    def reserve(self, session, presentation):
        if presentation == self.last_presentation:
            raise ValueError("an automatic attempt already started for this presentation")
        return self._allocate(session, presentation)

    def _allocate(self, session, presentation):
        if (session is None or session != self.session or presentation is None
                or self.next_sequence is None or self.pending is not None):
            raise ValueError("Auto is inactive, busy, or exhausted")
        self.resume_from = None
        self.last_presentation = presentation
        self.removed = False
        sequence = self.next_sequence
        self.next_sequence = None if sequence == 0xFFFFFFFF else sequence + 1
        self.pending = (self.series, sequence, presentation)
        return self.pending[:2]

    def delivered(self, *, prerequisite_missing=False):
        if self.pending is None:
            raise ValueError("no pending Auto attempt")
        self.resume_from = self.pending if prerequisite_missing and not self.removed else None
        self.pending = None

    def resume(self, session, presentation, previous, sequence, challenge_key, *, configuration=b""):
        validate_challenge_key(challenge_key)
        if (self.resume_from != (*previous, presentation) or sequence is None
                or sequence != self.next_sequence or challenge_key == self.challenge_key
                or configuration != self.configuration):
            raise ValueError("Resume context, Sequence, or Challenge Derivation Key does not match")
        counters = self._allocate(session, presentation)
        self.challenge_key = challenge_key
        return counters

    def presentation_ended(self):
        self.resume_from = None
        self.removed = True
        # A pending attempt still owes a terminal removal status.
        return self.pending[:2] if self.pending is not None else None
