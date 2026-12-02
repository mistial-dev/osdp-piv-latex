"""Synthetic response-routing and single-operation TPK lifecycle model.

The OSDP transport admits retransmissions; replay() models reply delivery only.
Credential, sensor, authorized key retrieval, and matcher I/O are injected.
"""
from dataclasses import dataclass, field
from collections.abc import Callable
from hashlib import sha256

from piv_link_security import Channel, ChannelRequired


@dataclass(frozen=True)
class Reply:
    kind: str
    code: int
    reference_hash: bytes = b""


BIOMETRIC_RESULTS = {
    "match": 0x00, "biometric_timeout": 0x01, "no_match": 0x02,
    "pin_required": 0x03, "removed": 0x04, "pin_failed": 0x05,
    "pin_timeout": 0x06, "tpk_unavailable": 0x07, "decryption_failed": 0x07,
    "on_card_match": 0x09, "reference_absent": 0x0A, "reference_unusable": 0x0B,
}
ERRORS = {
    "invalid_parameters": 0x0005, "credential_unsupported": 0x1020,
    "security_unsatisfied": 0x1023, "vci_absent": 0x1025,
    "card_timeout": 0x0002, "malformed_reference": 0x1028,
    "card_error": 0x0001,
}


def route(*, channel_ok=True, protected_error_available=False,
          pd_supported=True, modality_supported=True, mode_supported=True,
          invalid_parameters=False, biometric=None, error=None):
    """Apply admission checks, then prefer an assigned biometric outcome."""
    if not channel_ok:
        return Reply("PIVERROR", 0x0006) if protected_error_available else None
    if not pd_supported:
        return Reply("NAK", 0x03)
    if not modality_supported:
        return Reply("NAK", 0x07)
    if not mode_supported:
        return Reply("NAK", 0x09)
    if invalid_parameters:
        return Reply("PIVERROR", 0x0005)
    if biometric is not None:
        return Reply("PIVBIOMATCHR", BIOMETRIC_RESULTS[biometric])
    return Reply("PIVERROR", ERRORS[error])


@dataclass
class TwicBiometricOperation:
    channel: Channel
    context: object
    presentation_id: int = 1
    tpk: bytearray = field(default_factory=bytearray)
    active: bool = False
    on_card: bool = False
    mode4: bool = False
    mode4_locked: bool = False
    retained_reference: bytes = b""
    prepared: bool = False
    pending: Reply | None = None
    last_reply: Reply | None = None
    attempts: int = 0
    comparisons: int = 0

    def _clear_key(self):
        self.tpk[:] = bytes(len(self.tpk))
        self.tpk = bytearray()

    def _check_channel(self, channel, protected):
        try:
            channel.require(protected)
            if channel.session != self.channel.session:
                raise ChannelRequired("session replaced")
        except ChannelRequired:
            self.invalidate()
            return False
        return True

    @staticmethod
    def _channel_failure_reply(channel, protected_error_available):
        if protected_error_available:
            try:
                channel.require(True)
            except ChannelRequired:
                protected_error_available = False
        return route(channel_ok=False, protected_error_available=protected_error_available)

    def load(self, key, *, channel, expected_presentation, protected=True, protected_error_available=False):
        if not self._check_channel(channel, protected):
            return self._channel_failure_reply(channel, protected_error_available)
        self.last_reply = None
        if self.active or self.pending is not None:
            return Reply("NAK", 0x09)
        if len(key) != 16 or not expected_presentation:
            return route(invalid_parameters=True)
        if expected_presentation != self.presentation_id:
            return Reply("PIVERROR", 0x1026)
        self._clear_key()
        self.tpk = bytearray(key)
        return Reply("ACK", 0)

    def retain_mode4_reference(self, value: bytes, *, expected_presentation: int) -> None:
        """Record the result of a completed GETDATA delivery in the current context."""
        if self.active or self.pending is not None:
            raise ValueError("biometric operation pending")
        if not expected_presentation or expected_presentation != self.presentation_id:
            raise ValueError("TWIC presentation changed")
        self.retained_reference = bytes(value)

    def begin(self, *, channel, expected_presentation, protected=True, protected_error_available=False,
              pd_supported=True, modality_supported=True, mode_supported=True,
              invalid_parameters=False, on_card=False, mode4=False):
        if not self._check_channel(channel, protected):
            return self._channel_failure_reply(channel, protected_error_available)
        self.last_reply = None
        if self.active or self.pending is not None:
            return Reply("NAK", 0x09)
        invalid_parameters = invalid_parameters or not expected_presentation or (mode4 and on_card)
        if not all((pd_supported, modality_supported, mode_supported)) or invalid_parameters:
            return route(pd_supported=pd_supported, modality_supported=modality_supported,
                         mode_supported=mode_supported, invalid_parameters=invalid_parameters)
        if expected_presentation != self.presentation_id:
            self._clear_key()
            self.pending = route(biometric="removed")
            return Reply("ACK", 0)
        if mode4 and self.mode4_locked:
            self._clear_key()
            self.pending = route(biometric="no_match")
            return Reply("ACK", 0)
        if mode4 and not self.retained_reference:
            self._clear_key()
            self.pending = route(biometric="reference_absent")
            return Reply("ACK", 0)
        self.mode4 = mode4
        self.attempts += 1
        self.active = True
        self.on_card = on_card
        self.prepared = False
        return Reply("ACK", 0)

    def prepare(self, retrieve: Callable | None = None):
        """Run credential preparation only after the acceptance ACK."""
        if not self.active or self.prepared:
            raise ValueError("no accepted operation awaiting preparation")
        self.prepared = True
        if not self.on_card and not self.tpk and retrieve is not None:
            try:
                key = retrieve(self.context)
                if key is not None and len(key) == 16:
                    self.tpk = bytearray(key)
            except Exception:
                self.invalidate()
                raise
        if not self.on_card and not self.tpk:
            self.finish(biometric="tpk_unavailable")

    def finish(self, *, biometric=None, error=None, reference_value=None,
               credential_sm=False, verified_response=False):
        if not self.active:
            raise ValueError("no active biometric operation")
        if biometric in ("match", "no_match", "on_card_match") and not self.prepared:
            raise ValueError("biometric comparison requires preparation")
        if biometric == "on_card_match" and not (self.on_card and credential_sm and verified_response):
            biometric = None
            error = "security_unsatisfied"
        reply = route(biometric=biometric, error=error)
        if self.mode4:
            if biometric == "no_match":
                self.mode4_locked = True
            if biometric == "match":
                reference_value = self.retained_reference
        if biometric == "match":
            if self.on_card or reference_value is None:
                raise ValueError("off-card success requires the matched tag BC value")
            reply = Reply(reply.kind, reply.code, sha256(reference_value).digest())
        if biometric in ("match", "no_match", "on_card_match"):
            self.comparisons += 1
        self.pending = reply
        self._clear_key()
        self.active = False

    def poll(self, *, channel, protected=True, protected_error_available=False):
        if not self._check_channel(channel, protected):
            return self._channel_failure_reply(channel, protected_error_available)
        self.last_reply = self.pending if self.pending is not None else Reply("ACK", 0)
        self.pending = None
        return self.last_reply

    def replay(self, *, channel, protected=True, protected_error_available=False):
        if not self._check_channel(channel, protected):
            return self._channel_failure_reply(channel, protected_error_available)
        if self.last_reply is None:
            raise ValueError("no poll reply to replay")
        return self.last_reply

    def abort(self, *, channel, protected=True, protected_error_available=False):
        if not self._check_channel(channel, protected):
            return self._channel_failure_reply(channel, protected_error_available)
        self.invalidate()
        return Reply("ACK", 0)

    def invalidate(self, *, context=None, channel=None, presentation_id=None):
        """ABORT, removal, application/mode change, reset, tamper, or channel loss."""
        self._clear_key()
        self.active = False
        self.on_card = False
        self.mode4 = False
        self.retained_reference = b""
        if ((presentation_id is not None and presentation_id != self.presentation_id)
                or (channel is not None and channel.session != self.channel.session)):
            self.mode4_locked = False
        self.prepared = False
        self.pending = None
        self.last_reply = None
        if presentation_id is not None:
            self.presentation_id = presentation_id
        if context is not None:
            self.context = context
        if channel is not None:
            self.channel = channel
