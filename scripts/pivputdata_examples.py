"""Reference model for final-fragment acceptance and polled PUT DATA completion."""

from dataclasses import dataclass, field
from struct import unpack_from

from piv_link_security import Channel, ChannelRequired, osdp22_protected_frame_size

ACK = bytes.fromhex("40")
BUSY = bytes.fromhex("4109")
SUCCESS = bytes.fromhex("8B00")
INVALID_PARAMETER = bytes.fromhex("8A0500")
INVALID_TRANSFER = bytes.fromhex("8A0700")
CARD_TIMEOUT = bytes.fromhex("8A0200")
CARD_REMOVED = bytes.fromhex("8A2610")


@dataclass
class PutData:
    """Model the operation behind an authenticated, sequence-aware OSDP transport.

    The caller supplies protection and sequence verdicts, a reassembled
    request validator, and the result of the credential write. Card APDUs
    and the secure-channel wrap are outside this model.
    """

    channel: Channel
    max_frame: int
    max_total: int
    total: int | None = None
    request: bytearray = field(default_factory=bytearray)
    accepted: bool = False
    submitted: bool = False
    pending: bytes | None = None
    last_reply: bytes | None = None
    submissions: int = 0
    presentation_id: int = 1
    expected_presentation_id: int = 0

    def clear(self) -> None:
        self.request[:] = bytes(len(self.request))
        self.request.clear()
        self.total = None
        self.accepted = False
        self.submitted = False
        self.expected_presentation_id = 0
        self.pending = None
        self.last_reply = None

    def exchange(self, payload, *, channel, protected, repeat=False, validate=None):
        try:
            channel.require(protected)
            if self.channel.session != channel.session:
                raise ChannelRequired("session replaced")
        except ChannelRequired:
            self.clear()
            return None
        if repeat:
            if self.last_reply is None:
                raise ValueError("no reply to retransmit")
            return self.last_reply
        if payload == b"\x60":
            reply = self.pending if self.pending is not None else ACK
            if self.pending is not None:
                self.clear()
        elif payload == b"\xa2":  # osdp_ABORT
            if self.submitted:
                reply = BUSY
            else:
                self.clear()
                reply = ACK
        elif self.accepted:
            reply = BUSY
        elif not payload or payload[0] != 0xA8:
            reply = b"\x41\x03"
        else:
            reply = self._fragment(payload, validate)
        self.last_reply = reply
        return reply

    def _fragment(self, payload, validate):
        if (len(payload) < 8 or (self.channel.version == "2.2"
                and osdp22_protected_frame_size(len(payload) - 1) > min(self.max_frame, 1440))):
            self.clear()
            return INVALID_TRANSFER
        total, offset, size = unpack_from("<HHH", payload, 1)
        if (not 5 <= total <= self.max_total or size != len(payload) - 7
                or offset != len(self.request) or offset + size > total
                or self.total not in (None, total)):
            self.clear()
            return INVALID_TRANSFER
        self.total = total
        self.request.extend(payload[7:])
        if len(self.request) == total:
            self.expected_presentation_id = unpack_from("<I", self.request)[0]
            if not self.expected_presentation_id or (validate is not None and not validate(self.request[4:])):
                self.clear()
                return INVALID_PARAMETER
            self.accepted = True
        return ACK

    def submit(self) -> None:
        if not self.accepted or self.submitted or self.pending is not None:
            raise ValueError("no accepted write awaiting submission")
        if self.expected_presentation_id != self.presentation_id:
            self.pending = CARD_REMOVED
            return
        self.submitted = True
        self.submissions += 1

    def finish(self, *, verified_status=None, error=None) -> None:
        if not self.accepted or self.pending is not None:
            raise ValueError("no accepted write awaiting completion")
        if verified_status == 0x9000 and self.submitted and error is None:
            self.pending = SUCCESS
        elif error is not None and verified_status != 0x9000:
            self.pending = error
        else:
            raise ValueError("supply verified card success or a mapped error")
