"""Reference payload processing for discovery and enablement on an addressed link.

The link supplies its authenticated session, protection decision, sequence
number, and decoded command. This module does not implement OSDP framing.
"""

from collections.abc import Callable
from dataclasses import dataclass
from struct import pack

from piv_link_security import Channel, ChannelRequired

ACK = b"\x40"
NAK_LENGTH = b"\x41\x02"
NAK_UNSUPPORTED = b"\x41\x03"
NAK_SEQUENCE = b"\x41\x04"
NAK_PROTECTION = b"\x41\x06"
NAK_RECORD = b"\x41\x09"
STANDARD_CAP = b"\x62\x00"
ENHANCED_CAP = b"\x62\x02"
PROFILE_CONTROL = bytes.fromhex("AE0300000003008000")
ENABLE_REVISION_1 = PROFILE_CONTROL + b"\x01"
DISABLE = PROFILE_CONTROL + b"\x00"
ENHANCED_ONLY = frozenset({0xA6, *range(0xA8, 0xB1)})
PROFILE_ROUTED = ENHANCED_ONLY | {0x60, 0xA2, 0xA3, 0xA5}


@dataclass(frozen=True)
class ProfileCapabilities:
    """Required fields from a validated revision-1 Enhanced PIV capability reply."""

    features: int
    profile_flags: int
    pd_receive: int
    combined_receive: int

    @classmethod
    def decode(cls, reply: bytes) -> "ProfileCapabilities":
        if reply[:1] != b"\x46" or (len(reply) - 1) % 3:
            raise ValueError("invalid PDCAP record length")
        records = {}
        for cursor in range(1, len(reply), 3):
            function, compliance, count = reply[cursor:cursor + 3]
            if function in records:
                raise ValueError("repeated PDCAP Function Code")
            records[function] = (compliance, count)

        features, fc12_count = records.get(12, (0, 0))
        revision, profile_flags = records.get(17, (0, 0))
        if revision != 1 or not profile_flags & 0x03 or not features & 0x04:
            raise ValueError("Enhanced PIV revision 1 is unavailable")
        if fc12_count or features & 0xE0 or (features & 0x10 and (not features & 8 or not profile_flags & 2)):
            raise ValueError("invalid smart-card capability flags")
        if features & 0x08 and not (profile_flags & 0x01 or features & 0x10):
            raise ValueError("Auto requires an advertised Auto Data Model")
        if records.get(13, (0, 0))[0] & 0x88:
            raise ValueError("invalid reader-interface capability flags")
        biometrics, fc14_count = records.get(14, (0, 0))
        if (fc14_count or (not biometrics & 0x80 and biometrics > 3)
                or (biometrics & 0x80 and (biometrics & 0x70 or not biometrics & 0x0F))):
            raise ValueError("invalid biometric capability flags")
        if (profile_flags & 0xC0
                or (profile_flags & 0x10 and
                    (not profile_flags & 2 or not biometrics & 0x80 or not biometrics & 0x09))
                or (profile_flags & 0x20 and
                    (not profile_flags & 0x10 or not features & 0x10 or not biometrics & 1))):
            raise ValueError("invalid Enhanced PIV feature dependencies")
        spe, fc15_count = records.get(15, (0, 0))
        if fc15_count or spe & 0xF8 or (spe & 0x04 and not spe & 0x02):
            raise ValueError("invalid secure PIN entry capability flags")

        pd_receive = int.from_bytes(bytes(records.get(10, (0, 0))), "little")
        combined_receive = int.from_bytes(bytes(records.get(11, (0, 0))), "little")
        if pd_receive < 128 or combined_receive < 8:
            raise ValueError("invalid Enhanced PIV receive limits")
        return cls(features, profile_flags, pd_receive, combined_receive)


def receive_limit_request(size: int) -> bytes:
    if not 128 <= size <= 65535:
        raise ValueError("ACU receive limit is outside the OSDP range")
    return b"\x7b" + pack("<H", size)


class ProfilePeripheral:
    """An addressed PD's session-bound control state.

    The command handlers are protocol models supplied by the calling example.
    The base handler supplies ordinary commands and idle polls before enablement.
    """

    def __init__(self, address: int, base_capabilities: bytes,
                 base_command: Callable[[bytes], bytes], *,
                 enhanced_capabilities: bytes | None = None,
                 enhanced_command: Callable[[bytes], bytes] | None = None,
                 reset_enhanced: Callable[[], None] | None = None):
        if not 0 <= address < 0x7F:
            raise ValueError("expected an individual PD address")
        self.address = address
        self.base_capabilities = base_capabilities
        self.enhanced_capabilities = enhanced_capabilities
        self.base_command = base_command
        self.enhanced_command = enhanced_command
        self.reset_enhanced = reset_enhanced
        if enhanced_capabilities is not None:
            ProfileCapabilities.decode(enhanced_capabilities)
            if enhanced_command is None:
                raise ValueError("Enhanced PIV needs a command handler")
        self.reset()

    def disable(self):
        self.enabled = self.pending = False
        if self.reset_enhanced is not None:
            self.reset_enhanced()

    def reset(self, session=None):
        self.disable()
        self.session = session
        self.advertised = False
        self.acu_receive = None
        self.previous = self.previous_reply = None

    def exchange(self, address, sequence, command, channel: Channel, *, protected):
        if address != self.address:
            return None
        if sequence == 0:
            self.reset()
            return self.base_command(command) if not protected else NAK_SEQUENCE
        if channel.session != self.session:
            self.reset(channel.session)
        request = (sequence, command, protected)
        if request == self.previous:
            return self.previous_reply
        if self.previous is not None and sequence != self.previous[0] % 3 + 1:
            return NAK_SEQUENCE
        reply = self.command(command, channel, protected)
        self.previous, self.previous_reply = request, reply
        return reply

    def command(self, payload: bytes, channel: Channel, protected: bool) -> bytes:
        if payload == STANDARD_CAP:
            return self.base_capabilities

        command = payload[0] if payload else None
        control = (command == 0xAE and len(payload) >= 7
                   and (payload[1:3] == b"\x03\x00"
                        or (payload[3:5] == b"\x00\x00" and payload[7:8] == b"\x80")))
        if payload == ENHANCED_CAP or control or (self.enabled and command in PROFILE_ROUTED):
            try:
                channel.require(protected)
            except ChannelRequired:
                return NAK_PROTECTION

        if payload == ENHANCED_CAP:
            if self.enhanced_capabilities is None:
                return NAK_UNSUPPORTED
            self.advertised = True
            return self.enhanced_capabilities
        if payload[:1] == b"\x7b" and self.advertised:
            if len(payload) != 3:
                return NAK_LENGTH
            if not protected:
                return NAK_PROTECTION
            receive = int.from_bytes(payload[1:], "little")
            if receive < 128:
                return NAK_RECORD
            self.acu_receive = receive
            return ACK
        if control:
            if len(payload) != len(ENABLE_REVISION_1) or payload[1:7] != PROFILE_CONTROL[1:7]:
                return NAK_LENGTH
            if (payload not in (DISABLE, ENABLE_REVISION_1)
                    or not self.advertised or self.acu_receive is None or self.pending):
                return NAK_RECORD
            if payload == ENABLE_REVISION_1:
                self.enabled = True
            else:
                self.disable()
            return ACK

        if self.enabled and command in PROFILE_ROUTED:
            return self.enhanced_command(payload)
        if command in ENHANCED_ONLY:
            return NAK_RECORD if command == 0xAE and self.enhanced_command else NAK_UNSUPPORTED
        return self.base_command(payload)
