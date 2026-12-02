"""Bounded PIVSELECT model for payload and context tests, not a device driver."""
from dataclasses import dataclass

from piv_auto_apdu import PIV_AID, children, correct_read_le, get_response_apdu

TWIC_PREFIX = bytes.fromhex("A00000036720000001")


class SelectionError(ValueError):
    def __init__(self, message, code=0x0005, *, status=None, context_uncertain=False):
        super().__init__(message)
        self.code = code
        self.status = status
        self.context_uncertain = context_uncertain

    def error_payload(self):
        return b"\x8a" + self.code.to_bytes(2, "little") + (self.status or b"")


def read_selected_aid(aid, exchange, *, max_bytes, max_continuations):
    """Issue ordinary SELECT; exchange is a fixture that supplies raw APDU replies."""
    command = bytes([0, 0xA4, 0x04, 0, len(aid)]) + aid + b"\x00"
    body = bytearray()
    continuations = 0
    corrected = False
    while True:
        try:
            reply = exchange(command)
        except TimeoutError as error:
            raise SelectionError("card timed out", 0x0002, context_uncertain=True) from error
        if len(reply) < 2:
            raise SelectionError("truncated SELECT response", 0x1028, context_uncertain=True)
        data, status = reply[:-2], reply[-2:]
        if status[0] == 0x6C and continuations and not data and not corrected:
            command = correct_read_le(command, status[1])
            corrected = True
            continue
        if status[0] != 0x61 and status != b"\x90\x00":
            code = {b"\x6a\x82": 0x1024, b"\x6a\x81": 0x1020,
                    b"\x6d\x00": 0x1020}.get(status, 0x1023)
            raise SelectionError("card rejected SELECT or its continuation", code,
                                 status=status, context_uncertain=bool(continuations))
        body.extend(data)
        if len(body) > max_bytes:
            raise SelectionError("SELECT response is too long", 0x1029, context_uncertain=True)
        if status == b"\x90\x00":
            break
        if continuations >= max_continuations or (continuations and not data):
            raise SelectionError("incomplete SELECT response", 0x1028, context_uncertain=True)
        continuations += 1
        corrected = False
        command = get_response_apdu(status[1])
    try:
        templates = [v for t, v, _ in children(body) if t in (b"\x61", b"\x6f")]
        if body and len(templates) != 1:
            raise ValueError("expected one application template")
        aids = [v for t, v, _ in children(templates[0]) if t == b"\x4f"] if templates else []
        if len(aids) > 1 or (aids and not 5 <= len(aids[0]) <= 16):
            raise ValueError("invalid application identifier in SELECT response")
        return aids[0] if aids else None
    except ValueError as error:
        raise SelectionError("invalid application template", 0x1028, context_uncertain=True) from error


@dataclass(frozen=True)
class Request:
    model: int
    aid: bytes
    presentation_id: int

    @classmethod
    def decode(cls, payload, supported_models=(1, 2, 3)):
        if len(payload) < 8 or payload[0] != 0xB0 or payload[5] != 0:
            raise SelectionError("invalid PIVSELECT header or flags")
        presentation_id = int.from_bytes(payload[1:5], "little")
        if not presentation_id:
            raise SelectionError("missing Presentation Identifier")
        model, size = payload[6:8]
        if model not in (1, 2, 3) and not 0x80 <= model <= 0xFF:
            raise SelectionError("invalid Data Model")
        if model not in supported_models:
            raise SelectionError("unsupported Data Model")
        if not 5 <= size <= 16 or len(payload) != 8 + size:
            raise SelectionError("invalid AID length")
        return cls(model, bytes(payload[8:]), presentation_id)


class Peripheral:
    """Model validation and selection using injected credential outcomes."""
    def __init__(self, supported_models=(1, 2, 3)):
        self.supported_models = supported_models
        self.model = None
        self.aid = b""
        self.security = {}
        self.interface = "contact"
        self.mode_flags = 0
        self.credential_calls = 0
        self.presentation_id = 1
        self.pending = None
        self.completion = None

    def accept(self, payload):
        if self.pending is not None:
            return b"\x41\x09"
        self.pending = bytes(payload)
        return b"\x40"

    def complete(self, exchange):
        if self.pending is None or self.completion is not None:
            raise ValueError("no selection awaiting completion")
        self.completion = self.select_via_apdu(self.pending, exchange)

    def poll(self):
        if self.completion is None:
            return b"\x40"
        reply = self.completion
        if reply.startswith(b"\x85\x01") and int.from_bytes(reply[2:6], "little") != self.presentation_id:
            self.model, self.aid = None, b""
            self.security.clear()
            reply = SelectionError("presentation ended before delivery", 0x1026).error_payload()
        self.pending = self.completion = None
        return reply

    def select(self, payload, credential_select):
        request = Request.decode(payload, self.supported_models)
        if request.presentation_id != self.presentation_id:
            raise SelectionError("unexpected Presentation Identifier", 0x1026)
        self.credential_calls += 1
        # The callback supplies a parsed FCI AID, or None if tag 4F is absent.
        selected = credential_select(request.aid)
        if request.presentation_id != self.presentation_id:
            raise SelectionError("presentation ended during SELECT", 0x1026, context_uncertain=True)
        aid = bytes(selected) if selected is not None else request.aid
        if (self.model, self.aid) != (request.model, aid):
            # Preserve a PIN collected before the first PIV presentation.
            first_piv = self.model is None and not self.aid and request.model == 1
            pin = self.security.get("cached_pin") if first_piv else None
            self.security.clear()
            if pin is not None:
                self.security["cached_pin"] = pin
        self.model, self.aid = request.model, aid
        interface = {"contact": 1, "contactless": 2}[self.interface]
        security_status = 0
        if self.security.get("blocked"):
            security_status = 3
        elif self.security.get("sm"):
            security_status = 1 if self.security.get("vci") else 2
        sm_established = security_status in (1, 2)
        anchor_id = self.security.get("anchor_id", 0) if sm_established else 0
        cvc_iin = self.security.get("cvc_iin", bytes(8)) if sm_established else bytes(8)
        anchor_iin = self.security.get("anchor_iin", bytes(8)) if sm_established else bytes(8)
        pin_policy = self.security.get("pin_policy", b"\xff\xff")
        return (b"\x85\x01" + self.presentation_id.to_bytes(4, "little")
                + bytes([interface, security_status, anchor_id]) + cvc_iin + anchor_iin
                + pin_policy + bytes([len(aid)]) + aid)

    def select_via_apdu(self, payload, exchange, *, max_bytes=4096, max_continuations=16):
        expected = int.from_bytes(payload[1:5], "little")

        def exchange_for_presentation(command):
            if self.presentation_id != expected:
                raise SelectionError("presentation ended during SELECT", 0x1026, context_uncertain=True)
            return exchange(command)

        try:
            return self.select(payload, lambda aid: read_selected_aid(
                aid, exchange_for_presentation, max_bytes=max_bytes, max_continuations=max_continuations))
        except SelectionError as error:
            if error.context_uncertain:
                self.model, self.aid = None, b""
                self.security.clear()
            return error.error_payload()
