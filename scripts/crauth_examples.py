#!/usr/bin/env python3
"""Bounded CRAUTH framing model using an existing credential capture."""
import json
import struct
from collections import deque
from pathlib import Path

from pivdata_simulator import decode_frame, frame

ROOT = Path(__file__).resolve().parents[1]
SOURCE = "test-vectors/vci-cvc-corpus/vci-contactless-card04/source-vector.json"
OUTPUT = ROOT / "worked-examples/crauth/examples.json"


def request_format(first_data, *, enhanced_enabled):
    if not first_data:
        raise ValueError("first fragment must contain data")
    if not enhanced_enabled:
        return "2.2"
    if first_data[0] != 0xFF:
        raise ValueError("Enhanced CRAUTH requires its Format Marker")
    return "enhanced"


def multipart(code, data, offset, count):
    chunk = data[offset:offset + count]
    return bytes([code]) + struct.pack("<HHH", len(data), offset, len(chunk)) + chunk


class Peripheral:
    """Credential execution is a checked fixture lookup in either enabled format."""
    def __init__(self, expected, response, failure=None, fail_after_data=False, *, legacy_expected=None, enhanced_enabled=True):
        self.expected, self.response = expected, response
        self.legacy_expected = legacy_expected
        self.enhanced_enabled = enhanced_enabled
        self.failure, self.fail_after_data = failure, fail_after_data
        self.pending_error = None
        self.data = bytearray()
        self.total = None
        self.ready = False
        self.offset = 0
        self.credential_calls = 0
        self.base_events = deque()
        self.event_before_result = False
        self.last_packet = self.last_reply = None
        self.last_sequence = None
        self.format = None

    def reset_transaction(self):
        """Clear operation state without losing the link retransmission cache."""
        self.data.clear()
        self.total = None
        self.ready = False
        self.offset = 0
        self.pending_error = None
        self.format = None
        self.event_before_result = False

    def exchange(self, packet):
        address, sequence, payload = decode_frame(packet)
        if address != 1:
            raise ValueError("wrong PD address")
        if sequence and packet == self.last_packet:
            return self.last_reply
        if self.last_sequence is not None and sequence != self.last_sequence % 3 + 1:
            raise ValueError("unexpected sequence")
        result = self.command(payload)
        self.last_packet, self.last_sequence = packet, sequence
        self.last_reply = frame(result, sequence, reply=True)
        return self.last_reply

    def command(self, payload):
        if payload == b"\xa2":
            self.reset_transaction()
            return b"\x40"
        if payload[:1] == b"\xa5":
            if self.ready:
                return b"\x41\x09"
            if not self.enhanced_enabled and self.legacy_expected is None:
                return b"\x41\x03"
            if len(payload) < 7:
                return b"\x41\x02"
            total, offset, count = struct.unpack("<HHH", payload[1:7])
            if len(payload) == 7 and count == 0 and self.total == total and offset >= total:
                self.reset_transaction()
                return b"\x40"
            if count == 0:
                return b"\x41\x02"
            if (count != len(payload) - 7 or offset != len(self.data)
                    or total < 3 or offset + count > total
                    or self.total not in (None, total)):
                self.reset_transaction()
                return b"\x41\x09"
            if self.total is None:
                try:
                    self.format = request_format(payload[7:], enhanced_enabled=self.enhanced_enabled)
                except ValueError:
                    return b"\x41\x09"
            self.total = total
            self.data.extend(payload[7:])
            if len(self.data) == total:
                self.ready = True
                expected = self.legacy_expected if self.format == "2.2" else self.expected
                if bytes(self.data) != expected:
                    if self.format == "2.2":
                        self.reset_transaction()
                        return b"\x41\x09"
                    self.pending_error = bytes.fromhex("8A0500")
                else:
                    self.credential_calls += 1
            return b"\x40"
        if payload == b"\x60":
            if not self.ready:
                return self.base_events.popleft() if self.base_events else b"\x40"
            if self.offset == 0 and not self.event_before_result and self.base_events:
                self.event_before_result = True
                return self.base_events.popleft()
            error = self.pending_error
            if error is None and self.failure and (not self.fail_after_data or self.offset):
                error = self.failure
            if error is not None:
                self.reset_transaction()
                return error
            reply = multipart(0x82, self.response, self.offset, 40)
            self.offset += len(reply) - 7
            if self.offset == len(self.response):
                self.reset_transaction()
            return reply
        return b"\x41\x03"


class Controller:
    def __init__(self):
        self.data = bytearray()
        self.total = None
        self.done = False
        self.error = None

    def receive(self, payload):
        if payload == b"\x40":
            return
        if self.done:
            raise ValueError("reply after completion")
        if payload[:1] == b"\x8a" and len(payload) in (3, 5):
            self.data.clear()
            self.error = int.from_bytes(payload[1:3], "little")
            self.done = True
            return
        if payload[:1] != b"\x82" or len(payload) < 7:
            raise ValueError("unexpected reply")
        total, offset, size = struct.unpack("<HHH", payload[1:7])
        if (size != len(payload) - 7 or offset != len(self.data)
                or offset + size > total or self.total not in (None, total)):
            raise ValueError("invalid response fragment")
        self.total = total
        self.data.extend(payload[7:])
        self.done = len(self.data) == total


def generate():
    source = json.loads((ROOT / SOURCE).read_text())
    signing = source["signing_operations"]["cak"]
    record = bytes.fromhex("FF119E" + signing["challenge_hex"])
    exchange = next(e for e in source["apdu_exchanges"]
                    if e["description"] == "GENERAL AUTHENTICATE Card Authentication Key (0x9E)")
    response = bytes.fromhex(exchange["plain_response"])
    cases = []
    for name, failure, after in (("captured-success", None, False),
                                 ("credential-rejection", bytes.fromhex("8A23106982"), False),
                                 ("delivery-failure", bytes.fromhex("8A0200"), True)):
        pd = Peripheral(record, response, failure, after)
        acu = Controller()
        rows = []
        sequence = 1

        def send(payload):
            nonlocal sequence
            request = frame(payload, sequence)
            reply = pd.exchange(request)
            acu.receive(decode_frame(reply)[2])
            rows.append({"request": request.hex(" ").upper(), "reply": reply.hex(" ").upper()})
            sequence = sequence % 3 + 1

        send(multipart(0xA5, record, 0, 1))
        send(multipart(0xA5, record, 1, len(record) - 1))
        while not acu.done:
            send(b"\x60")
        send(b"\x60")
        cases.append({"id": name, "modeled_failure": failure is not None,
                      "exchanges": rows, "result": bytes(acu.data).hex().upper(),
                      "error": acu.error})
    return {"source": SOURCE, "limitation": "Examples omit OSDP Secure Channel for clarity. "
            "Credential SM is assumed established as in the capture. Failure outcomes are modeled.",
            "record": record.hex().upper(), "credential_command": exchange["plain_command"],
            "credential_response": exchange["plain_response"], "cases": cases}


if __name__ == "__main__":
    OUTPUT.parent.mkdir(parents=True, exist_ok=True)
    OUTPUT.write_text(json.dumps(generate(), indent=2) + "\n")
