"""Synthetic Annex D framing checks at the AES padding boundary."""

import hmac
import struct
import unittest

from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

from piv_link_security import osdp22_multipart_fragment_limit, osdp22_protected_frame_size
from pivdata_simulator import crc16


ENC = bytes(range(16))
MAC1 = bytes(range(16, 32))
MAC2 = bytes(range(32, 48))
INITIAL_MAC = bytes(range(48, 64))


def cbc(key, iv, data, *, decrypt=False):
    cipher = Cipher(algorithms.AES(key), modes.CBC(iv))
    context = cipher.decryptor() if decrypt else cipher.encryptor()
    return context.update(data) + context.finalize()


def mac(prefix, last_mac):
    if len(prefix) % 16:
        prefix += b"\x80" + bytes(15 - len(prefix) % 16)
    chaining = cbc(MAC1, last_mac, prefix[:-16])[-16:] if len(prefix) > 16 else last_mac
    return cbc(MAC2, chaining, prefix[-16:])


def frame(code, data, last_mac, *, reply=False):
    address = 0x81 if reply else 0x01
    security_type = (0x17 if data else 0x15) + reply
    if data:
        padded = data + b"\x80" + bytes(15 - len(data) % 16)
        data = cbc(ENC, bytes(b ^ 255 for b in last_mac), padded)
    length = 5 + 2 + 1 + len(data) + 4 + 2
    prefix = struct.pack("<BBHB", 0x53, address, length, 0x0D)
    prefix += bytes((2, security_type, code)) + data
    frame_mac = mac(prefix, last_mac)
    wire = prefix + frame_mac[:4]
    return wire + crc16(wire).to_bytes(2, "little"), frame_mac


class ProtectedFrameTests(unittest.TestCase):
    def test_diagnostic_status_type_uses_an_encrypted_octet_outside_the_fragment(self):
        for crc in (True, False):
            with self.subTest(crc=crc):
                limit = osdp22_multipart_fragment_limit(128, crc=crc, extra_prefix=1)
                self.assertEqual(limit, 104)
                self.assertLessEqual(osdp22_protected_frame_size(1 + 6 + limit, crc=crc), 128)
                self.assertGreater(osdp22_protected_frame_size(1 + 6 + limit + 1, crc=crc), 128)

    def test_empty_poll_and_encrypted_fragment_in_same_mac_chain(self):
        poll, poll_mac = frame(0x60, b"", INITIAL_MAC)
        self.assertEqual((poll[6], len(poll)), (0x15, 14))
        self.assertTrue(hmac.compare_digest(poll[8:12], mac(poll[:8], INITIAL_MAC)[:4]))

        data = bytes.fromhex("090000000900") + bytes(range(9))
        for reply in (False, True):
            last_mac = poll_mac if reply else INITIAL_MAC
            packet, _ = frame(0x82 if reply else 0xA5, data, last_mac, reply=reply)
            self.assertEqual((packet[6], len(packet)), (0x18 if reply else 0x17, 30))
            self.assertEqual(struct.unpack_from("<H", packet, 2)[0], len(packet))
            self.assertEqual(osdp22_protected_frame_size(len(data)), len(packet))
            self.assertEqual(osdp22_multipart_fragment_limit(len(packet)), 9)
            self.assertTrue(hmac.compare_digest(packet[-6:-2], mac(packet[:-6], last_mac)[:4]))
            plaintext = cbc(ENC, bytes(b ^ 255 for b in last_mac), packet[8:-6], decrypt=True)
            self.assertEqual(plaintext, data + b"\x80")
            larger_data = bytes.fromhex("0a0000000a00") + bytes(range(10))
            larger, _ = frame(packet[7], larger_data, last_mac, reply=reply)
            self.assertEqual(len(larger), 46)
            self.assertEqual(osdp22_protected_frame_size(len(data) + 1), len(larger))
