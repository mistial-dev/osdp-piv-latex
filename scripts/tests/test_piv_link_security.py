import unittest

from piv_link_security import (
    Channel, ChannelRequired, ProtectedTransfer, osdp22_multipart_fragment_limit,
    osdp22_protected_frame_size, protected_operation,
)


class PivLinkSecurityTests(unittest.TestCase):
    def test_osdp22_protection_budget_includes_padding_and_trailer(self):
        self.assertEqual(osdp22_protected_frame_size(0), 14)  # authenticated empty POLL/ACK
        # Six multipart header octets plus nine fragment octets fill a padded
        # block. Adding one fragment octet requires a second padded block.
        self.assertEqual(osdp22_protected_frame_size(6 + 9), 30)
        self.assertEqual(osdp22_protected_frame_size(6 + 10), 46)
        self.assertEqual(osdp22_protected_frame_size(6 + 10, crc=False), 45)

    def test_fragment_budget_checks_each_direction_against_actual_frame_octets(self):
        for limit, expected in [(29, 0), (30, 9), (45, 9), (46, 25),
                                (128, 105), (1440, 1417), (65535, 1417)]:
            with self.subTest(receive_limit=limit):
                size = osdp22_multipart_fragment_limit(limit)
                self.assertEqual(size, expected)
                if size:
                    self.assertLessEqual(osdp22_protected_frame_size(6 + size), min(limit, 1440))
                self.assertGreater(osdp22_protected_frame_size(6 + size + 1), min(limit, 1440))
        self.assertEqual(osdp22_multipart_fragment_limit(45, crc=False), 25)

    def test_tpk_matching_and_every_match_reply_require_channel(self):
        for command in [0xAC, 0xAB, 0x87]:
            self.assertTrue(protected_operation(command))
        for version in ["2.2", "3.0"]:
            with self.subTest(version=version):
                ProtectedTransfer.begin(Channel("session-a", version, True), True)
        for channel, protected in [(Channel(), False),
                                   (Channel("session-a", "2.2", True), False),
                                   (Channel("session-a", "3.0", True), False),
                                   (Channel("session-a", "2.0", True), True),
                                   (Channel("session-a", "2.2", False), True),
                                   (Channel("session-a", "3.0", False), True)]:
            with self.subTest(channel=channel, protected=protected):
                with self.assertRaises(ChannelRequired) as caught:
                    ProtectedTransfer.begin(channel, protected)
                self.assertEqual(caught.exception.code, 0x0006)

    def test_biometric_object_aliases_are_protected(self):
        for model, objects in [(1, ["5FC103", "5FC108", "5FC121", "6010", "6030", "1015"]),
                               (2, ["DFC001", "DFC002", "DFC101", "DFC103", "DFC108",
                                    "DFC109", "DFC121", "6011", "6012", "2001", "2003",
                                    "6030", "3001", "1015"])]:
            for identifier in objects:
                for command in [0xA3, 0x80]:
                    with self.subTest(model=model, identifier=identifier, command=command):
                        self.assertTrue(protected_operation(command, model, bytes.fromhex(identifier)))
        # A public authentication certificate has a different identity from the TPK object.
        self.assertFalse(protected_operation(0xA3, 2, bytes.fromhex("5FC101")))
        self.assertFalse(protected_operation(0xA3, 1, bytes.fromhex("0102")))

    def test_clear_poll_never_releases_biometric_fragment_or_replay(self):
        channel = Channel("session-a", "2.2", True)
        transfer = ProtectedTransfer.begin(channel, True)
        transfer.pending.extend(b"encrypted biometric data")
        self.assertEqual(transfer.release(channel, True, 4), b"encr")
        with self.assertRaises(ChannelRequired):
            transfer.release(channel, False, 5)
        self.assertEqual(transfer.pending, bytearray())
        self.assertEqual(transfer.replay, b"")
        with self.assertRaises(ChannelRequired):
            transfer.release(channel, True, 5)

    def test_loss_or_replacement_clears_key_data_and_replay(self):
        original = Channel("session-a", "2.2", True)
        for replacement in [Channel(), Channel("session-b", "3.0", True),
                            Channel("session-a", "3.0", False)]:
            with self.subTest(replacement=replacement):
                transfer = ProtectedTransfer.begin(original, True)
                transfer.tpk.extend(b"sensitive key")
                transfer.pending.extend(b"sensitive biometric data")
                transfer.release(original, True, 3)
                with self.assertRaises(ChannelRequired):
                    transfer.release(replacement, True, 4)
                self.assertFalse(transfer.active)
                self.assertEqual(transfer.tpk, bytearray())
                self.assertEqual(transfer.pending, bytearray())
                self.assertEqual(transfer.replay, b"")
                with self.assertRaises(ChannelRequired):
                    transfer.release(original, True, 4)
                new_transfer = ProtectedTransfer.begin(Channel("new-session", "3.0", True), True)
                self.assertTrue(new_transfer.active)
