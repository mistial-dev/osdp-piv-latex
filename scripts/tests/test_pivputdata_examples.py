"""Exercise the PUT DATA lifecycle without a live credential or OSDP bus."""

import struct
import unittest

from piv_link_security import Channel
from pivputdata_examples import (ACK, BUSY, CARD_REMOVED, CARD_TIMEOUT, INVALID_PARAMETER,
                                INVALID_TRANSFER, SUCCESS, PutData)


def fragment(total, offset, data):
    return b"\xA8" + struct.pack("<HHH", total, offset, len(data)) + data


class PutDataTests(unittest.TestCase):
    def setUp(self):
        self.channel = Channel("original", "2.2", True)
        self.pd = PutData(self.channel, max_frame=30, max_total=20)

    def exchange(self, payload, **options):
        return self.pd.exchange(payload, channel=self.channel, protected=True, **options)

    def test_slow_card_and_lost_ack_do_not_repeat_the_write(self):
        for data in (bytes.fromhex("7E027F00"), bytes.fromhex("E102CAFE")):
            with self.subTest(data=data):
                record = struct.pack("<I", 1) + data
                first = fragment(len(record), 0, record[:2])
                final = fragment(len(record), 2, record[2:])
                self.assertEqual(self.exchange(first), ACK)
                self.assertEqual(self.exchange(first, repeat=True), ACK)
                self.assertEqual(self.exchange(final, validate=lambda assembled: assembled == data), ACK)
                self.assertEqual(self.exchange(final, repeat=True), ACK)
                self.pd.submit()
                self.assertEqual(self.exchange(b"\x60"), ACK)
                self.assertEqual(self.exchange(b"\xA2"), BUSY)
                self.pd.finish(verified_status=0x9000)
                self.assertEqual(self.exchange(first), BUSY)
                self.assertEqual(self.exchange(b"\xA2"), BUSY)
                self.assertEqual(self.exchange(b"\x60"), SUCCESS)
                self.assertEqual(self.exchange(b"\x60", repeat=True), SUCCESS)
                self.assertEqual(self.exchange(b"\x60"), ACK)
        self.assertEqual(self.pd.submissions, 2)

    def test_total_and_encrypted_frame_limits_checked_before_allocation(self):
        self.assertEqual(self.exchange(fragment(21, 0, b"a")), INVALID_TRANSFER)
        self.assertEqual(self.exchange(fragment(10, 0, bytes(10))), INVALID_TRANSFER)
        self.assertEqual(len(self.pd.request), 0)
        self.assertEqual(self.exchange(fragment(9, 0, bytes(9)), validate=lambda _: False),
                         INVALID_PARAMETER)
        self.assertEqual(self.pd.submissions, 0)

    def test_pre_submission_abort_cancels_and_post_submission_timeout_is_polled(self):
        payload = fragment(6, 0, struct.pack("<I", 1) + b"\xE1\x00")
        self.assertEqual(self.exchange(payload), ACK)
        self.assertEqual(self.exchange(b"\xA2"), ACK)
        with self.assertRaises(ValueError):
            self.pd.submit()
        self.assertEqual(self.exchange(payload), ACK)
        self.pd.submit()
        self.pd.finish(error=CARD_TIMEOUT)
        self.assertEqual(self.exchange(b"\x60"), CARD_TIMEOUT)
        self.assertEqual(self.pd.submissions, 1)

    def test_link_replacement_discards_undelivered_completion(self):
        self.assertEqual(self.exchange(fragment(6, 0, struct.pack("<I", 1) + b"\xE1\x00")), ACK)
        self.pd.submit()
        self.pd.finish(verified_status=0x9000)
        self.assertIsNone(self.pd.exchange(b"\x60", channel=Channel("new", "3.0", True),
                                           protected=True))
        self.assertIsNone(self.pd.pending)
        self.assertEqual(self.pd.submissions, 1)


    def test_presentation_change_before_write_reports_removal(self):
        self.assertEqual(self.exchange(fragment(6, 0, struct.pack("<I", 1) + b"\xE1\x00")), ACK)
        self.pd.presentation_id = 2
        self.pd.submit()
        self.assertEqual(self.exchange(b"\x60"), CARD_REMOVED)
        self.assertEqual(self.pd.submissions, 0)
