"""Revision negotiation, enablement and independent addressed link state."""

import unittest

from crauth_examples import Peripheral as CrauthPeripheral, multipart
from piv_link_security import Channel
from piv_profile import (ACK, DISABLE, ENABLE_REVISION_1, ENHANCED_CAP, NAK_LENGTH,
                         NAK_PROTECTION, NAK_RECORD, NAK_UNSUPPORTED, STANDARD_CAP,
                         ProfileCapabilities, ProfilePeripheral, receive_limit_request)

BASE_REPLY = bytes.fromhex("46 0A8000 0B0010 0C0100 0D0001 0E0100 0F0100")
ENHANCED_REPLY = bytes.fromhex("46 0A8000 0B0010 0C0500 0D0301 0E8100 0F0300 110101")
ENHANCED_A5 = bytes.fromhex("FF119E0001")
BASE_A5 = bytes.fromhex("119E0001")
STOCK_EVENT = bytes.fromhex("49 01")


def base_command(payload):
    if payload == b"\x60":
        return STOCK_EVENT
    if payload[:1] in (b"\xa3", b"\xa5"):
        return NAK_LENGTH
    return NAK_UNSUPPORTED


class ProfileTests(unittest.TestCase):
    def test_capability_records(self):
        caps = ProfileCapabilities.decode(ENHANCED_REPLY)
        self.assertEqual((caps.features, caps.profile_flags, caps.pd_receive, caps.combined_receive),
                         (5, 1, 128, 4096))
        for invalid in (BASE_REPLY, ENHANCED_REPLY[:-1], ENHANCED_REPLY + bytes.fromhex("0C0400"),
                        ENHANCED_REPLY[:-2] + b"\x02\x01",
                        ENHANCED_REPLY[:-1] + b"\x00",
                        ENHANCED_REPLY[:-1] + b"\x20",
                        (ENHANCED_REPLY[:-1] + b"\x02").replace(bytes.fromhex("0C0500"),
                                                                      bytes.fromhex("0C0D00")),
                        ENHANCED_REPLY.replace(bytes.fromhex("0C0500"), bytes.fromhex("0C1500")),
                        ENHANCED_REPLY.replace(bytes.fromhex("0D0301"), bytes.fromhex("0D0B01"))):
            with self.subTest(invalid=invalid.hex()):
                with self.assertRaises(ValueError):
                    ProfileCapabilities.decode(invalid)

    def test_enabling_requires_protected_discovery_then_limits(self):
        pd = ProfilePeripheral(1, BASE_REPLY, base_command,
                               enhanced_capabilities=ENHANCED_REPLY, enhanced_command=base_command)
        channel = Channel("one", "2.2", True)
        self.assertEqual(pd.command(ENHANCED_CAP, channel, False), NAK_PROTECTION)
        self.assertEqual(pd.command(ENABLE_REVISION_1, channel, True), NAK_RECORD)
        self.assertEqual(pd.command(ENHANCED_CAP, channel, True), ENHANCED_REPLY)
        self.assertFalse(pd.enabled)
        self.assertEqual(pd.command(ENABLE_REVISION_1, channel, True), NAK_RECORD)
        self.assertEqual(pd.command(receive_limit_request(128), channel, True), ACK)
        self.assertEqual(pd.command(ENABLE_REVISION_1[:-1], channel, True), NAK_LENGTH)
        self.assertEqual(pd.command(ENABLE_REVISION_1[:-1] + b"\x02", channel, True), NAK_RECORD)
        self.assertEqual(pd.command(ENABLE_REVISION_1, channel, True), ACK)
        self.assertTrue(pd.enabled)
        invalid_form = DISABLE[:7] + b"\x81" + DISABLE[8:]
        self.assertEqual(pd.command(invalid_form, channel, True), NAK_RECORD)
        self.assertTrue(pd.enabled)
        self.assertEqual(pd.command(STANDARD_CAP, channel, True), BASE_REPLY)
        self.assertEqual(pd.command(DISABLE, channel, True), ACK)
        self.assertFalse(pd.enabled)

    def test_mixed_bus_lost_enable_reply_and_same_address_reset(self):
        new_crauth = CrauthPeripheral(ENHANCED_A5, b"\x7c\x00")
        old_crauth = CrauthPeripheral(ENHANCED_A5, b"\x7c\x00", legacy_expected=BASE_A5,
                                     enhanced_enabled=False)

        def legacy(payload):
            if payload[:1] == b"\xa5" or (payload == b"\x60" and old_crauth.ready):
                return old_crauth.command(payload)
            return base_command(payload)

        def enhanced(payload):
            reply = new_crauth.command(payload)
            pd.pending = new_crauth.total is not None
            return reply

        pd = ProfilePeripheral(1, BASE_REPLY, legacy, enhanced_capabilities=ENHANCED_REPLY,
                               enhanced_command=enhanced, reset_enhanced=new_crauth.reset_transaction)
        stock = ProfilePeripheral(2, BASE_REPLY, base_command)
        pd_channel = Channel("one", "2.2", True)
        stock_channel = Channel("two", "2.2", True)
        self.assertIsNone(pd.exchange(0x7F, 1, ENHANCED_CAP, pd_channel, protected=True))
        self.assertIsNone(stock.exchange(1, 1, ENHANCED_CAP, stock_channel, protected=True))
        self.assertEqual(pd.exchange(1, 1, STANDARD_CAP, pd_channel, protected=True), BASE_REPLY)
        self.assertEqual(stock.exchange(2, 1, ENHANCED_CAP, stock_channel, protected=True),
                         NAK_UNSUPPORTED)
        self.assertEqual(pd.exchange(1, 2, ENHANCED_CAP, pd_channel, protected=True),
                         ENHANCED_REPLY)
        self.assertEqual(pd.exchange(1, 3, receive_limit_request(128), pd_channel, protected=True),
                         ACK)
        # The controller loses this reply and services the second PD before retrying.
        self.assertEqual(pd.exchange(1, 1, ENABLE_REVISION_1, pd_channel, protected=True), ACK)
        self.assertEqual(stock.exchange(2, 2, b"\x60", stock_channel, protected=True), STOCK_EVENT)
        self.assertEqual(pd.exchange(1, 1, ENABLE_REVISION_1, pd_channel, protected=True), ACK)
        self.assertFalse(stock.enabled)
        self.assertEqual(pd.exchange(1, 2, multipart(0xA5, ENHANCED_A5, 0, 5),
                                     pd_channel, protected=True), ACK)
        self.assertEqual(pd.exchange(1, 3, DISABLE, pd_channel, protected=True), NAK_RECORD)
        self.assertEqual(stock.exchange(2, 3, b"\x60", stock_channel, protected=True), STOCK_EVENT)
        response = pd.exchange(1, 1, b"\x60", pd_channel, protected=True)
        self.assertEqual(response, multipart(0x82, b"\x7c\x00", 0, 2))
        self.assertEqual(new_crauth.credential_calls, 1)

        self.assertEqual(pd.exchange(1, 2, multipart(0xA5, ENHANCED_A5, 0, 5),
                                     pd_channel, protected=True), ACK)
        self.assertTrue(new_crauth.ready)
        self.assertEqual(pd.exchange(1, 0, b"\x60", Channel(), protected=False), STOCK_EVENT)
        self.assertFalse(new_crauth.ready)
        self.assertFalse(pd.enabled)
        self.assertIsNone(pd.acu_receive)
        replacement = Channel("new session", "2.2", True)
        self.assertEqual(pd.exchange(1, 1, ENABLE_REVISION_1, replacement, protected=True),
                         NAK_RECORD)
        self.assertEqual(pd.exchange(1, 2, multipart(0xA5, BASE_A5, 0, 4), replacement,
                                     protected=True), ACK)
        self.assertEqual(pd.exchange(1, 3, b"\x60", replacement, protected=True), response)
        self.assertEqual(stock.exchange(2, 1, b"\x60", stock_channel, protected=True), STOCK_EVENT)
        self.assertEqual(stock.session, stock_channel.session)

    def test_one_ordinary_event_before_a_multipart_completion(self):
        proof = bytes(range(41))
        pd = CrauthPeripheral(ENHANCED_A5, proof)
        first_event, second_event = (bytes.fromhex("4901"), bytes.fromhex("4902"))
        pd.base_events.extend((first_event, second_event))

        self.assertEqual(pd.command(multipart(0xA5, ENHANCED_A5, 0, 5)), ACK)
        self.assertEqual(pd.command(b"\x60"), first_event)
        self.assertEqual(pd.command(b"\x60"), multipart(0x82, proof, 0, 40))
        self.assertEqual(pd.command(b"\x60"), multipart(0x82, proof, 40, 1))
        self.assertEqual(pd.command(b"\x60"), second_event)

    def test_configuration_continuation_with_80_is_not_profile_control(self):
        pd = ProfilePeripheral(1, BASE_REPLY, base_command,
                               enhanced_capabilities=ENHANCED_REPLY, enhanced_command=lambda _: ACK)
        channel = Channel("one", "2.2", True)
        pd.command(ENHANCED_CAP, channel, True)
        pd.command(receive_limit_request(128), channel, True)
        self.assertEqual(pd.command(ENABLE_REVISION_1, channel, True), ACK)
        self.assertEqual(pd.command(bytes.fromhex("AE08000400040080010203"), channel, True), ACK)
        self.assertTrue(pd.enabled)
