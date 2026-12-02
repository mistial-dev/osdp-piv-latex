"""Synthetic PIVSELECT payload/context cases, with no credential or hardware I/O."""
from pathlib import Path
import unittest

from pivselect_examples import PIV_AID, TWIC_PREFIX, Peripheral, Request, SelectionError
from piv_auto_apdu import encode_tlv

ROOT = Path(__file__).resolve().parents[2]


def payload(model, aid, presentation_id=1):
    return b"\xB0" + presentation_id.to_bytes(4, "little") + bytes([0, model, len(aid)]) + aid


class PivSelectTests(unittest.TestCase):
    def test_printed_examples_match_layout(self):
        source = (ROOT / "sections/04-new-commands.tex").read_text()
        for model, aid, literal in (
            (1, PIV_AID, "B0 01 00 00 00 00 01 0B A0 00 00 03 08 00 00 10 00 01 00"),
            (2, TWIC_PREFIX, "B0 01 00 00 00 00 02 09 A0 00 00 03 67 20 00 00 01"),
        ):
            self.assertEqual(payload(model, aid), bytes.fromhex(literal))
            self.assertEqual(Request.decode(bytes.fromhex(literal)), Request(model, aid, 1))
            self.assertIn(r"\texttt{" + literal + "}", source)

    def test_packet_table_has_model_before_aid_length(self):
        source = (ROOT / "tables/osdp-pivselect.tex").read_text()
        self.assertLess(source.index("{Selection Flags}"), source.index("{Data Model}"))
        self.assertLess(source.index("{Data Model}"), source.index("{AID Length}"))

    def test_all_public_models_and_size_boundaries(self):
        for model in (1, 2, 3):
            for size in (5, 16):
                aid = bytes(range(size))
                packet = payload(model, aid)
                self.assertEqual(len(packet), 8 + size)
                self.assertEqual(Request.decode(packet), Request(model, aid, 1))

    def test_bad_requests_do_not_touch_credential_or_context(self):
        good = payload(1, PIV_AID)
        invalid = [b"", good[:-1], good + b"\x00",
                   bytes([*good[:5], 1]) + good[6:],
                   bytes([0xB0, 0, len(PIV_AID)]) + PIV_AID, payload(1, PIV_AID, 0)]
        invalid += [payload(model, PIV_AID) for model in (0, 4, 0x7F, 0x80, 0xFF)]
        invalid += [payload(1, bytes(size)) for size in (0, 4, 17)]
        for packet in invalid:
            with self.subTest(packet=packet.hex()):
                pd = Peripheral()
                pd.model, pd.aid = 2, TWIC_PREFIX
                pd.security["pin_verified"] = True
                with self.assertRaises(SelectionError) as caught:
                    pd.select(packet, lambda aid: self.fail("credential SELECT was issued"))
                self.assertEqual(caught.exception.code, 0x0005)
                self.assertEqual(pd.credential_calls, 0)
                self.assertEqual((pd.model, pd.aid), (2, TWIC_PREFIX))
                self.assertEqual(pd.security, {"pin_verified": True})

    def test_private_models_require_explicit_support(self):
        packet = payload(0x80, PIV_AID)
        self.assertEqual(Request.decode(packet, (0x80,)), Request(0x80, PIV_AID, 1))

    def test_success_needs_no_profile_and_retains_mode_settings(self):
        pd = Peripheral()
        pd.interface, pd.mode_flags = "contactless", 2
        for suffix in ("0101", "0103"):
            actual = TWIC_PREFIX + bytes.fromhex(suffix)
            reply = pd.select(payload(2, TWIC_PREFIX), lambda aid: actual)
            self.assertEqual(reply[:7], bytes.fromhex("85010100000002"))
            self.assertEqual(reply[27:], bytes([len(actual)]) + actual)
            self.assertEqual((pd.model, pd.aid), (2, actual))
            self.assertEqual((pd.interface, pd.mode_flags), ("contactless", 2))

    def test_success_without_fci_uses_requested_aid(self):
        pd = Peripheral()
        pd.select(payload(2, TWIC_PREFIX), lambda aid: None)
        self.assertEqual((pd.model, pd.aid), (2, TWIC_PREFIX))

    def test_credential_failure_preserves_previous_context(self):
        pd = Peripheral()
        pd.model, pd.aid = 1, PIV_AID
        pd.security.update(sm=True, pin_verified=True)
        def reject(aid):
            raise SelectionError("AID absent", 0x1024)
        with self.assertRaises(SelectionError) as caught:
            pd.select(payload(2, TWIC_PREFIX), reject)
        self.assertEqual(caught.exception.code, 0x1024)
        self.assertEqual((pd.model, pd.aid), (1, PIV_AID))
        self.assertEqual(pd.security, {"sm": True, "pin_verified": True})

    def test_same_context_preserves_security_changes_clear_it(self):
        pd = Peripheral()
        pd.model, pd.aid = 1, PIV_AID
        pd.security.update(sm=True, pin_verified=True)
        pd.select(payload(1, PIV_AID), lambda aid: PIV_AID)
        self.assertEqual(pd.security, {"sm": True, "pin_verified": True})
        pd.select(payload(3, PIV_AID), lambda aid: PIV_AID)
        self.assertEqual(pd.security, {})
        pd.security["pin_verified"] = True
        pd.select(payload(2, TWIC_PREFIX), lambda aid: TWIC_PREFIX + b"\x01\x03")
        self.assertEqual(pd.security, {})

    def test_first_piv_selection_keeps_precollected_pin(self):
        pd = Peripheral()
        pd.security["cached_pin"] = "synthetic test PIN"
        pd.select(payload(1, PIV_AID), lambda aid: PIV_AID)
        self.assertEqual(pd.security, {"cached_pin": "synthetic test PIN"})

    def test_select_apdu_continuation_ignores_nested_rid_on_native_twic(self):
        aid = TWIC_PREFIX + b"\x01\x03"
        fci = encode_tlv(0x61, encode_tlv(0x79, encode_tlv(0x4F, TWIC_PREFIX[:5]))
                         + encode_tlv(0x4F, aid))
        fci += encode_tlv(b"\x7f\x66", b"\x02\x01\xff")
        calls = []
        replies = iter((fci[:2] + b"\x61\x00", fci[2:] + b"\x90\x00"))

        def exchange(command):
            calls.append(command)
            return next(replies)

        pd = Peripheral()
        self.assertEqual(pd.accept(payload(2, TWIC_PREFIX)), b"\x40")
        self.assertEqual(calls, [])
        self.assertEqual(pd.poll(), b"\x40")
        pd.complete(exchange)
        self.assertEqual(pd.poll()[27:], bytes([len(aid)]) + aid)
        self.assertEqual(pd.poll(), b"\x40")
        self.assertEqual((pd.model, pd.aid), (2, aid))
        self.assertEqual(calls, [bytes.fromhex("00A4040009A0000003672000000100"),
                                 bytes.fromhex("00C0000000")])

    def test_select_rejection_preserves_state_and_status(self):
        for status, response in ((b"\x6a\x82", b"\x8a\x24\x10\x6a\x82"),
                                 (b"\x6c\x0d", b"\x8a\x23\x10\x6c\x0d")):
            pd = Peripheral()
            pd.model, pd.aid = 1, PIV_AID
            pd.security["pin_verified"] = True
            calls = []

            def reject(command):
                calls.append(command)
                return status

            self.assertEqual(pd.select_via_apdu(payload(2, TWIC_PREFIX), reject), response)
            self.assertEqual((pd.model, pd.aid), (1, PIV_AID))
            self.assertEqual(pd.security, {"pin_verified": True})
            self.assertEqual(len(calls), 1)

    def test_invalid_or_incomplete_fci_clears_indeterminate_card_context(self):
        aid = encode_tlv(0x4F, PIV_AID)
        for replies in ((encode_tlv(0x61, aid + aid) + b"\x90\x00",),
                        (b"\x61\x20\x4f\x90\x00",),
                        (b"\x61\x07", b"\x61\x07")):
            pd = Peripheral()
            pd.model, pd.aid = 1, PIV_AID
            pd.security["pin_verified"] = True
            remaining = iter(replies)
            self.assertEqual(pd.select_via_apdu(payload(2, TWIC_PREFIX),
                                              lambda command: next(remaining)),
                             b"\x8a\x28\x10")
            self.assertEqual((pd.model, pd.aid, pd.security), (None, b"", {}))


    def test_presentation_changes_cannot_select_a_replacement(self):
        pd = Peripheral()
        self.assertEqual(pd.accept(payload(1, PIV_AID)), b"\x40")
        pd.presentation_id = 2
        pd.complete(lambda command: self.fail("SELECT issued to replacement"))
        self.assertEqual(pd.poll(), bytes.fromhex("8A2610"))
        self.assertEqual(pd.credential_calls, 0)

    def test_removal_before_poll_suppresses_selection_success(self):
        pd = Peripheral()
        self.assertEqual(pd.accept(payload(1, PIV_AID)), b"\x40")
        pd.complete(lambda command: b"\x90\x00")
        pd.presentation_id = 0
        self.assertEqual(pd.poll(), bytes.fromhex("8A2610"))
        self.assertEqual(pd.poll(), b"\x40")


    def test_selection_snapshot_preserves_existing_sm_identifiers(self):
        pd = Peripheral()
        pd.model, pd.aid = 1, PIV_AID
        cvc_iin, anchor_iin = b"CVC IIN!", b"ANCHOR!!"
        pd.security.update(sm=True, anchor_id=2, cvc_iin=cvc_iin,
                           anchor_iin=anchor_iin, pin_policy=b"\x48\x00")
        self.assertEqual(pd.accept(payload(1, PIV_AID)), b"\x40")
        pd.complete(lambda command: b"\x90\x00")
        reply = pd.poll()
        self.assertEqual(reply[7:9], bytes([2, 2]))
        self.assertEqual(reply[9:27], cvc_iin + anchor_iin + b"\x48\x00")

    def test_selection_continuation_requires_original_presentation(self):
        pd = Peripheral()
        commands = []

        def exchange(command):
            commands.append(command)
            pd.presentation_id = 2
            return b"\x61\x00"

        self.assertEqual(pd.accept(payload(1, PIV_AID)), b"\x40")
        pd.complete(exchange)
        self.assertEqual(pd.poll(), bytes.fromhex("8A2610"))
        self.assertIsNone(pd.model)
        self.assertEqual(len(commands), 1)
