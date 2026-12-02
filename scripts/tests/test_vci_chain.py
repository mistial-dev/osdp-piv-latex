import unittest
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric import ec

from piv_auto_apdu import encode_tlv
from validate_vci_chain import children, parse_anchor, parse_cvc, read_tlv, verify_signature
from vci_anchor_store import DeferredAnchorUpdate, TrustAnchorStore


FIXTURES = Path(__file__).resolve().parents[2] / "test-vectors/vci-trust-anchors"


def fixture(name, filename):
    return (FIXTURES / name / filename).read_bytes()


def encoded_children(record):
    return [encoded for _, _, _, encoded in children(read_tlv(record)[2])]


class CvcProfileTests(unittest.TestCase):
    def setUp(self):
        self.secure = fixture("card-4-direct", "secure-messaging-cvc-7f21.bin")
        self.intermediate = fixture("card-16-intermediate", "intermediate-cvc-7f21.bin")

    def test_required_roles(self):
        self.assertEqual(parse_cvc(self.secure, "SM")["role"], b"\x00")
        self.assertEqual(parse_cvc(self.intermediate, "intermediate", intermediate=True)["role"], b"\x12")
        for record, intermediate in ((self.secure, True), (self.intermediate, False)):
            with self.assertRaisesRegex(ValueError, "subject length or role"):
                parse_cvc(record, "wrong role", intermediate=intermediate)

    def test_duplicate_and_out_of_order_fields(self):
        fields = encoded_children(self.secure)
        duplicate = fields[:2] + [fields[1]] + fields[2:]
        reordered = [fields[1], fields[0], *fields[2:]]
        for bad in (duplicate, reordered):
            with self.assertRaisesRegex(ValueError, "field order or count"):
                parse_cvc(encode_tlv(b"\x7f\x21", b"".join(bad)), "malformed")

    def test_rejects_wrong_signature_suite_at_both_ends(self):
        wrong_oid = self.secure.replace(bytes.fromhex("2A8648CE3D040302"),
                                        bytes.fromhex("2A8648CE3D040303"))
        self.assertNotEqual(wrong_oid, self.secure)
        with self.assertRaisesRegex(ValueError, "algorithm does not match"):
            parse_cvc(wrong_oid, "wrong hash")
        cvc = parse_cvc(self.secure, "SM")
        wrong_curve = ec.generate_private_key(ec.SECP384R1()).public_key()
        ok, reason = verify_signature(wrong_curve, cvc["signature_algorithm_oid"],
                                      cvc["signature"], cvc["tbs"])
        self.assertFalse(ok)
        self.assertIn("P-256 issuer", reason)

    def test_intermediate_rsa_requires_null_parameters(self):
        fields = encoded_children(self.intermediate)
        (signature_sequence,) = encoded_children(fields[-1])
        alg, signature = encoded_children(signature_sequence)
        # DigitalSignature wraps its AlgorithmIdentifier and BIT STRING in a SEQUENCE.
        alg = encode_tlv(0x30, encoded_children(alg)[0])
        fields[-1] = encode_tlv(b"\x5f\x37", encode_tlv(0x30, alg + signature))
        with self.assertRaisesRegex(ValueError, "must be NULL"):
            parse_cvc(encode_tlv(b"\x7f\x21", b"".join(fields)), "RSA", intermediate=True)

    def test_intermediate_subject_identifier_matches_public_key_tlv(self):
        fields = encoded_children(self.intermediate)
        fields[2] = encode_tlv(b"\x5f\x20", bytes(8))
        with self.assertRaisesRegex(ValueError, "subject identifier does not match"):
            parse_cvc(encode_tlv(b"\x7f\x21", b"".join(fields)), "wrong subject", intermediate=True)


def anchor_payload(record_id, iin, record=b""):
    return bytes([0 if record else 1, record_id]) + iin + len(record).to_bytes(2, "little") + record


class TrustAnchorStoreTests(unittest.TestCase):
    def setUp(self):
        self.small = fixture("card-4-direct", "vci-trust-anchor-record.bin")
        self.large = fixture("card-16-intermediate", "vci-trust-anchor-record.bin")
        self.small_iin = parse_anchor(self.small)["iin"]
        self.large_iin = parse_anchor(self.large)["iin"]

    def test_replace_and_delete_invalidate_the_matching_session(self):
        store = TrustAnchorStore(len(self.large))
        self.assertFalse(store.apply(anchor_payload(2, self.small_iin, self.small)))
        self.assertTrue(store.apply(anchor_payload(2, self.large_iin, self.large), active_anchor_id=2))
        self.assertIsNone(store.anchor_id(self.small_iin))
        self.assertEqual(store.anchor_id(self.large_iin), 2)
        self.assertEqual(store.available_bytes, 0)
        self.assertTrue(store.apply(anchor_payload(2, self.large_iin), active_anchor_id=2))
        self.assertEqual(store.available_bytes, len(self.large))

    def test_duplicate_iin_and_failed_replacement_leave_inventory_unchanged(self):
        store = TrustAnchorStore(2 * len(self.small))
        load = anchor_payload(1, self.small_iin, self.small)
        store.apply(load)
        before = store.snapshot_payload()
        with self.assertRaisesRegex(ValueError, "another ID"):
            store.apply(anchor_payload(2, self.small_iin, self.small))
        with self.assertRaisesRegex(MemoryError, "storage"):
            store.apply(anchor_payload(1, self.large_iin, self.large), active_anchor_id=1)
        with self.assertRaisesRegex(ValueError, "supplied IIN"):
            store.apply(anchor_payload(1, self.large_iin))
        self.assertEqual(store.snapshot_payload(), before)

    def test_snapshot_order_and_saturated_storage(self):
        store = TrustAnchorStore(1 << 17)
        self.assertEqual(store.snapshot_payload(), b"\x00\xff\xff")
        store.apply(anchor_payload(2, self.large_iin, self.large))
        store.apply(anchor_payload(1, self.small_iin, self.small), active_anchor_id=2)
        snapshot = store.snapshot_payload()
        self.assertEqual(len(snapshot), 3 + 2 * 12)
        self.assertEqual(snapshot[:4], b"\x02\xff\xff\x01")
        self.assertEqual(snapshot[15], 2)


    def test_deferred_update_distinguishes_ack_commit_and_inventory(self):
        store = TrustAnchorStore(len(self.small))
        update = DeferredAnchorUpdate(store, fragment_size=8)
        data = anchor_payload(1, self.small_iin, self.small)
        self.assertEqual(update.accept(data), b"\x40")
        self.assertEqual(update.poll(), b"\x40")
        self.assertIsNone(store.anchor_id(self.small_iin))
        update.commit()
        self.assertEqual(store.anchor_id(self.small_iin), 1)
        snapshot = store.snapshot_payload()
        first, last = update.poll(), update.poll()
        self.assertEqual(first[:7], bytes.fromhex("880F0000000800"))
        self.assertEqual(last[:7], bytes.fromhex("880F0008000700"))
        self.assertEqual(first[7:] + last[7:], snapshot)
        self.assertEqual(update.poll(), b"\x40")

    def test_anchor_abort_never_undoes_a_committed_update(self):
        store = TrustAnchorStore(len(self.small))
        update = DeferredAnchorUpdate(store, fragment_size=8)
        data = anchor_payload(1, self.small_iin, self.small)
        update.accept(data)
        self.assertEqual(update.abort(), b"\x40")
        self.assertIsNone(store.anchor_id(self.small_iin))
        update.accept(data)
        update.commit()
        self.assertEqual(update.abort(), b"\x40")
        self.assertEqual(update.poll(), b"\x40")
        self.assertEqual(store.anchor_id(self.small_iin), 1)
        update.accept(data)
        self.assertFalse(update.commit(active_anchor_id=1))

    def test_check_inventory_capacity_before_anchor_commit(self):
        store = TrustAnchorStore(len(self.small))
        update = DeferredAnchorUpdate(store, fragment_size=8, max_inventory=14)
        update.accept(anchor_payload(1, self.small_iin, self.small))
        update.commit()
        self.assertEqual(update.poll(), bytes.fromhex("8A2110"))
        self.assertIsNone(store.anchor_id(self.small_iin))
