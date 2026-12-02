"""Reassembled VCI trust-anchor operations for the proposal's executable model."""

from dataclasses import dataclass
from struct import pack

from validate_vci_chain import parse_anchor


@dataclass(frozen=True)
class AnchorRecord:
    iin: bytes
    raw: bytes


class TrustAnchorStore:
    def __init__(self, capacity: int):
        if capacity < 0:
            raise ValueError("trust-anchor capacity must be nonnegative")
        self.capacity = capacity
        self._records: dict[int, AnchorRecord] = {}

    @property
    def available_bytes(self) -> int:
        return self.capacity - sum(len(record.raw) for record in self._records.values())

    def anchor_id(self, iin: bytes) -> int | None:
        return next((record_id for record_id, record in self._records.items()
                     if record.iin == iin), None)

    def apply(self, data: bytes, *, active_anchor_id: int | None = None,
              max_inventory: int = 3 + 0x80 * 12) -> bool:
        """Apply complete LOADTA data and indicate whether the active SM session ends."""
        if len(data) < 12:
            raise ValueError("incomplete trust-anchor metadata")
        operation, record_id = data[:2]
        if operation not in (0, 1) or not 1 <= record_id <= 0x80:
            raise ValueError("invalid trust-anchor operation or ID")
        iin = data[2:10]
        size = int.from_bytes(data[10:12], "little")
        raw = data[12:]
        if len(raw) != size:
            raise ValueError("invalid trust-anchor length")
        previous = self._records.get(record_id)
        count = len(self._records)
        if operation == 0 and previous is None:
            count += 1
        if operation == 1 and previous is not None:
            count -= 1
        if 3 + count * 12 > max_inventory:
            raise MemoryError("updated inventory exceeds the reply limit")
        if operation == 1:
            if size or previous is None or previous.iin != iin:
                raise ValueError("delete requires an installed anchor with the supplied IIN")
            del self._records[record_id]
        else:
            if parse_anchor(raw)["iin"] != iin:
                raise ValueError("anchor IIN does not match metadata")
            existing_id = self.anchor_id(iin)
            if existing_id is not None and existing_id != record_id:
                raise ValueError("anchor IIN already belongs to another ID")
            available = self.available_bytes + (len(previous.raw) if previous else 0)
            if size > available:
                raise MemoryError("insufficient trust-anchor storage")
            record = AnchorRecord(iin, raw)
            if record == previous:
                return False
            self._records[record_id] = record
        return previous is not None and active_anchor_id == record_id

    def snapshot_payload(self) -> bytes:
        """Freeze inventory data before the transport starts returning fragments."""
        header = bytes([len(self._records)]) + min(self.available_bytes, 0xFFFF).to_bytes(2, "little")
        return header + b"".join(
            bytes([record_id]) + record.iin + len(record.raw).to_bytes(2, "little") + b"\x00"
            for record_id, record in sorted(self._records.items())
        )


class DeferredAnchorUpdate:
    """Model acceptance, commit, and polled inventory for complete LOADTA data."""

    def __init__(self, store, fragment_size, max_inventory=3 + 0x80 * 12):
        if fragment_size < 1:
            raise ValueError("inventory fragment size must be positive")
        self.store = store
        self.fragment_size = fragment_size
        self.max_inventory = max_inventory
        self.request = None
        self.inventory = None
        self.error = None
        self.offset = 0

    def accept(self, data):
        if self.request is not None:
            return b"\x41\x09"
        self.request = bytes(data)
        return b"\x40"

    def commit(self, *, active_anchor_id=None):
        if self.request is None or self.inventory is not None or self.error is not None:
            raise ValueError("no anchor update awaiting commit")
        try:
            invalidate = self.store.apply(
                self.request, active_anchor_id=active_anchor_id, max_inventory=self.max_inventory,
            )
        except ValueError:
            self.error = bytes.fromhex("8A0500")
            return False
        except MemoryError:
            self.error = bytes.fromhex("8A2110")
            return False
        self.inventory = self.store.snapshot_payload()
        return invalidate

    def abort(self):
        self.request = self.inventory = self.error = None
        self.offset = 0
        return b"\x40"

    def poll(self):
        if self.error is not None:
            reply = self.error
            self.abort()
            return reply
        if self.inventory is None:
            return b"\x40"
        total = len(self.inventory)
        data = self.inventory[self.offset:self.offset + self.fragment_size]
        reply = b"\x88" + pack("<HHH", total, self.offset, len(data)) + data
        self.offset += len(data)
        if self.offset == total:
            self.abort()
        return reply
