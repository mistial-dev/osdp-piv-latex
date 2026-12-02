"""Check PIV Auto status identity against an already validated role certificate."""

from uuid import UUID

from cryptography import x509

from piv_auto_apdu import read_tlv


PIV_FASCN_OID = x509.ObjectIdentifier("2.16.840.1.101.3.6.6")


def require_piv_identity(
    certificate: x509.Certificate, reported_fascn: bytes, reported_uuid: bytes, *,
    issuer_bound_uuid: bytes | None = None, allow_legacy_fascn: bool = False,
) -> str:
    """Return the bound identifier type. Issuer evidence is verified by the caller."""
    if len(reported_fascn) != 25 or len(reported_uuid) != 16 or not any(reported_uuid):
        raise ValueError("invalid PIV identity in Auto status")
    try:
        san = certificate.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
    except x509.ExtensionNotFound as exc:
        raise ValueError("PIV role certificate has no identity SAN") from exc
    fascns = [name.value for name in san.get_values_for_type(x509.OtherName)
              if name.type_id == PIV_FASCN_OID]
    if fascns:
        if len(fascns) != 1:
            raise ValueError("PIV role certificate must identify at most one FASC-N")
        try:
            tag, value, _, end = read_tlv(fascns[0])
        except (IndexError, ValueError) as exc:
            raise ValueError("invalid certified pivFASC-N") from exc
        if tag != b"\x04" or end != len(fascns[0]) or len(value) != 25 or value != reported_fascn:
            raise ValueError("reported FASC-N differs from certified pivFASC-N")

    uuids = []
    for uri in san.get_values_for_type(x509.UniformResourceIdentifier):
        if uri.lower().startswith("urn:uuid:"):
            try:
                uuid = UUID(uri[9:])
            except ValueError as exc:
                raise ValueError("invalid certificate UUID URI") from exc
            if uuid.version not in (1, 4, 5):
                raise ValueError("invalid PIV certificate UUID version")
            uuids.append(uuid.bytes)
    if uuids:
        if reported_uuid not in uuids:
            raise ValueError("reported Card UUID differs from certified UUID")
        if (len(uuids) != 1 or issuer_bound_uuid is not None) and issuer_bound_uuid != reported_uuid:
            raise ValueError("Card UUID needs unambiguous issuer binding")
        return "card_uuid"
    if issuer_bound_uuid is not None:
        if issuer_bound_uuid != reported_uuid:
            raise ValueError("reported Card UUID differs from issuer-bound UUID")
        return "card_uuid"
    if allow_legacy_fascn and fascns and any(reported_fascn):
        return "pivfascn"
    raise ValueError("PIV role certificate has no bound Card UUID")
