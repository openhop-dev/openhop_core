"""
Transport Key utilities for mesh packet authentication.

Simple implementation matching the C++ MeshCore transport key functionality:
- Generate 128-bit key from region name (SHA256 of the firmware name bytes)
- Calculate transport codes using HMAC-SHA256
"""

import struct

from .constants import ROUTE_TYPE_TRANSPORT_FLOOD
from .crypto import CryptoUtils


def get_auto_key_for(name: str) -> bytes:
    """
    Generate 128-bit transport key from region name.

    Matches C++ implementation:
    void TransportKeyStore::getAutoKeyFor(uint16_t id, const char* name, TransportKey& dest)

    Args:
        name: Region name (e.g., "#usa" or implicit "usa")

    Returns:
        bytes: 16-byte transport key
    """
    # RegionEntry::name stores up to 30 bytes plus a NUL terminator.
    # RegionMap adds an implicit '#' after storage, so the hash input can
    # be 31 bytes. A cut UTF-8 sequence stays cut.
    stored_name = name.partition("\0")[0].encode("utf-8")[:30]
    if not stored_name:
        raise ValueError("Region name cannot be empty")
    if stored_name.startswith(b"$"):
        raise ValueError("Private regions require an explicit transport key")
    if stored_name.startswith(b"*"):
        raise ValueError("The wildcard region has no transport key")

    hash_input = stored_name if stored_name.startswith(b"#") else b"#" + stored_name
    return CryptoUtils.sha256(hash_input)[:16]


def calc_transport_code(key: bytes, packet) -> int:
    """
    Calculate transport code for a packet.

    Matches C++ implementation:
    uint16_t TransportKey::calcTransportCode(const mesh::Packet* packet) const

    Args:
        key: 16-byte transport key
        packet: Packet with payload_type and payload

    Returns:
        int: 16-bit transport code
    """
    if len(key) != 16:
        raise ValueError(f"Transport key must be 16 bytes, got {len(key)}")
    payload_type = packet.get_payload_type()
    payload_data = packet.get_payload()

    # HMAC input: payload_type (1 byte) + payload
    hmac_data = bytes([payload_type]) + payload_data

    # Calculate HMAC-SHA256
    hmac_digest = CryptoUtils._hmac_sha256(key, hmac_data)

    # Extract first 2 bytes as little-endian uint16 (matches Arduino platform endianness)
    code = struct.unpack("<H", hmac_digest[:2])[0]

    # Reserve codes 0000 and FFFF (matches C++ implementation)
    if code == 0:
        code = 1
    elif code == 0xFFFF:
        code = 0xFFFE

    return code


def scope_packet(pkt, key: bytes) -> None:
    """Attach transport codes for ``key`` and switch FLOOD -> TRANSPORT_FLOOD.

    The single shared scoping primitive: the companion resolver
    (``base_config._apply_flood_scope``), the dispatcher resolver
    (``Dispatcher._apply_flood_scope``) and the reply-scope helper
    (``region_map.apply_reply_scope``) all funnel through this so the wire
    format is computed in exactly one place. The code is (re-)hashed from the
    packet's own payload via :func:`calc_transport_code`, so a reply's code is
    derived from the reply payload, never copied from the request.

    Does not set ``_flood_scope_applied``: the double-scope gate stays the
    responsibility of the calling resolver (which must mark plain-flood
    decisions too).
    """
    pkt.transport_codes[0] = calc_transport_code(key, pkt)
    pkt.transport_codes[1] = 0  # reserved for home region (firmware TODO)
    pkt.header = (pkt.header & ~0x03) | ROUTE_TYPE_TRANSPORT_FLOOD
