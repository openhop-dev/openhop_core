"""MeshCore room servers answer GET_STATUS with a 52-byte ServerStats."""

import struct

from openhop_core.node.handlers.protocol_response import ProtocolResponseHandler
from openhop_core.protocol.constants import CONTACT_TYPE_REPEATER, CONTACT_TYPE_ROOM_SERVER

COMMON = (4100, 2, -110, -80, 10, 11, 12, 13, 14, 15, 16, 17, 0, -24, 3, 4)


def _handler():
    return ProtocolResponseHandler.__new__(ProtocolResponseHandler)


def _bare(h):
    h._log = lambda *_: None
    return h


def test_room_status_reads_posted_counts():
    data = b"\x01\x02\x03\x04" + struct.pack("<HHhhIIIIIIIIHhHHHH", *COMMON, 7, 9) + bytes(8)
    ok, text, parsed = _bare(_handler())._parse_protocol_response(
        data, peer_type=CONTACT_TYPE_ROOM_SERVER
    )
    assert ok and parsed["type"] == "stats"
    assert parsed["n_posted"] == 7 and parsed["n_post_push"] == 9
    assert "n_recv_errors" not in parsed and "total_rx_air_time_secs" not in parsed
    assert "Posts: 7/Push: 9" in text
    assert len(parsed["raw_bytes"]) == 52


def test_repeater_status_layout_is_unchanged():
    data = b"\x01\x02\x03\x04" + struct.pack("<HHhhIIIIIIIIHhHHII", *COMMON, 99, 5) + bytes(4)
    ok, _, parsed = _bare(_handler())._parse_protocol_response(
        data, peer_type=CONTACT_TYPE_REPEATER
    )
    assert ok
    assert parsed["total_rx_air_time_secs"] == 99 and parsed["n_recv_errors"] == 5
    assert "n_posted" not in parsed
    assert len(parsed["raw_bytes"]) == 56


def test_unknown_peer_defaults_to_repeater_layout():
    data = b"\x01\x02\x03\x04" + struct.pack("<HHhhIIIIIIIIHhHHII", *COMMON, 99, 5)
    ok, _, parsed = _bare(_handler())._parse_protocol_response(data)
    assert ok and parsed["n_recv_errors"] == 5


def test_status_from_a_24_volt_node_is_kept():
    """[fails pre-fix] A 24 V pack reports about 25,200 mV in its uint16 field."""
    data = (
        b"\x01\x02\x03\x04"
        + struct.pack("<HHhhIIIIIIIIHhHHHH", 25200, *COMMON[1:], 7, 9)
        + bytes(8)
    )
    ok, _, parsed = _bare(_handler())._parse_protocol_response(
        data, peer_type=CONTACT_TYPE_ROOM_SERVER
    )
    assert ok and parsed["type"] == "stats"
    assert parsed["batt_milli_volts"] == 25200
