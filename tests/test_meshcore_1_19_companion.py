"""MeshCore 1.19 companion parity: contact names, empty-slot keys, flood-ACK retry."""

import asyncio
import struct
from unittest.mock import AsyncMock, MagicMock, Mock

import pytest

from openhop_core.companion import CompanionBridge
from openhop_core.companion.constants import ERR_CODE_ILLEGAL_ARG, RESP_CODE_OK
from openhop_core.companion.contact_store import ContactStore
from openhop_core.companion.frame_server import CompanionFrameServer
from openhop_core.companion.models import Contact
from openhop_core.protocol import LocalIdentity, Packet
from openhop_core.protocol.constants import (
    MAX_PATH_SIZE,
    PAYLOAD_TYPE_ACK,
    ROUTE_TYPE_DIRECT,
    ROUTE_TYPE_FLOOD,
)


def _contact_frame(pubkey: bytes, name: bytes) -> bytes:
    return (
        pubkey
        + bytes([1, 0, 0])
        + b"\x00" * MAX_PATH_SIZE
        + name
        + struct.pack("<IiiI", 0, 0, 0, 0)
    )


def _server():
    bridge = Mock()
    bridge.add_update_contact = Mock(return_value=True)
    server = CompanionFrameServer(bridge, "hash", port=0)
    server._save_contacts = AsyncMock()
    frames = []
    server._write_frame = frames.append
    return server, bridge, frames


@pytest.mark.asyncio
async def test_contact_name_from_app_is_cut_to_31_bytes():
    """MyMesh::updateContactFromFrame forces name[31] = 0."""
    server, bridge, frames = _server()

    await server._cmd_add_update_contact(_contact_frame(bytes(range(1, 33)), b"N" * 32))

    contact = bridge.add_update_contact.call_args.args[0]
    assert contact.name == "N" * 31
    assert frames == [bytes([RESP_CODE_OK])]


@pytest.mark.asyncio
async def test_all_zero_contact_key_is_refused():
    server, bridge, frames = _server()

    await server._cmd_add_update_contact(_contact_frame(bytes(32), b"ghost".ljust(32, b"\x00")))

    bridge.add_update_contact.assert_not_called()
    assert frames == [bytes([0x01, ERR_CODE_ILLEGAL_ARG])]


def test_contact_store_refuses_and_drops_empty_slot_keys():
    store = ContactStore(max_contacts=5)
    assert store.add(Contact(public_key=bytes(32), name="ghost")) is False
    assert store.add_or_overwrite(Contact(public_key=bytes(32), name="ghost")) == (False, None)

    store.load_from([Contact(public_key=bytes(32), name="ghost"), Contact(bytes([7] * 32), "ok")])
    assert [c.name for c in store.get_all()] == ["ok"]

    store.load_from_dicts([{"public_key": "00" * 32, "name": "ghost"}])
    assert store.get_count() == 0


def _ack_packet(route_type: int, crc: int) -> Packet:
    pkt = Packet()
    pkt.header = route_type | (PAYLOAD_TYPE_ACK << 2)
    pkt.path_len = 0
    pkt.path = bytearray()
    pkt.payload = bytearray(crc.to_bytes(4, "little"))
    pkt.payload_len = 4
    return pkt


def _bridge_with_teacher():
    bridge = CompanionBridge(LocalIdentity(), AsyncMock())
    teacher = MagicMock()
    teacher.maybe_teach_from_flood_reply = AsyncMock(return_value=True)
    handler = MagicMock()
    handler.return_path_teacher = teacher
    bridge._get_protocol_response_handler = lambda: handler
    return bridge, teacher


@pytest.mark.asyncio
async def test_flood_ack_for_our_message_retries_the_return_path():
    """BaseChatMesh::onAckRecv -> handleReturnPathRetry for a flood ACK."""
    bridge, teacher = _bridge_with_teacher()
    recipient = bytes([0x42] * 32)
    bridge._track_pending_ack(0xA1B2C3D4, recipient_key=recipient)
    pkt = _ack_packet(ROUTE_TYPE_FLOOD, 0xA1B2C3D4)

    assert await bridge._try_confirm_send(0xA1B2C3D4, packet=pkt) is True
    await asyncio.sleep(0)

    teacher.maybe_teach_from_flood_reply.assert_awaited_once_with(
        pkt, recipient, 0x42, reason="flood ACK"
    )


@pytest.mark.asyncio
@pytest.mark.parametrize("with_key", [True, False])
async def test_direct_ack_or_unknown_recipient_does_not_retry(with_key):
    bridge, teacher = _bridge_with_teacher()
    bridge._track_pending_ack(7, recipient_key=bytes([1] * 32) if with_key else None)
    route = ROUTE_TYPE_DIRECT if with_key else ROUTE_TYPE_FLOOD

    assert await bridge._try_confirm_send(7, packet=_ack_packet(route, 7)) is True
    await asyncio.sleep(0)

    teacher.maybe_teach_from_flood_reply.assert_not_awaited()


def test_pending_recipient_is_evicted_with_its_crc():
    from openhop_core.companion.constants import MAX_PENDING_ACK_CRCS

    bridge = CompanionBridge(LocalIdentity(), AsyncMock())
    for crc in range(MAX_PENDING_ACK_CRCS + 1):
        bridge._track_pending_ack(crc, recipient_key=bytes([1] * 32))
    assert 0 not in bridge._pending_ack_recipients
    assert len(bridge._pending_ack_recipients) == MAX_PENDING_ACK_CRCS


@pytest.mark.asyncio
async def test_ack_handler_passes_the_packet_to_a_listener_that_asks():
    from openhop_core.node.handlers.ack import AckHandler

    handler = AckHandler(MagicMock(), None)
    seen = []

    async def listener(crc, packet=None):
        seen.append((crc, packet))
        return True

    handler.set_ack_received_callback(listener)
    pkt = _ack_packet(ROUTE_TYPE_FLOOD, 0x01020304)
    await handler(pkt)

    assert seen == [(0x01020304, pkt)]
    assert pkt.is_marked_do_not_retransmit()
