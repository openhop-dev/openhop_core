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

    order = []
    teacher.maybe_teach_from_flood_reply.side_effect = lambda *a, **k: order.append("teach")
    bridge.on_send_confirmed(lambda *a: order.append("confirmed"))

    assert await bridge._try_confirm_send(0xA1B2C3D4, packet=pkt) is True

    teacher.maybe_teach_from_flood_reply.assert_awaited_once_with(
        pkt, recipient, 0x42, reason="flood ACK"
    )
    assert order == ["teach", "confirmed"]  # queued before subscribers run


@pytest.mark.asyncio
@pytest.mark.parametrize("with_key", [True, False])
async def test_direct_ack_or_unknown_recipient_does_not_retry(with_key):
    bridge, teacher = _bridge_with_teacher()
    bridge._track_pending_ack(7, recipient_key=bytes([1] * 32) if with_key else None)
    route = ROUTE_TYPE_DIRECT if with_key else ROUTE_TYPE_FLOOD

    assert await bridge._try_confirm_send(7, packet=_ack_packet(route, 7)) is True
    await asyncio.sleep(0)

    teacher.maybe_teach_from_flood_reply.assert_not_awaited()


def test_resending_refreshes_pending_ack_time_recipient_and_position(monkeypatch):
    from openhop_core.companion.constants import MAX_PENDING_ACK_CRCS

    bridge = CompanionBridge(LocalIdentity(), AsyncMock())
    clock = Mock(monotonic=Mock(return_value=10.0))
    monkeypatch.setattr("openhop_core.companion.base_send.time", clock)
    for crc in range(MAX_PENDING_ACK_CRCS):
        bridge._track_pending_ack(crc, recipient_key=b"\x01" * 32)

    clock.monotonic.return_value = 20.0
    bridge._track_pending_ack(0, recipient_key=b"\x02" * 32)
    bridge._track_pending_ack(MAX_PENDING_ACK_CRCS)

    assert bridge._pending_acks[0] == (20.0, b"\x02" * 32)
    assert 1 not in bridge._pending_acks
    assert len(bridge._pending_acks) == MAX_PENDING_ACK_CRCS

    bridge._track_pending_ack(0)
    assert bridge._pending_acks[0] == (20.0, None)


def test_bridge_import_private_key_clears_pending_acks():
    bridge = CompanionBridge(LocalIdentity(), AsyncMock())
    bridge._track_pending_ack(42, recipient_key=LocalIdentity().get_public_key())

    assert bridge.import_private_key(bytes(range(32))) is True
    assert not bridge._pending_acks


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


def test_packet_opt_in_needs_an_extra_keyword():
    from openhop_core.util.callbacks import accepts_keyword

    def legacy_ack(packet):  # the CRC argument happens to be named packet
        return packet

    def opted_ack(crc, packet=None):
        return crc

    def legacy_req(client, ts, packet):
        return packet

    def opted_req(client, ts, data, *, packet=None):
        return data

    def wrapper(*args, **kwargs):
        return args

    assert not accepts_keyword(legacy_ack, "packet")
    assert accepts_keyword(opted_ack, "packet")
    assert not accepts_keyword(legacy_req, "packet", positional=3)
    assert accepts_keyword(opted_req, "packet", positional=3)
    assert not accepts_keyword(wrapper, "packet")


@pytest.mark.asyncio
async def test_legacy_ack_listener_named_packet_gets_the_crc_once():
    from openhop_core.node.handlers.ack import AckHandler

    handler = AckHandler(MagicMock(), None)
    seen = []
    handler.set_ack_received_callback(lambda packet: seen.append(packet))
    await handler(_ack_packet(ROUTE_TYPE_FLOOD, 0x0A0B0C0D))
    assert seen == [0x0A0B0C0D]


@pytest.mark.asyncio
async def test_stop_cancels_a_queued_flood_ack_teach():
    from openhop_core.node.handlers.return_path import ReturnPathTeacher

    teacher = ReturnPathTeacher.__new__(ReturnPathTeacher)
    teacher._pending_teaches = set()
    task = asyncio.ensure_future(asyncio.sleep(10))
    teacher._pending_teaches.add(task)

    from openhop_core.node.handlers.protocol_response import ProtocolResponseHandler

    handler = ProtocolResponseHandler.__new__(ProtocolResponseHandler)
    handler._pending_reciprocals = set()
    handler.return_path_teacher = teacher
    handler.cancel_pending_reciprocals()
    await asyncio.sleep(0)
    assert task.cancelled()


@pytest.mark.parametrize(
    "name, field_start",
    [
        ("A" * 30 + "é", b"A" * 30 + b"\x00"),  # é would need bytes 31-32
        ("A" * 29 + "é", b"A" * 29 + "é".encode()),  # fits in 31
        ("A" * 40, b"A" * 31),
    ],
)
def test_contact_name_field_always_ends_in_nul(name, field_start):
    from openhop_core.companion.frame_server.frames import _encode_contact_fields

    contact = Contact(public_key=bytes([5] * 32), name=name)
    field = _encode_contact_fields(contact)[32 + 3 + MAX_PATH_SIZE :][:32]
    assert field[31] == 0
    assert field.startswith(field_start)
    field.split(b"\x00")[0].decode("utf-8")  # whole characters only


@pytest.mark.asyncio
async def test_app_name_with_a_split_character_round_trips_with_a_nul():
    server, bridge, _ = _server()
    raw = b"A" * 30 + "é".encode()  # é straddles byte 31
    await server._cmd_add_update_contact(_contact_frame(bytes(range(1, 33)), raw))

    from openhop_core.companion.frame_server.frames import _encode_contact_fields

    contact = bridge.add_update_contact.call_args.args[0]
    field = _encode_contact_fields(contact)[32 + 3 + MAX_PATH_SIZE :][:32]
    assert field[31] == 0
    assert field == b"A" * 30 + bytes(2)  # the split character is dropped whole


@pytest.mark.asyncio
async def test_short_malformed_name_keeps_replacement_decoding():
    server, bridge, _ = _server()
    await server._cmd_add_update_contact(
        _contact_frame(bytes(range(1, 33)), b"Name\xc3".ljust(32, b"\x00"))
    )
    assert bridge.add_update_contact.call_args.args[0].name == "Name\ufffd"


@pytest.mark.asyncio
async def test_malformed_byte_at_the_cut_keeps_replacement_decoding():
    server, bridge, _ = _server()
    raw = b"C" * 30 + b"\xc3\x00"  # a lone lead byte, not a split character
    await server._cmd_add_update_contact(_contact_frame(bytes(range(1, 33)), raw))
    assert bridge.add_update_contact.call_args.args[0].name == "C" * 30 + "\ufffd"


@pytest.mark.asyncio
async def test_app_name_split_emoji_keeps_the_preceding_bytes():
    server, bridge, _ = _server()
    raw = b"B" * 28 + "\U0001F600".encode()  # 4-byte emoji, cut after 3
    await server._cmd_add_update_contact(_contact_frame(bytes(range(1, 33)), raw))
    assert bridge.add_update_contact.call_args.args[0].name == "B" * 28


def test_transient_store_refuses_an_all_zero_key():
    from openhop_core.companion.constants import ADV_TYPE_NONE

    store = ContactStore(max_contacts=5)
    assert store.add_transient(Contact(public_key=bytes(32), adv_type=ADV_TYPE_NONE)) is False
    assert store.get_count() == 0


@pytest.mark.asyncio
async def test_no_flood_ack_retry_after_stop():
    bridge, teacher = _bridge_with_teacher()
    bridge._cancel_remote_cli_replies()  # what stop() does first
    bridge._track_pending_ack(9, recipient_key=bytes([2] * 32))

    assert await bridge._try_confirm_send(9, packet=_ack_packet(ROUTE_TYPE_FLOOD, 9)) is True
    teacher.maybe_teach_from_flood_reply.assert_not_awaited()


@pytest.mark.asyncio
async def test_teach_cancelled_before_it_runs_releases_its_cooldown():
    from openhop_core.node.handlers.return_path import ReturnPathTeacher

    teacher = ReturnPathTeacher(MagicMock(), LocalIdentity(), None)
    teacher._injector = AsyncMock()
    teacher._shared_secret_for = lambda _k: b"s" * 32
    key = bytes([3] * 32)
    assert await teacher._teach(
        contact_pubkey=key,
        dest_hash=3,
        embedded_path=b"",
        embedded_len_byte=0,
        out_path=b"",
        out_path_len=0,
        shared_secret=None,
        reason="t",
        settle_s=3.0,
    )
    assert key in teacher._last_taught
    teacher.cancel_pending()  # before the task ever runs
    await teacher.wait_for_pending()
    assert key not in teacher._last_taught


def _teacher(injector=None):
    from openhop_core.node.handlers.return_path import ReturnPathTeacher

    teacher = ReturnPathTeacher(MagicMock(), LocalIdentity(), None)
    teacher._injector = injector or AsyncMock()
    teacher._shared_secret_for = lambda _k: b"s" * 32
    return teacher


async def _start_teach(teacher, key, settle_s=3.0):
    return await teacher._teach(
        contact_pubkey=key,
        dest_hash=key[0],
        embedded_path=b"",
        embedded_len_byte=0,
        out_path=b"",
        out_path_len=0,
        shared_secret=None,
        reason="t",
        settle_s=settle_s,
    )


@pytest.mark.asyncio
async def test_teach_cancelled_while_settling_releases_its_cooldown():
    teacher = _teacher()
    key = bytes([4] * 32)
    assert await _start_teach(teacher, key)
    await asyncio.sleep(0)  # now inside the settle wait
    teacher.cancel_pending()
    await teacher.wait_for_pending()
    assert key not in teacher._last_taught
    teacher._injector.assert_not_awaited()


@pytest.mark.asyncio
async def test_teach_cancelled_during_injection_keeps_its_cooldown():
    started = asyncio.Event()

    async def slow_inject(_pkt):
        started.set()
        await asyncio.sleep(10)

    teacher = _teacher(slow_inject)
    key = bytes([5] * 32)
    assert await _start_teach(teacher, key, settle_s=0.0)
    await started.wait()
    claim = teacher._last_taught[key]
    teacher.cancel_pending()
    await teacher.wait_for_pending()
    assert teacher._last_taught[key] == claim  # whether it went out is unknown


@pytest.mark.asyncio
async def test_cancelled_teach_does_not_erase_a_newer_claim():
    teacher = _teacher()
    key = bytes([6] * 32)
    assert await _start_teach(teacher, key)
    await asyncio.sleep(0)
    teacher._last_taught[key] = 999.0  # a newer teach took the slot
    teacher.cancel_pending()
    await teacher.wait_for_pending()
    assert teacher._last_taught[key] == 999.0


@pytest.mark.asyncio
async def test_cancelled_teach_spares_a_newer_claim_from_the_same_tick():
    teacher = _teacher()
    teacher._time = lambda: 100.0  # every claim has the same value
    key = bytes([7] * 32)
    assert await _start_teach(teacher, key)
    await asyncio.sleep(0)
    teacher.note_evidence_teach(key)  # a newer claim, equal in value
    newer = teacher._last_taught[key]
    teacher.cancel_pending()
    await teacher.wait_for_pending()
    assert teacher._last_taught[key] is newer
