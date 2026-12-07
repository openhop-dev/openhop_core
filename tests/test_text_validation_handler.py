"""MeshCore 1.19: invalid peer text is dropped before ACK, sync_since and delivery."""

import struct
from types import SimpleNamespace
from unittest.mock import AsyncMock, MagicMock

import pytest

from openhop_core.node.handlers.text import TextMessageHandler
from openhop_core.protocol import LocalIdentity, Packet, PacketBuilder
from openhop_core.protocol.constants import (
    PAYLOAD_TYPE_TXT_MSG,
    TXT_TYPE_PLAIN,
    TXT_TYPE_SIGNED_PLAIN,
)

from .test_handlers import MockContact, MockContactBook, MockEventService

TS = 1_700_000_000


def _dm(sender, receiver, body: bytes, txt_type=TXT_TYPE_PLAIN, attempt=0):
    """Encrypted direct TXT_MSG with an exact plaintext body (no text encoding)."""
    plaintext = struct.pack("<I", TS) + bytes([(txt_type << 2) | (attempt & 3)]) + body
    receiver_contact = SimpleNamespace(
        public_key=receiver.get_public_key().hex(), out_path=[], out_path_len=-1
    )
    payload, _secret, _aes = PacketBuilder._create_encrypted_payload(
        receiver_contact, sender, plaintext
    )
    pkt = Packet()
    pkt.header = PacketBuilder._create_header(PAYLOAD_TYPE_TXT_MSG, "direct", False)
    pkt.path_len, pkt.path = 0, bytearray()
    pkt.payload = bytearray(payload)
    pkt.payload_len = len(payload)
    return pkt, plaintext


class TestInvalidTextIsDropped:
    def setup_method(self):
        self.local = LocalIdentity()
        self.sender = LocalIdentity()
        self.contacts = MockContactBook()
        self.contact = MockContact(public_key=self.sender.get_public_key().hex(), name="peer")
        self.contacts.contacts = [self.contact]
        self.events = MockEventService()
        self.send = AsyncMock()
        self.invalid = MagicMock()
        self.handler = TextMessageHandler(
            self.local,
            self.contacts,
            MagicMock(),
            self.send,
            self.events,
            on_invalid_text_fn=self.invalid,
        )
        self.handler._build_ack_responses = MagicMock(return_value=[])

    @pytest.mark.asyncio
    @pytest.mark.parametrize("body", [b"bell\x07", b"\xc3", b"hi\x00\x01junk"])
    async def test_plain_dm_with_invalid_text_is_consumed_silently(self, body):
        pkt, _ = _dm(self.sender, self.local, body)

        result = await self.handler(pkt)

        assert result.authenticated is True
        self.handler._build_ack_responses.assert_not_called()
        self.events.publish_sync.assert_not_called()
        assert getattr(pkt, "decrypted", None) in (None, {})
        self.invalid.assert_called_once_with(self.sender.get_public_key(), TXT_TYPE_PLAIN)

    @pytest.mark.asyncio
    async def test_valid_text_with_extended_attempt_byte_is_delivered(self):
        pkt, _ = _dm(self.sender, self.local, b"hello\x00\x05")

        await self.handler(pkt)

        self.handler._build_ack_responses.assert_called_once()
        self.events.publish_sync.assert_called_once()
        assert pkt.decrypted["text"] == "hello"
        assert pkt.decrypted["sender_pubkey"] == self.sender.get_public_key()
        self.invalid.assert_not_called()

    @pytest.mark.asyncio
    async def test_reused_packet_does_not_retain_text_when_vetoed(self):
        pkt, _ = _dm(self.sender, self.local, b"hello")
        assert (await self.handler(pkt)).authenticated
        assert pkt.decrypted["text"] == "hello"

        vetoing_handler = TextMessageHandler(
            self.local,
            self.contacts,
            MagicMock(),
            self.send,
            plaintext_veto_fn=lambda *_: True,
        )
        assert (await vetoing_handler(pkt)).authenticated
        assert not pkt.decrypted

    @pytest.mark.asyncio
    async def test_signed_text_is_checked_after_the_author_prefix(self):
        """The 4-byte author prefix is binary; only bytes from offset 9 are text."""
        good, _ = _dm(self.sender, self.local, b"\x01\x02\xff\x07post", TXT_TYPE_SIGNED_PLAIN)
        await self.handler(good)
        assert self.contact.sync_since == TS
        self.invalid.assert_not_called()

        self.contact.sync_since = 0
        bad, _ = _dm(self.sender, self.local, b"\x01\x02\x03\x04po\x07st", TXT_TYPE_SIGNED_PLAIN)
        await self.handler(bad)
        assert self.contact.sync_since == 0  # not advanced by a refused message
        self.invalid.assert_called_once_with(self.sender.get_public_key(), TXT_TYPE_SIGNED_PLAIN)


class TestPlaintextVeto:
    @pytest.mark.asyncio
    @pytest.mark.parametrize("veto", [lambda *_: True, MagicMock(side_effect=RuntimeError)])
    async def test_veto_or_failing_veto_drops_before_ack(self, veto):
        local, sender = LocalIdentity(), LocalIdentity()
        contacts = MockContactBook()
        contacts.contacts = [MockContact(public_key=sender.get_public_key().hex())]
        events = MockEventService()
        handler = TextMessageHandler(
            local, contacts, MagicMock(), AsyncMock(), events, plaintext_veto_fn=veto
        )
        handler._build_ack_responses = MagicMock(return_value=[])

        pkt, _ = _dm(sender, local, b"get name")
        result = await handler(pkt)

        assert result.authenticated is True
        handler._build_ack_responses.assert_not_called()
        events.publish_sync.assert_not_called()

    @pytest.mark.asyncio
    async def test_veto_sees_the_whole_plaintext(self):
        local, sender = LocalIdentity(), LocalIdentity()
        contacts = MockContactBook()
        contacts.contacts = [MockContact(public_key=sender.get_public_key().hex())]
        seen = []
        handler = TextMessageHandler(
            local,
            contacts,
            MagicMock(),
            AsyncMock(),
            MockEventService(),
            plaintext_veto_fn=lambda pk, t, plain: seen.append((pk, t, plain)) or False,
        )
        handler._build_ack_responses = MagicMock(return_value=[])

        pkt, plaintext = _dm(sender, local, b"status")
        await handler(pkt)

        assert len(seen) == 1
        pk, txt_type, plain = seen[0]
        assert (pk, txt_type) == (sender.get_public_key(), TXT_TYPE_PLAIN)
        assert plain[: len(plaintext)] == plaintext  # plus AES zero padding
        handler._build_ack_responses.assert_called_once()


class TestPlaintextGate:
    def _handler(self, gate, invalid, veto=None):
        local, sender = LocalIdentity(), LocalIdentity()
        contacts = MockContactBook()
        contacts.contacts = [MockContact(public_key=sender.get_public_key().hex())]
        handler = TextMessageHandler(
            local,
            contacts,
            MagicMock(),
            AsyncMock(),
            MockEventService(),
            plaintext_gate_fn=gate,
            on_invalid_text_fn=invalid,
            plaintext_veto_fn=veto,
        )
        handler._build_ack_responses = MagicMock(return_value=[])
        return handler, local, sender

    @pytest.mark.asyncio
    @pytest.mark.parametrize("gate", [lambda *_: False, MagicMock(side_effect=RuntimeError)])
    async def test_refused_sender_never_reaches_the_text_check(self, gate):
        """Firmware applies the role/type gates before the UTF-8 check, so a
        refused sender's malformed text must not raise DIAG1."""
        invalid = MagicMock()
        handler, local, sender = self._handler(gate, invalid)

        pkt, _ = _dm(sender, local, b"bad\x07")
        result = await handler(pkt)

        assert result.authenticated is True
        invalid.assert_not_called()
        handler._build_ack_responses.assert_not_called()

    @pytest.mark.asyncio
    async def test_admitted_text_is_checked_then_vetoed(self):
        order = []
        handler, local, sender = self._handler(
            lambda *_: order.append("gate") or True,
            lambda *_: order.append("invalid"),
            lambda *_: order.append("veto") or False,
        )

        await handler(_dm(sender, local, b"bad\x07")[0])
        assert order == ["gate", "invalid"]

        order.clear()
        await handler(_dm(sender, local, b"fine")[0])
        assert order == ["gate", "veto"]
