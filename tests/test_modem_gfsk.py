"""Use the real Core socket pump and actual wire frames, not a mocked transaction."""

import asyncio
import os
import socket
import struct
import threading

import pytest

from openhop_core.hardware import protocol_constants as w
from openhop_core.hardware.tcp_radio import TCPLoRaRadio


@pytest.mark.asyncio
@pytest.mark.parametrize("caps", [0x30, 0])
async def test_receive_lease(caps):
    radio = TCPLoRaRadio("127.0.0.1", token="test")
    radio.set_event_loop(asyncio.get_running_loop())
    radio._sock, peer = socket.socketpair()
    radio._initialized = True
    calls = []
    config = struct.pack("<IIBBbHB", 910525000, 62500, 7, 5, 18, 18, 32)
    idle = bytes([1, 0, 0, 1, 0, 0, 0, 0])
    active = struct.pack("<BBBBHH", 1, 1, 3, 1, 29960, 0)

    def serve():
        peer.settimeout(4)
        with peer.makefile("rb") as f:
            for _ in range(12):
                hdr = f.read(4)
                if not hdr:
                    return
                sync, cmd, n = struct.unpack("<BBH", hdr)
                payload = f.read(n)
                crc = f.read(2)
                assert sync == 170 and w.build_frame(cmd, payload) == hdr + payload + crc
                calls.append(cmd)
                if cmd == 0x14:
                    ans = w.build_frame(0x15, struct.pack("<I", caps))
                elif cmd == 0x11:
                    ans = w.build_frame(0x12, config)
                elif cmd == 0xA1:
                    ans = w.build_frame(0xA4, idle)
                elif cmd == 0xA0:
                    assert len(payload) == 8 and payload[:4] == struct.pack("<BBH", 1, 3, 30000)
                    cookie = payload[4:]
                    assert any(cookie)
                    good = w.build_frame(0xA5, cookie + bytes([83, 3]) + b"abc")
                    ans = (
                        w.build_frame(0xA4, active)
                        + w.build_frame(0xA5, b"0000" + bytes([80, 1, 1]))
                        + w.build_frame(0xA5, cookie + bytes([80, 2, 1]))
                        + good
                        + good
                    )
                elif cmd == 0xA2:
                    assert payload == cookie + struct.pack("<H", 30000)
                    ans = w.build_frame(0xA4, active)
                elif cmd == 0xA3:
                    assert payload == cookie
                    ans = w.build_frame(0xA4, idle)
                else:
                    raise AssertionError(cmd)
                peer.sendall(ans[:2])
                peer.sendall(ans[2:])

    worker = threading.Thread(target=serve, daemon=True)
    worker.start()
    radio._rx_thread = threading.Thread(target=radio._rx_worker, daemon=True)
    radio._rx_thread.start()
    try:
        if not caps:
            with pytest.raises(RuntimeError):
                await radio.open_gfsk_rx()
            assert calls == [0x14]
            return
        session = await radio.open_gfsk_rx()
        assert await radio.send(b"forbidden") is None
        with pytest.raises(RuntimeError, match="receive only"):
            await session.transmit(b"X", tag=1)
        assert await session.receive(0.3) == (b"abc", -41.5)
        assert await session.receive(0.3) == (b"abc", -41.5)
        assert await session.receive(0.01) is None
        session._renew_at = 0
        assert await session.receive(0.01) is None
        assert 0xA2 in calls
        await session.close()
        assert calls[-2:] == [0xA3, 0x11]
        with pytest.raises(RuntimeError):
            await session.receive(0.01)
    finally:
        await asyncio.to_thread(radio.cleanup)
        peer.close()
        worker.join(timeout=1)


class WirePeer:
    """Exercise the actual receive thread, including coalesced responses and events."""

    def __init__(self, caps=0x30):
        self.caps = caps
        self.flags = 3
        self.expect_tx = True
        self.idle = struct.pack("<BBBBHH", 1, 0, 0, 1, 0, 0)
        self.cfg = struct.pack("<IIBBbHB", 910525000, 62500, 7, 5, 18, 18, 32)
        self.frames = []
        self.answer = None
        self.radio = TCPLoRaRadio("127.0.0.1", token="test")

    async def __aenter__(self):
        loop = asyncio.get_running_loop()
        r = self.radio
        r.set_event_loop(loop)
        r._sock, peer = socket.socketpair()
        r._initialized = True
        self.reader, self.writer = await asyncio.open_connection(sock=peer)
        self.task = asyncio.create_task(self.serve())
        r._rx_thread = threading.Thread(target=r._rx_worker, daemon=True)
        r._rx_thread.start()
        return self

    async def __aexit__(self, typ, value, tb):
        await asyncio.to_thread(self.radio.cleanup)
        self.writer.close()
        await asyncio.wait_for(self.task, 2)

    async def serve(self):
        while True:
            try:
                head = await self.reader.readexactly(4)
            except asyncio.IncompleteReadError:
                return
            _, cmd, size = struct.unpack("<BBH", head)
            rest = await self.reader.readexactly(size + 2)
            payload = rest[:-2]
            assert head + rest == w.build_frame(cmd, payload)
            self.frames.append((cmd, payload, asyncio.get_running_loop().time()))
            if cmd == 0x10:
                self.cfg = payload
                response = w.build_frame(0x12, self.cfg)
            elif cmd == 0x20:
                response = w.build_frame(0x21, bytes(48))
            elif cmd == 0x14:
                response = w.build_frame(0x15, struct.pack("<I", self.caps))
            elif cmd == 0x11:
                response = w.build_frame(0x12, self.cfg)
            elif cmd in (0xA1, 0xA3):
                response = w.build_frame(0xA4, self.idle)
            elif cmd in (0xA0, 0xA2):
                if cmd == 0xA0:
                    self.cookie = payload[4:8]
                    mode = b"\1" if self.expect_tx else b""
                    assert payload == struct.pack("<BBH", 1, 3, 30000) + self.cookie + mode
                else:
                    assert payload == self.cookie + struct.pack("<H", 30000)
                response = w.build_frame(
                    0xA4, struct.pack("<BBBBHH", 1, 1, 3, self.flags, 29900, 0)
                )
            else:
                assert cmd == 0xA6 and payload[:4] == self.cookie
                response = (
                    self.answer(payload)
                    if self.answer
                    else w.build_frame(0xA7, payload[:6] + struct.pack("<BI", 0, 700))
                )
            self.writer.write(response)
            await self.writer.drain()

    @property
    def sends(self):
        return [(p[4:], t) for cmd, p, t in self.frames if cmd == 0xA6]


class SerialPeer(WirePeer):
    """Real pyserial open, startup, configuration and reader against a PTY."""

    async def __aenter__(self):
        from openhop_core.hardware.usb_radio import USBLoRaRadio

        self.master, self.slave = os.openpty()
        self.loop = asyncio.get_running_loop()
        self.reader = asyncio.StreamReader()
        self.writer = self
        self.loop.add_reader(self.master, self._read)
        self.radio = USBLoRaRadio(port=os.ttyname(self.slave))
        self.radio.set_event_loop(self.loop)
        self.task = asyncio.create_task(self.serve())
        try:
            assert await asyncio.to_thread(self.radio.begin)
        except BaseException:
            await self.__aexit__(None, None, None)
            raise
        self.handle = self.radio._serial
        self.worker = self.radio._rx_thread
        return self

    def _read(self):
        self.reader.feed_data(os.read(self.master, 4096))

    def write(self, frame):
        assert os.write(self.master, frame) == len(frame)

    async def drain(self):
        await asyncio.sleep(0)

    async def __aexit__(self, typ, value, tb):
        await asyncio.to_thread(self.radio.cleanup)
        self.loop.remove_reader(self.master)
        self.reader.feed_eof()
        os.close(self.master)
        os.close(self.slave)
        await asyncio.wait_for(self.task, 2)


usb_only = pytest.mark.skipif(not hasattr(os, "openpty"), reason="requires a POSIX PTY")


@pytest.mark.asyncio
@pytest.mark.parametrize("backend", [WirePeer, pytest.param(SerialPeer, marks=usb_only)])
async def test_duplex_tx_captures_immediate_rx_and_paces(backend):
    async with backend() as peer:
        lease = await peer.radio.open_gfsk_duplex()
        assert lease.duplex
        maximum = bytes(range(255))

        def answer(req):
            before = w.build_frame(0xA5, req[:4] + bytes([81, 255]) + maximum)
            after = w.build_frame(0xA5, req[:4] + bytes([82, 1, 123]))
            return before + w.build_frame(0xA7, req[:6] + struct.pack("<BI", 0, 703)) + after

        peer.answer = answer
        first = await lease.transmit(maximum, tag=1)
        assert (first.tag, first.status, first.rearm_us) == (1, 0, 703)
        assert await lease.receive(0.1) == (maximum, -40.5)
        assert await lease.receive(0.1) == (b"{", -41)
        lease._renew_at = 0
        await lease.transmit(b"X", tag=2)
        assert [s[0] for s in peer.sends] == [b"\x01\x00" + maximum, b"\x02\x00X"]
        assert peer.sends[1][1] - peer.sends[0][1] >= 0.1
        assert any(cmd == 0xA2 for cmd, _, _ in peer.frames)
        await lease.close()
        assert [cmd for cmd, _, _ in peer.frames][-2:] == [0xA3, 0x11]


@pytest.mark.asyncio
async def test_rx_lease_cannot_send():
    async with WirePeer(0x10) as p:
        with pytest.raises(RuntimeError, match="capabilities"):
            await p.radio.open_gfsk_duplex()
        assert [x[0] for x in p.frames] == [0x14]
    async with WirePeer() as p:
        p.radio.token = ""
        with pytest.raises(RuntimeError, match="authenticated"):
            await p.radio.open_gfsk_duplex()
        assert not p.frames
    async with WirePeer() as p:
        p.flags = 1
        with pytest.raises(RuntimeError):
            await p.radio.open_gfsk_duplex()
        assert [x[0] for x in p.frames][-2:] == [0xA3, 0x11]


@pytest.mark.asyncio
@pytest.mark.parametrize("kind", ["bad_cookie", "tag", "short", "fault", "timeout", "unknown"])
async def test_tx_ambiguity_is_terminal_and_not_replayed(kind):
    async with WirePeer() as p:
        lease = await p.radio.open_gfsk_duplex()

        def result(packet):
            h = packet[:6]
            reply = h + struct.pack("<BI", 0, 715)
            malformed = {
                "bad_cookie": bytes(4) + reply[4:],
                "tag": h[:4] + b"\x02\0" + reply[6:],
                "short": reply[:-1],
                "fault": h + struct.pack("<BI", 16, 0xFFFFFFFF),
                "timeout": h + struct.pack("<BI", 4, 0xFFFFFFFF),
                "unknown": h + struct.pack("<BI", 255, 0),
            }
            return w.build_frame(0xA7, malformed[kind])

        p.answer = result
        if kind in ("fault", "timeout"):
            detail = await lease.transmit(b"X", tag=1)
            assert detail.status in (4, 16) and detail.rearm_us is None
        else:
            with pytest.raises(RuntimeError):
                await lease.transmit(b"X", tag=1)
        with pytest.raises(RuntimeError):
            await lease.transmit(b"X", tag=2)
        assert len(p.sends) == 1
        await lease.close()


@pytest.mark.asyncio
async def test_busy_is_not_an_ack_or_automatic_retry():
    async with WirePeer() as p:
        session = await p.radio.open_gfsk_duplex()
        for tag, packet in [
            (0, b"a"),
            (True, b"a"),
            (65536, b"a"),
            (1, b""),
            (1, bytes(256)),
            (1, "no"),
        ]:
            with pytest.raises(ValueError):
                await session.transmit(packet, tag=tag)
        p.answer = lambda x: w.build_frame(w.CMD_ERROR, bytes([w.ERR_RADIO_BUSY]))
        result = await session.transmit(b"X", tag=1)
        assert result.status == w.ERR_RADIO_BUSY and result.rearm_us is None
        with pytest.raises(ValueError):
            await session.transmit(b"X", tag=1)
        p.answer = lambda x: w.build_frame(0xA7, x[:6] + struct.pack("<BI", 14, 0xFFFFFFFF))
        assert (await session.transmit(b"X", tag=2)).status == 14
        p.answer = None
        assert (await session.transmit(b"Y", tag=65535)).status == 0
        assert len(p.sends) == 3
        await session.close()


@pytest.mark.asyncio
async def test_recheck_permission_after_command_queue():
    async with WirePeer() as p:
        lease = await p.radio.open_gfsk_duplex()
        allow = True
        async with p.radio._command_lock:
            job = asyncio.create_task(lease.transmit(b"X", tag=1, permitted=lambda: allow))
            await asyncio.sleep(0)
            allow = False
        with pytest.raises(RuntimeError):
            await job
        assert not p.sends
        await lease.close()


@pytest.mark.asyncio
async def test_lost_result_and_cancellation_do_not_resend():
    async with WirePeer() as p:
        session = await p.radio.open_gfsk_duplex()
        sent = asyncio.Event()

        def dropped(req):
            sent.set()
            return b""

        p.answer = dropped
        job = asyncio.create_task(session.transmit(b"x", tag=10))
        await asyncio.wait_for(sent.wait(), 1)
        job.cancel()
        with pytest.raises(asyncio.CancelledError):
            await job
        with pytest.raises(RuntimeError):
            await session.transmit(b"y", tag=11)
        assert len(p.sends) == 1
        p.writer.write(w.build_frame(0xA7, p.cookie + struct.pack("<HBI", 10, 0, 690)))
        await session.close()


@pytest.mark.asyncio
async def test_device_timeout_does_not_turn_into_an_implicit_retry():
    async with WirePeer() as p:
        lease = await p.radio.open_gfsk_duplex()
        p.answer = lambda packet: b""
        with pytest.raises(RuntimeError, match="Missing GFSK completion"):
            await lease.transmit(b"X", tag=3)
        with pytest.raises(RuntimeError):
            await lease.transmit(b"Y", tag=4)
        assert len(p.sends) == 1
        p.writer.write(w.build_frame(0xA7, p.cookie + struct.pack("<HBI", 3, 0, 710)))
        await lease.close()


@pytest.mark.asyncio
async def test_stale_queue_link_and_session_rejected():
    async with WirePeer() as p:
        lease = await p.radio.open_gfsk_duplex()
        with pytest.raises(RuntimeError):
            await p.radio.open_gfsk_rx()
        for n in range(500):
            p.radio._dispatch_frame(0xA5, p.cookie + bytes((100, 1, n % 256)))
        assert lease._packets.qsize() == 32
        assert await lease.receive(0) == (b"\x00", -50)
        p.radio._rf_retire_link()
        with pytest.raises(RuntimeError):
            await lease.receive(0)
        with pytest.raises(RuntimeError):
            await lease.transmit(b"X", tag=1)
        with pytest.raises(RuntimeError):
            await lease.close()
        assert not p.sends and not p.radio._gfsk_session


@pytest.mark.asyncio
async def test_restore_mismatch_never_reported_as_success():
    async with WirePeer() as p:
        lease = await p.radio.open_gfsk_duplex()
        p.cfg = bytes(len(p.cfg))
        with pytest.raises(RuntimeError, match="settings changed"):
            await lease.close()
        with pytest.raises(RuntimeError):
            await lease.transmit(b"X", tag=1)
        assert not p.sends


@usb_only
@pytest.mark.asyncio
async def test_usb_rx_only_retains_reader_and_rejects_duplex_on_rx_firmware():
    async with SerialPeer(0x10) as p:
        p.flags = 1
        p.expect_tx = False
        lease = await p.radio.open_gfsk_rx()
        with pytest.raises(RuntimeError, match="receive only"):
            await lease.transmit(b"forbidden", tag=1)
        assert await p.radio.send(b"blocked") is None
        p.write(w.build_frame(0xA5, bytes(4) + b"\x50\x01a"))
        p.write(w.build_frame(0xA5, p.cookie + b"\x50\x01b"))
        assert await lease.receive(0.5) == (b"b", -40.0)
        await lease.close()
        with pytest.raises(RuntimeError, match="capabilities"):
            await p.radio.open_gfsk_duplex()
        assert p.radio._serial is p.handle and p.handle.is_open
        assert p.radio._rx_thread is p.worker and p.worker.is_alive()
        assert [cmd for cmd, _, _ in p.frames].count(0xA0) == 1
        assert not p.sends


@usb_only
@pytest.mark.asyncio
async def test_usb_reopen_fences_old_cookie_and_pending_writes():
    async with SerialPeer() as p:
        lease = await p.radio.open_gfsk_duplex()
        r = p.radio
        async with r._command_lock:
            attempt = asyncio.create_task(lease.transmit(b"old", tag=1))
            await asyncio.sleep(0)
            r._rf_retire_link(preserve_pending=True)
            r._rf_serial_reopened()
        with pytest.raises(RuntimeError):
            await attempt
        with pytest.raises(RuntimeError):
            await lease.receive(0.01)
        with pytest.raises(RuntimeError):
            await lease.close()
        assert not p.sends
        assert not any(cmd == 0xA3 for cmd, _, _ in p.frames)


@usb_only
@pytest.mark.asyncio
async def test_usb_disconnect_during_command_wait_fences_tx_before_reopen():
    async with SerialPeer() as p:
        lease = await p.radio.open_gfsk_duplex()
        async with p.radio._command_lock:
            request = asyncio.create_task(lease.transmit(b"old", tag=1))
            await asyncio.sleep(0)
            # The reader clears this before retiring the old generation.
            p.radio._connected_event.clear()
        with pytest.raises(RuntimeError):
            await request
        assert not p.sends
        with pytest.raises(RuntimeError):
            await lease.close()
        with pytest.raises(RuntimeError):
            await p.radio.open_gfsk_rx()


@pytest.mark.asyncio
async def test_inventory_capabilities_are_non_probing_and_generation_bound():
    async with WirePeer(0x10) as p:
        assert p.radio.cached_gfsk_caps() is None and not p.frames
        with pytest.raises(RuntimeError, match="capabilities"):
            await p.radio.open_gfsk_duplex()
        assert p.radio.cached_gfsk_caps() == 0x10
        p.radio._rf_retire_link()
        assert p.radio.cached_gfsk_caps() is None
        assert len(p.frames) == 1
