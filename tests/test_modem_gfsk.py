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
        self.preset = 3
        self.caps = caps
        self.flags = 3
        self.expect_tx = True
        self.idle = struct.pack("<BBBBHH", 1, 0, 0, 1, 0, 0)
        self.cfg = struct.pack("<IIBBbHB", 910525000, 62500, 7, 5, 18, 18, 32)
        self.frames = []
        self.answer = None
        self.exchange = None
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
                    header = struct.pack("<BBH", 1, self.preset, 30000)
                    assert payload == header + self.cookie + mode
                else:
                    assert payload == self.cookie + struct.pack("<H", 30000)
                response = w.build_frame(
                    0xA4, struct.pack("<BBBBHH", 1, 1, self.preset, self.flags, 29900, 0)
                )
            else:
                assert cmd == 0xA6 and payload[:4] == self.cookie
                response = (
                    self.answer(payload)
                    if self.answer
                    else w.build_frame(0xA7, payload[:6] + struct.pack("<BI", 0, 700))
                )
            if self.exchange is not None:
                response = self.exchange(cmd, response)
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
        # macOS PTYs reject the IOKit ioctl required for custom baud rates.
        self.radio = USBLoRaRadio(port=os.ttyname(self.slave), baudrate=115200)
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


TRANSPORTS = [WirePeer, pytest.param(SerialPeer, marks=usb_only)]


def refuse_enter(code, count=None):
    def exchange(cmd, normal):
        nonlocal count
        if cmd == 0xA0 and count != 0:
            if count is not None:
                count -= 1
            return w.build_frame(w.CMD_ERROR, bytes([code]))
        if cmd == 0xA3 and count is None:
            return w.build_frame(w.CMD_ERROR, b"\x09")  # no owner to release
        return normal

    return exchange


@pytest.mark.asyncio
@pytest.mark.parametrize("backend", TRANSPORTS)
@pytest.mark.parametrize("code", [14, 3, 6, 9, 16])
async def test_explicit_enter_refusal_is_preserved_without_exit(backend, code):
    async with backend() as p:
        p.frames.clear()
        p.exchange = refuse_enter(code)
        p.preset = 2
        with pytest.raises(RuntimeError) as exc:
            await p.radio.open_gfsk_duplex(preset=2)
        assert {b[1] for cmd, b, _ in p.frames if cmd == 0xA0} == {2}
        commands = [cmd for cmd, _, _ in p.frames]
        assert 0xA3 not in commands, commands
        assert (exc.value.command, exc.value.code) == (0xA0, code)
        assert exc.value.restored and p.radio._gfsk_session is None
        assert commands == [0x14, 0xA1, 0x11] + [0xA0] * (5 if code == 14 else 1) + [0xA1, 0x11]
        assert not p.sends and p.radio._rx_thread.is_alive()


@pytest.mark.asyncio
@pytest.mark.parametrize("backend", TRANSPORTS)
@pytest.mark.parametrize("duplex", [False, True])
async def test_busy_then_enter_uses_same_link_and_request(backend, duplex):
    async with backend() as p:
        p.flags, p.expect_tx = (3 if duplex else 1), duplex
        p.exchange = refuse_enter(14, 2)
        generation = p.radio._rf_generation
        session = await (p.radio.open_gfsk_duplex() if duplex else p.radio.open_gfsk_rx())
        attempts = [(b, t) for cmd, b, t in p.frames if cmd == 0xA0]
        assert len(attempts) == 3 and len({b for b, _ in attempts}) == 1
        assert all(b[1] - a[1] >= 0.05 for a, b in zip(attempts, attempts[1:]))
        assert not any(cmd == 0xA3 for cmd, _, _ in p.frames)
        await session.close()
        assert [cmd for cmd, _, _ in p.frames].count(0xA3) == 1
        assert p.radio._rf_generation == generation and not p.sends


@pytest.mark.asyncio
@pytest.mark.parametrize("backend", TRANSPORTS)
@pytest.mark.parametrize("stop", ["task", "owner", "link", "shutdown"])
async def test_busy_backoff_cancelled_before_next_write(backend, stop, monkeypatch):
    from openhop_core.hardware import gfsk

    sleeping = asyncio.Event()
    resume = asyncio.Event()
    original_sleep = asyncio.sleep
    allowed = True

    async def gated(delay):
        if delay == gfsk._ENTER_BACKOFF[0]:
            sleeping.set()
            await resume.wait()
        else:
            await original_sleep(delay)

    async with backend() as p:
        p.exchange = refuse_enter(14)
        monkeypatch.setattr(gfsk.asyncio, "sleep", gated)
        operation = asyncio.create_task(p.radio.open_gfsk_duplex(permitted=lambda: allowed))
        await asyncio.wait_for(sleeping.wait(), 2)
        if stop == "task":
            operation.cancel()
        elif stop == "owner":
            allowed = False
        elif stop == "link":
            p.radio._rf_retire_link()
        else:
            p.radio._stop_event.set()
        resume.set()
        with pytest.raises(asyncio.CancelledError if stop == "task" else RuntimeError):
            await asyncio.wait_for(operation, 3)
        cmds = [cmd for cmd, _, _ in p.frames]
        assert cmds.count(0xA0) == 1 and 0xA3 not in cmds and not p.sends
        assert p.radio._gfsk_session is None


@pytest.mark.asyncio
@pytest.mark.parametrize("backend", TRANSPORTS)
@pytest.mark.parametrize("malformed", [b"", b"\x0e\x01"])
async def test_uncertain_enter_result_still_exits_once(backend, malformed):
    async with backend() as p:
        p.exchange = lambda cmd, normal: (
            w.build_frame(w.CMD_ERROR, malformed) if cmd == 0xA0 else normal
        )
        with pytest.raises(RuntimeError, match="did not confirm"):
            await p.radio.open_gfsk_duplex()
        commands = [cmd for cmd, _, _ in p.frames]
        assert commands.count(0xA0) == 1 and commands[-2:] == [0xA3, 0x11] and not p.sends


@pytest.mark.asyncio
@pytest.mark.parametrize("backend", TRANSPORTS)
async def test_lost_enter_result_quarantined_and_reconciled(backend, monkeypatch):
    from openhop_core.hardware import frame_rf_frontend as rf

    # Keep the production timeout; shorten only the guard against late replies.
    monkeypatch.setattr(rf, "_RF_QUARANTINE_GRACE_S", 0.05)
    async with backend() as p:
        p.exchange = lambda cmd, normal: b"" if cmd == 0xA0 else normal
        with pytest.raises(RuntimeError, match="did not confirm"):
            await p.radio.open_gfsk_duplex()
        commands = [cmd for cmd, _, _ in p.frames]
        assert commands.count(0xA0) == 1 and commands[-2:] == [0xA3, 0x11]
        assert p.radio._gfsk_session is None and not p.sends


@pytest.mark.asyncio
async def test_mismatch_after_confirmed_refusal_does_not_claim_safe_return():
    from openhop_core.hardware.gfsk import GfskCommandRejected

    async with WirePeer() as p:

        def result(cmd, normal):
            if cmd == 0xA0:
                p.cfg = bytes(len(p.cfg))
                return w.build_frame(w.CMD_ERROR, b"\x06")
            return normal

        p.exchange = result
        with pytest.raises(GfskCommandRejected) as err:
            await p.radio.open_gfsk_duplex()
        assert not err.value.restored and not p.radio._initialized
        assert not any(cmd == 0xA3 for cmd, _, _ in p.frames)


@pytest.mark.asyncio
async def test_cancel_enter_in_flight_late_confirmation_requires_exit():
    async with WirePeer() as p:
        entered = asyncio.Event()

        def delay(cmd, normal):
            if cmd == 0xA0:
                entered.set()
                asyncio.get_running_loop().call_later(0.03, p.writer.write, normal)
                return b""
            return normal

        p.exchange = delay
        operation = asyncio.create_task(p.radio.open_gfsk_duplex())
        await asyncio.wait_for(entered.wait(), 1)
        operation.cancel()
        with pytest.raises(asyncio.CancelledError):
            await asyncio.wait_for(operation, 2)
        cmds = [cmd for cmd, _, _ in p.frames]
        assert cmds.count(0xA0) == 1 and cmds[-2:] == [0xA3, 0x11]
        assert p.radio._gfsk_session is None and not p.sends


@pytest.mark.asyncio
async def test_conflicting_enter_terminals_are_not_a_definitive_refusal():
    async with WirePeer() as p:

        def conflict(cmd, normal):
            if cmd == 0xA0:
                # Both events in one loop turn, before the waiter can resume.
                p.radio._dispatch_frame(0xA4, normal[4:-2])
                p.radio._dispatch_frame(w.CMD_ERROR, b"\x0e")
                return b""
            return normal

        p.exchange = conflict
        with pytest.raises(RuntimeError):
            await p.radio.open_gfsk_duplex()
        cmds = [cmd for cmd, _, _ in p.frames]
        assert cmds.count(0xA0) == 1 and cmds[-2:] == [0xA3, 0x11]


@pytest.mark.asyncio
async def test_enter_budget_expires_in_command_queue_without_sending_or_losing_refusal(monkeypatch):
    from openhop_core.hardware import gfsk

    async with WirePeer() as p:
        p.exchange = refuse_enter(14)
        # Simulate executor contention between a valid retry and the actual write.
        writer = p.radio._rf_transact_async
        attempts = 0

        async def queued(cmd, *args, **kwargs):
            nonlocal attempts
            if cmd == 0xA0:
                attempts += 1
                if attempts == 2:
                    await asyncio.sleep(0.25)
            return await writer(cmd, *args, **kwargs)

        monkeypatch.setattr(p.radio, "_rf_transact_async", queued)
        monkeypatch.setattr(gfsk, "_ENTER_RETRY_WINDOW", 0.2)
        with pytest.raises(gfsk.GfskCommandRejected) as err:
            await p.radio.open_gfsk_duplex()
        assert err.value.restored and err.value.code == 14
        cmds = [cmd for cmd, _, _ in p.frames]
        assert cmds.count(0xA0) == 1 and 0xA3 not in cmds and cmds[-2:] == [0xA1, 0x11]


@pytest.mark.asyncio
async def test_backoff_spans_latched_header_on_62k5_sf7(monkeypatch):
    from openhop_core.hardware import gfsk

    # RadioLib 7.8.1, explicit LoRa header, CR 4/5, preamble 32: the modem
    # accepts at 1373 ms on an unchanged header-valid flag. Model time rather
    # than requiring CI scheduling delays to be smaller than the safety margin.
    elapsed_ms = 0
    original_sleep = asyncio.sleep

    async def advance(delay):
        nonlocal elapsed_ms
        elapsed_ms += round(delay * 1000)
        await original_sleep(0)

    def channel(cmd, normal):
        if cmd == 0xA0 and elapsed_ms < 1373:
            return w.build_frame(w.CMD_ERROR, b"\x0e")
        return normal

    async with WirePeer() as p:
        monkeypatch.setattr(gfsk.asyncio, "sleep", advance)
        p.exchange = channel
        lease = await p.radio.open_gfsk_duplex()
        assert 1373 <= elapsed_ms < 2000 and not p.sends
        await lease.close()


@pytest.mark.parametrize("backend", TRANSPORTS)
@pytest.mark.parametrize("duplex", [False, True])
@pytest.mark.parametrize("preset", [1, 2, 3])
async def test_selected_preset(backend, duplex, preset):
    async with backend() as p:
        p.flags, p.expect_tx, p.preset = (3 if duplex else 1), duplex, preset
        opener = p.radio.open_gfsk_duplex if duplex else p.radio.open_gfsk_rx
        session = await opener(preset=preset)
        assert session.preset == preset
        session._renew_at = 0
        await session.receive(0)
        assert p.frames[-1][0] == 0xA2
        p.preset = 1 if preset != 1 else 3
        session._renew_at = 0
        with pytest.raises(RuntimeError, match="Unexpected modem receive mode"):
            await session.receive(0)
        await session.close()
        assert [b[1] for c, b, _ in p.frames if c == 0xA0] == [preset]
        assert [c for c, _, _ in p.frames][-2:] == [0xA3, 0x11]


@pytest.mark.parametrize("preset", [True, False, 1.0, "2", 0, 4, None])
async def test_invalid_preset_before_io(preset):
    async with WirePeer() as p:
        with pytest.raises(ValueError):
            await p.radio.open_gfsk_rx(preset=preset)
        assert not p.frames
