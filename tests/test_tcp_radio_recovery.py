"""Verify TCP keepalive configuration and consecutive-timeout socket recovery."""

import asyncio
import socket
import struct
import threading
from types import SimpleNamespace
from unittest.mock import Mock

import pytest

from openhop_core.hardware import tcp_radio as tcp_radio_mod
from openhop_core.hardware.protocol_constants import (
    CMD_ERROR,
    CMD_PING,
    CMD_PONG,
    CMD_RX_PACKET,
    ERR_CHANNEL_BUSY,
)
from openhop_core.hardware.tcp_radio import TCPLoRaRadio, _configure_socket_keepalive


def test_configure_socket_keepalive_sets_linux_options():
    calls = []

    class FakeSock:
        def setsockopt(self, level, optname, value):
            calls.append((level, optname, value))

    _configure_socket_keepalive(FakeSock())
    assert (socket.SOL_SOCKET, socket.SO_KEEPALIVE, 1) in calls
    if hasattr(socket, "TCP_KEEPIDLE"):
        assert (socket.IPPROTO_TCP, socket.TCP_KEEPIDLE, 15) in calls
    if hasattr(socket, "TCP_KEEPINTVL"):
        assert (socket.IPPROTO_TCP, socket.TCP_KEEPINTVL, 5) in calls
    if hasattr(socket, "TCP_KEEPCNT"):
        assert (socket.IPPROTO_TCP, socket.TCP_KEEPCNT, 3) in calls
    if hasattr(socket, "TCP_USER_TIMEOUT"):
        assert (socket.IPPROTO_TCP, socket.TCP_USER_TIMEOUT, 15000) in calls


def test_configure_socket_keepalive_macos_fallback_and_partial_oserror(monkeypatch):
    calls = []
    fake_socket_ns = SimpleNamespace(
        SOL_SOCKET=socket.SOL_SOCKET,
        SO_KEEPALIVE=socket.SO_KEEPALIVE,
        IPPROTO_TCP=socket.IPPROTO_TCP,
        TCP_KEEPALIVE=0x10,
        TCP_KEEPINTVL=0x101,
        TCP_KEEPCNT=0x102,
        TCP_USER_TIMEOUT=0x12,
    )
    monkeypatch.setattr(tcp_radio_mod, "socket", fake_socket_ns)

    class PartialSock:
        def setsockopt(self, level, optname, value):
            if optname == 0x101:
                raise OSError("ENOPROTOOPT")
            calls.append((level, optname, value))

    _configure_socket_keepalive(PartialSock())
    assert calls == [
        (socket.SOL_SOCKET, socket.SO_KEEPALIVE, 1),
        (socket.IPPROTO_TCP, 0x10, 15),
        (socket.IPPROTO_TCP, 0x102, 3),
        (socket.IPPROTO_TCP, 0x12, 15000),
    ]


def test_configure_socket_keepalive_ignores_oserror():
    class FailingSock:
        def setsockopt(self, level, optname, value):
            raise OSError("unsupported")

    _configure_socket_keepalive(FailingSock())


def test_begin_and_reopen_socket_configure_keepalive(monkeypatch):
    created = []

    def make_sock(*_args, **_kwargs):
        sock = Mock()
        created.append(sock)
        return sock

    monkeypatch.setattr(tcp_radio_mod.socket, "socket", make_sock)
    radio = TCPLoRaRadio("127.0.0.1")
    radio._ping_sync = Mock(return_value=True)
    radio._apply_config_sync = Mock(return_value=True)
    # Prevent begin() from spawning a live background thread against the Mock socket.
    fake_thread = Mock()
    monkeypatch.setattr(tcp_radio_mod.threading, "Thread", Mock(return_value=fake_thread))

    radio._consecutive_timeouts = 2
    assert radio.begin() is True
    assert radio._consecutive_timeouts == 0
    assert (
        (socket.SOL_SOCKET, socket.SO_KEEPALIVE, 1),
        {},
    ) in created[0].setsockopt.call_args_list

    radio._consecutive_timeouts = 2
    assert radio._reopen_socket() is True
    assert radio._consecutive_timeouts == 0
    assert (
        (socket.SOL_SOCKET, socket.SO_KEEPALIVE, 1),
        {},
    ) in created[1].setsockopt.call_args_list


@pytest.mark.asyncio
async def test_consecutive_command_timeouts_close_socket_and_trigger_reconnect():
    radio = TCPLoRaRadio("127.0.0.1")
    fake_sock = SimpleNamespace(shutdown=Mock(), close=Mock())
    radio._sock = fake_sock
    radio._sock_write = Mock()
    radio._rf_reconnecting = False
    before_gen = radio._rf_generation

    # First two timeouts keep socket open
    assert await radio._send_command(CMD_PING, b"", CMD_PONG, timeout=0.01) is None
    assert radio._sock is fake_sock
    assert radio._consecutive_timeouts == 1

    assert await radio._send_command(CMD_PING, b"", CMD_PONG, timeout=0.01) is None
    assert radio._sock is fake_sock
    assert radio._consecutive_timeouts == 2

    # Third consecutive timeout shuts down/closes socket, retires link generation,
    # and marks reconnecting.
    assert await radio._send_command(CMD_PING, b"", CMD_PONG, timeout=0.01) is None
    assert radio._sock is None
    assert radio._rf_reconnecting is True
    assert radio._consecutive_timeouts == 0
    assert radio._rf_generation == before_gen + 1
    fake_sock.shutdown.assert_called_once_with(socket.SHUT_RDWR)
    fake_sock.close.assert_called_once()


@pytest.mark.asyncio
async def test_command_response_and_inbound_frames_reset_consecutive_timeout_counter():
    radio = TCPLoRaRadio("127.0.0.1")
    fake_sock = SimpleNamespace(close=Mock())
    radio._sock = fake_sock
    radio._rf_reconnecting = False
    radio._event_loop = asyncio.get_running_loop()

    # Two timeouts
    radio._sock_write = Mock()
    assert await radio._send_command(CMD_PING, b"", CMD_PONG, timeout=0.01) is None
    assert await radio._send_command(CMD_PING, b"", CMD_PONG, timeout=0.01) is None
    assert radio._consecutive_timeouts == 2

    # Intervening command response resets counter
    def reply_immediately(_frame):
        with radio._response_lock:
            radio._response_data[CMD_PONG] = b""
            evt = radio._response_events.get(CMD_PONG)
            if evt is not None:
                evt.set()

    radio._sock_write = reply_immediately
    assert await radio._send_command(CMD_PING, b"", CMD_PONG, timeout=0.2) == b""
    assert radio._consecutive_timeouts == 0
    assert radio._sock is fake_sock

    # Two more timeouts followed by a valid inbound RX_PACKET also reset counter
    radio._sock_write = Mock()
    assert await radio._send_command(CMD_PING, b"", CMD_PONG, timeout=0.01) is None
    assert await radio._send_command(CMD_PING, b"", CMD_PONG, timeout=0.01) is None
    assert radio._consecutive_timeouts == 2

    rx_payload = struct.pack("<hhh", -70, 85, -72) + b"alive"
    radio._dispatch_frame(CMD_RX_PACKET, rx_payload)
    assert radio._consecutive_timeouts == 0

    # Two more timeouts followed by CMD_ERROR (e.g. channel busy) also keep socket open
    assert await radio._send_command(CMD_PING, b"", CMD_PONG, timeout=0.01) is None
    assert await radio._send_command(CMD_PING, b"", CMD_PONG, timeout=0.01) is None
    assert radio._consecutive_timeouts == 2

    radio._dispatch_frame(CMD_ERROR, bytes([ERR_CHANNEL_BUSY]))
    assert radio._consecutive_timeouts == 0
    assert radio._sock is fake_sock
    fake_sock.close.assert_not_called()


@pytest.mark.asyncio
async def test_write_error_closes_broken_socket_for_reconnect():
    radio = TCPLoRaRadio("127.0.0.1")
    fake_sock = SimpleNamespace(shutdown=Mock(), close=Mock())
    radio._sock = fake_sock
    radio._rf_reconnecting = False
    radio._consecutive_timeouts = 2
    radio._sock_write = Mock(side_effect=BrokenPipeError("broken pipe"))

    assert await radio._send_command(CMD_PING, b"", CMD_PONG, timeout=0.1) is None
    assert radio._sock is None
    assert radio._rf_reconnecting is True
    assert radio._consecutive_timeouts == 0
    fake_sock.shutdown.assert_called_once_with(socket.SHUT_RDWR)
    fake_sock.close.assert_called_once()


@pytest.mark.asyncio
async def test_live_rx_worker_recovers_end_to_end_after_consecutive_timeouts():
    radio = TCPLoRaRadio("127.0.0.1")
    radio.set_event_loop(asyncio.get_running_loop())
    client_sock, silent_peer = socket.socketpair()
    replacement_sock, active_peer = socket.socketpair()
    reconnected = threading.Event()

    def reopen():
        radio._sock = replacement_sock
        radio._consecutive_timeouts = 0
        reconnected.set()
        return True

    radio._sock = client_sock
    radio._initialized = True
    radio._reconnect_with_backoff = reopen
    worker = threading.Thread(target=radio._rx_worker, daemon=True)
    worker.start()

    try:
        # Three consecutive timeouts on a silent half-open peer force _close_sock(),
        # waking the blocked _rx_worker recv() into _reconnect_with_backoff().
        for _ in range(3):
            assert await radio._send_command(CMD_PING, b"", CMD_PONG, timeout=0.02) is None

        assert await asyncio.to_thread(reconnected.wait, 1.0) is True
        assert radio._sock is replacement_sock
    finally:
        await asyncio.to_thread(radio.cleanup)
        silent_peer.close()
        active_peer.close()
        replacement_sock.close()
        worker.join(timeout=1.0)
