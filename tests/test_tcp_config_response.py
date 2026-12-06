"""Modem-reported TX power must survive startup and live CONFIG_RESP replies."""

import asyncio
import struct
from unittest.mock import Mock

import pytest

from openhop_core.hardware.protocol_constants import CMD_CONFIG_RESP, CMD_SET_CONFIG
from openhop_core.hardware.tcp_radio import TCPLoRaRadio


def _config_reply(power):
    return struct.pack("<IIBBbHB", 869618000, 62500, 8, 8, power, 0x12, 16)


def _radio(reply):
    radio = TCPLoRaRadio("127.0.0.1", tx_power=22)
    radio._sock_write = Mock()
    radio._read_frame_sync = Mock(return_value=(CMD_CONFIG_RESP, reply))
    radio._apply_cad_config_sync = lambda: True
    radio.apply_saved_rf_controls = lambda: None
    return radio


@pytest.mark.parametrize("reported", [18, 0, -9])
def test_startup_reports_confirmed_power_and_keeps_request(reported):
    radio = _radio(_config_reply(reported))

    assert radio._apply_config_sync() is True

    status = radio.get_status()
    assert status["tx_power"] == reported
    assert status["tx_power_requested"] == 22
    assert radio.tx_power == 22


def test_startup_rejects_truncated_config_response():
    radio = _radio(_config_reply(18)[:-1])

    assert radio._apply_config_sync() is False
    assert radio.tx_power_actual is None


@pytest.mark.asyncio
@pytest.mark.parametrize("worker_thread", [False, True])
async def test_live_reply_updates_confirmed_power_in_both_calling_contexts(worker_thread):
    radio = _radio(_config_reply(18))
    radio._initialized = True
    radio._event_loop = asyncio.get_running_loop()

    async def reply(cmd, payload, expect_cmd, timeout):
        assert cmd == CMD_SET_CONFIG
        assert expect_cmd == CMD_CONFIG_RESP
        assert struct.unpack("<IIBBbHB", payload)[4] == 22
        return _config_reply(18)

    radio._send_command = reply
    if worker_thread:
        assert await asyncio.to_thread(radio.set_tx_power, 22) is True
    else:
        assert radio.set_tx_power(22) is True
        await asyncio.sleep(0)  # Complete the existing on-loop background push.

    assert radio.get_status()["tx_power"] == 18
    assert radio.get_status()["tx_power_requested"] == 22


@pytest.mark.asyncio
async def test_bad_live_reply_keeps_last_confirmed_power():
    radio = _radio(_config_reply(18))
    assert radio._apply_config_sync() is True
    radio._initialized = True
    radio._event_loop = asyncio.get_running_loop()

    async def bad_reply(*args, **kwargs):
        return b""

    radio._send_command = bad_reply
    assert await asyncio.to_thread(radio.set_tx_power, 20) is False
    assert radio.get_status()["tx_power"] == 18
    assert radio.get_status()["tx_power_requested"] == 20
