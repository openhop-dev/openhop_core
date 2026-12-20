"""MeshCore 1.19: drop a received packet whose LoRa header says it has no CRC.

Both delivery paths are covered: the RX background task and the pre-TX/CAD
drain. Hardware is mocked with the fixtures of the concurrency suite.
"""

import asyncio

import pytest

from . import test_sx1262_wrapper_concurrency as _conc
from .test_sx1262_wrapper_concurrency import IRQ_CRC_ERR, IRQ_RX_DONE

# Reuse the concurrency suite's hardware fixtures.
mock_lora = _conc.mock_lora
mock_gpio = _conc.mock_gpio
radio = _conc.radio

pytestmark = pytest.mark.asyncio


def _header_crc(radio, on: bool):
    radio.lora.readRegister.return_value = [0x10 if on else 0x00]


async def _finish_rx_cycle(radio):
    try:
        await _conc._wait_condition(
            lambda: not radio._pending_rx_irq_status
            and not radio._rx_done_event.is_set()
            and not radio._is_receiving_packet
        )
    finally:
        radio._initialized = False
        radio._rx_irq_task.cancel()
        await asyncio.gather(radio._rx_irq_task, return_exceptions=True)


async def _rx_cycle(radio, irq_flags, payload=b"data"):
    received = []
    radio.set_rx_callback(received.append)
    radio.lora.getRxBufferStatus.return_value = (len(payload), 0x80)
    radio.lora.readBuffer.return_value = list(payload)
    _conc._inject_irq(radio, irq_flags)
    await _finish_rx_cycle(radio)
    return received


async def test_packet_with_header_crc_is_delivered(radio):
    _header_crc(radio, True)
    received = await _rx_cycle(radio, IRQ_RX_DONE, b"hello")
    assert received == [b"hello"]
    radio.lora.readRegister.assert_any_call(radio.REG_RX_HEADER_CRC, 1)


async def test_packet_without_header_crc_is_dropped_and_counted(radio):
    _header_crc(radio, False)
    before = radio.crc_error_count
    received = await _rx_cycle(radio, IRQ_RX_DONE, b"hello")
    assert received == []
    assert radio.crc_error_count == before + 1


async def test_unreadable_header_flag_keeps_the_packet(radio):
    radio.lora.readRegister.side_effect = OSError("spi")
    received = await _rx_cycle(radio, IRQ_RX_DONE, b"hello")
    assert received == [b"hello"]


async def test_crc_error_path_does_not_read_the_header_flag(radio):
    _header_crc(radio, False)
    before = radio.crc_error_count
    await _rx_cycle(radio, IRQ_CRC_ERR)
    assert radio.crc_error_count == before + 1  # counted once, as before
    assert all(c.args[0] != radio.REG_RX_HEADER_CRC for c in radio.lora.readRegister.call_args_list)


@pytest.mark.parametrize("crc_on, delivered", [(True, True), (False, False)])
async def test_pre_tx_drain_applies_the_same_rule(radio, crc_on, delivered):
    _header_crc(radio, crc_on)
    received = []
    radio.rx_callback = received.append
    radio._pending_rx_irq_status = IRQ_RX_DONE
    radio.lora.getRxBufferStatus.return_value = (3, 0x80)
    radio.lora.readBuffer.return_value = list(b"abc")
    before = radio.crc_error_count

    await radio._drain_pending_rx_irq_before_buffer_reuse()

    assert received == ([b"abc"] if delivered else [])
    assert radio.crc_error_count == before + (0 if delivered else 1)
    assert radio._pending_rx_irq_status == 0


@pytest.mark.parametrize("crc_on", [True, False])
async def test_drain_then_rx_task_handles_the_event_once(radio, crc_on):
    """The interrupt latches the event and wakes the RX task; a pre-TX drain
    consumes it first. The RX task must not count or deliver it again from its
    fallback status (firmware counts a rejected receive once)."""
    _header_crc(radio, crc_on)
    received = []
    radio.set_rx_callback(received.append)
    radio._pending_rx_irq_status = IRQ_RX_DONE
    radio._last_irq_status = IRQ_RX_DONE
    radio._rx_done_event.set()
    radio.lora.getRxBufferStatus.return_value = (3, 0x80)
    radio.lora.readBuffer.return_value = list(b"abc")
    before = radio.crc_error_count

    await radio._drain_pending_rx_irq_before_buffer_reuse()
    radio._rx_done_event.set()  # a wake-up that raced the drain
    await _conc._wait_condition(lambda: not radio._rx_done_event.is_set(), timeout=1)
    radio._initialized = False
    radio._rx_irq_task.cancel()
    await asyncio.gather(radio._rx_irq_task, return_exceptions=True)
    radio.lora.request.assert_not_called()

    assert received == ([b"abc"] if crc_on else [])
    assert radio.crc_error_count == before + (0 if crc_on else 1)
