"""An already-woken RX waiter must not abort the reception following a drain."""

import asyncio
import contextlib

import pytest

from . import test_sx1262_wrapper_concurrency as concurrency

mock_lora = concurrency.mock_lora
mock_gpio = concurrency.mock_gpio
radio = concurrency.radio
pytestmark = pytest.mark.asyncio


@pytest.mark.parametrize(
    "progress_irq",
    [
        0,
        concurrency.IRQ_PREAMBLE_DETECTED,
        concurrency.IRQ_SYNC_WORD_VALID,
        concurrency.IRQ_HEADER_VALID,
    ],
)
async def test_drained_completed_waiter_does_not_rearm_during_next_header(
    radio, mock_lora, progress_irq
):
    # Removing the no-terminal-IRQ guard makes the stale waiter issue SetRx,
    # which aborts the next packet even though the drain delivered the old one.
    woke = asyncio.Event()
    release = asyncio.Event()
    waiting_again = asyncio.Event()

    class DelayedWake(asyncio.Event):
        calls = 0

        async def wait(self):
            self.calls += 1
            if self.calls == 1:
                await super().wait()
                woke.set()
                await release.wait()
                return True
            waiting_again.set()
            return await super().wait()

    radio.RADIO_TIMING_DELAY = 1.0
    radio._rx_done_event = DelayedWake()
    received = []
    radio.rx_callback = received.append
    mock_lora.readRegister.return_value = [0x10]
    mock_lora.getRxBufferStatus.return_value = (4, 0x80)
    mock_lora.readBuffer.return_value = list(b"old!")
    # Avoid a one-second hardware sleep on the broken path.
    mock_lora.request.side_effect = lambda _: setattr(
        radio, "RADIO_TIMING_DELAY", 0.001
    )
    task = asyncio.create_task(radio._rx_irq_background_task())
    try:
        concurrency._inject_irq(radio, concurrency.IRQ_RX_DONE)
        await asyncio.wait_for(woke.wait(), 0.5)
        await radio._drain_pending_rx_irq_before_buffer_reuse()
        assert received == [b"old!"]
        assert not radio._rx_done_event.is_set()
        # A new frame starts before the already-completed waiter is resumed.
        concurrency._inject_irq(radio, progress_irq)
        release.set()
        await asyncio.wait_for(waiting_again.wait(), 0.5)
        mock_lora.request.assert_not_called()

        # The next genuine completion must still deliver exactly once.
        mock_lora.readBuffer.return_value = list(b"next")
        concurrency._inject_irq(radio, concurrency.IRQ_RX_DONE)
        await concurrency._wait_condition(lambda: len(received) == 2, timeout=0.5)
        assert received == [b"old!", b"next"]
    finally:
        radio._initialized = False
        task.cancel()
        with contextlib.suppress(asyncio.CancelledError):
            await task
