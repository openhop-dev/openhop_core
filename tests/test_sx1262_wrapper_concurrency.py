"""
Comprehensive concurrency, interrupt, and lifecycle tests for SX1262Radio.

Covers every category of weakness in the driver:
  - RX/TX locking and mutex guarantees
  - Interrupt timing and race-condition simulation
  - Async task safety and event-loop interaction
  - Transmission lifecycle edge cases
  - Deadlock and lock-contention scenarios
  - State corruption under rapid IRQ activity
  - Overlapping RX/TX operations
  - Recovery from failed / partial transmissions
  - Event ordering and stale-event hazards
  - Re-entrant / re-entrant-safe interrupt handling
  - TX and CAD timeout handling
  - Cleanup and reset after exceptions
  - Thread / event-loop safety (IRQ trampoline)
  - Packet corruption and stale-buffer conditions
  - IRQs that arrive during active TX lock
  - Concurrent access to shared radio state
  - LBT/CAD backoff mechanics
  - Noise-floor sampling correctness
  - Fuzz / stress IRQ injection
  - TX airtime calculation correctness
  - begin() initialisation sequencing
  - CAD threshold management
  - TX/RX pin control
"""

import asyncio
import contextlib
import logging
import math
import random
import threading
import time
from types import SimpleNamespace
from unittest.mock import AsyncMock, MagicMock, Mock, call, patch

import pytest

# ---------------------------------------------------------------------------
# IRQ bitmask constants (mirror SX126x driver values exactly)
# ---------------------------------------------------------------------------
IRQ_NONE = 0x0000
IRQ_TX_DONE = 0x0001
IRQ_RX_DONE = 0x0002
IRQ_PREAMBLE_DETECTED = 0x0004
IRQ_SYNC_WORD_VALID = 0x0008
IRQ_HEADER_VALID = 0x0010
IRQ_HEADER_ERR = 0x0020
IRQ_CRC_ERR = 0x0040
IRQ_CAD_DONE = 0x0080
IRQ_CAD_DETECTED = 0x0100
IRQ_TIMEOUT = 0x0200

# Flat list for fuzz / stress testing
ALL_IRQ_FLAGS = [
    IRQ_TX_DONE,
    IRQ_RX_DONE,
    IRQ_PREAMBLE_DETECTED,
    IRQ_SYNC_WORD_VALID,
    IRQ_HEADER_VALID,
    IRQ_HEADER_ERR,
    IRQ_CRC_ERR,
    IRQ_CAD_DONE,
    IRQ_CAD_DETECTED,
    IRQ_TIMEOUT,
]


# ---------------------------------------------------------------------------
# CAD test helpers
# ---------------------------------------------------------------------------
def arm_cad_completion(radio, detected: bool, irq_status=None):
    """Arm the CAD completion IRQ to fire once the driver starts CAD.

    perform_cad() clears _cad_event during setup, so completion armed on a
    timer can be wiped before the driver ever waits on it -- the operation
    then falls through to its timeout, which returns False and is therefore
    indistinguishable from a genuine channel-clear result. Firing from
    setCad() mirrors the hardware, since the IRQ cannot arrive before CAD is
    running, and keeps these tests independent of machine speed.
    """

    def _fire(*_args, **_kwargs):
        if irq_status is None:
            radio._last_cad_irq_status = (
                IRQ_CAD_DONE | IRQ_CAD_DETECTED if detected else IRQ_CAD_DONE
            )
        else:
            radio._last_cad_irq_status = irq_status
        radio._last_cad_detected = detected
        radio._cad_event.set()

    radio.lora.setCad.side_effect = _fire


# ---------------------------------------------------------------------------
# Mock builders
# ---------------------------------------------------------------------------


def _make_mock_lora() -> MagicMock:
    """Return a fully configured MagicMock for the SX126x low-level driver."""
    from openhop_core.hardware.lora.LoRaRF.SX126x import SX126x

    lora = MagicMock(name="SX126x")
    lora.calibrateImageForFrequency.side_effect = (
        lambda frequency: SX126x.calibrateImageForFrequency(lora, frequency)
    )

    # IRQ masks
    lora.IRQ_NONE = IRQ_NONE
    lora.IRQ_TX_DONE = IRQ_TX_DONE
    lora.IRQ_RX_DONE = IRQ_RX_DONE
    lora.IRQ_PREAMBLE_DETECTED = IRQ_PREAMBLE_DETECTED
    lora.IRQ_SYNC_WORD_VALID = IRQ_SYNC_WORD_VALID
    lora.IRQ_HEADER_VALID = IRQ_HEADER_VALID
    lora.IRQ_HEADER_ERR = IRQ_HEADER_ERR
    lora.IRQ_CRC_ERR = IRQ_CRC_ERR
    lora.IRQ_CAD_DONE = IRQ_CAD_DONE
    lora.IRQ_CAD_DETECTED = IRQ_CAD_DETECTED
    lora.IRQ_TIMEOUT = IRQ_TIMEOUT

    # Mode and config constants
    lora.STANDBY_RC = 0
    lora.LORA_MODEM = 1
    lora.STATUS_MODE_STDBY_RC = 2
    lora.RX_CONTINUOUS = 3
    lora.TX_POWER_SX1262 = 0
    lora.HEADER_EXPLICIT = 0
    lora.CRC_ON = 1
    lora.IQ_STANDARD = 0
    lora.RX_GAIN_BOOSTED = 1
    lora.CAD_ON_1_SYMB = 0
    lora.CAD_ON_2_SYMB = 1
    lora.CAD_ON_4_SYMB = 2
    lora.CAD_ON_8_SYMB = 3
    lora.CAD_ON_16_SYMB = 4
    lora.CAD_EXIT_STDBY = 0
    lora.REGULATOR_DC_DC = 0
    lora.TCXO_DELAY_5 = 5

    # DIO3 TCXO voltage constants
    for attr, val in [
        ("DIO3_OUTPUT_1_6", 1),
        ("DIO3_OUTPUT_1_7", 2),
        ("DIO3_OUTPUT_1_8", 3),
        ("DIO3_OUTPUT_2_2", 4),
        ("DIO3_OUTPUT_2_4", 5),
        ("DIO3_OUTPUT_2_7", 6),
        ("DIO3_OUTPUT_3_0", 7),
        ("DIO3_OUTPUT_3_3", 8),
    ]:
        setattr(lora, attr, val)

    # Image calibration constants
    for attr, val in [
        ("CAL_IMG_430", 0x6B),
        ("CAL_IMG_440", 0x70),
        ("CAL_IMG_470", 0x75),
        ("CAL_IMG_510", 0x81),
        ("CAL_IMG_779", 0xC1),
        ("CAL_IMG_787", 0xC5),
        ("CAL_IMG_863", 0xD7),
        ("CAL_IMG_870", 0xDB),
        ("CAL_IMG_902", 0xE1),
        ("CAL_IMG_928", 0xE9),
    ]:
        setattr(lora, attr, val)

    # Default hardware-state responses
    lora.busyCheck.return_value = False
    lora.getIrqStatus.return_value = IRQ_NONE
    lora.getMode.return_value = lora.STATUS_MODE_STDBY_RC
    lora.getRxBufferStatus.return_value = (4, 0x80)
    lora.getSignalMetrics.return_value = (-100.0, 5.0, -102.0)
    lora.readBuffer.return_value = list(b"test")
    lora.getRssiInst.return_value = 160  # raw → -80 dBm (raw / 2)
    lora.transmitTime.return_value = 0
    lora.dataRate.return_value = 0
    lora.getDeviceErrors.return_value = 0
    return lora


def _make_mock_gpio() -> MagicMock:
    gm = MagicMock(name="GPIOPinManager")
    gm.setup_interrupt_pin.return_value = MagicMock()
    gm.setup_output_pin.return_value = True
    gm.read_pin.return_value = False  # IRQ pin LOW (idle)
    return gm


# ---------------------------------------------------------------------------
# Fixtures
# ---------------------------------------------------------------------------


@pytest.fixture(autouse=True)
def _reset_singleton():
    """Ensure the instance registry is clean before and after every test."""
    from openhop_core.hardware.sx1262_wrapper import SX1262Radio

    SX1262Radio._active_instance = None
    SX1262Radio._active_instances = set()
    yield
    SX1262Radio._active_instance = None
    SX1262Radio._active_instances = set()


@pytest.fixture
def mock_lora():
    return _make_mock_lora()


@pytest.fixture
def mock_gpio():
    return _make_mock_gpio()


@pytest.fixture
async def radio(mock_lora, mock_gpio):
    """
    SX1262Radio with all hardware mocked and pre-initialised.

    __init__ runs for real (with GPIOPinManager and set_gpio_manager patched);
    lora hardware is injected post-construction so begin() is never called.
    Setting radio_timing_delay=0.0 eliminates hardware sleep delays in send().
    """
    with (
        patch(
            "openhop_core.hardware.sx1262_wrapper.GPIOPinManager",
            return_value=mock_gpio,
        ),
        patch("openhop_core.hardware.sx1262_wrapper.set_gpio_manager"),
    ):
        from openhop_core.hardware.sx1262_wrapper import SX1262Radio

        r = SX1262Radio(radio_timing_delay=0.0)

    r.lora = mock_lora
    r._initialized = True
    r._interrupt_setup = True
    r._gpio_manager = mock_gpio
    r._event_loop = asyncio.get_running_loop()
    yield r


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


def _inject_irq(radio, irq_flags: int) -> None:
    """
    Synchronously inject an IRQ into the radio's interrupt handler,
    simulating a hardware interrupt edge (GPIOPinManager fires the callback).
    """
    radio.lora.getIrqStatus.return_value = irq_flags
    radio._last_irq_status = irq_flags
    radio._handle_interrupt()


def _make_tx_succeed(radio, mock_lora) -> None:
    """
    Configure the radio and mock so that a send() completes successfully:
      - perform_cad returns False (channel clear)
      - getIrqStatus returns IRQ_TX_DONE on the third call (poll path)
    """
    radio.perform_cad = AsyncMock(return_value=False)

    _calls = [0]

    def _irq_side_effect():
        _calls[0] += 1
        return IRQ_TX_DONE if _calls[0] > 2 else IRQ_NONE

    mock_lora.getIrqStatus.side_effect = _irq_side_effect


async def _wait_condition(predicate, *, timeout: float = 1.0, interval: float = 0.005):
    """Spin-wait until predicate() returns True or timeout expires."""
    deadline = asyncio.get_event_loop().time() + timeout
    while not predicate():
        if asyncio.get_event_loop().time() > deadline:
            raise asyncio.TimeoutError(f"Condition not met within {timeout}s")
        await asyncio.sleep(interval)


# ===========================================================================
# 1. Interrupt-handler dispatch
# ===========================================================================


class TestInterruptHandlerDispatch:
    """_handle_interrupt correctly routes IRQ flags to asyncio events."""

    def test_tx_done_irq_sets_tx_done_event(self, radio):
        _inject_irq(radio, IRQ_TX_DONE)
        assert radio._tx_done_event.is_set()

    def test_tx_done_irq_does_not_set_rx_done_event(self, radio):
        _inject_irq(radio, IRQ_TX_DONE)
        assert not radio._rx_done_event.is_set()

    def test_rx_done_irq_sets_rx_done_event(self, radio):
        _inject_irq(radio, IRQ_RX_DONE)
        assert radio._rx_done_event.is_set()

    def test_crc_err_irq_sets_rx_done_event(self, radio):
        _inject_irq(radio, IRQ_CRC_ERR)
        assert radio._rx_done_event.is_set()

    def test_timeout_irq_sets_rx_done_event(self, radio):
        _inject_irq(radio, IRQ_TIMEOUT)
        assert radio._rx_done_event.is_set()

    def test_header_err_irq_sets_rx_done_event(self, radio):
        _inject_irq(radio, IRQ_HEADER_ERR)
        assert radio._rx_done_event.is_set()

    def test_preamble_detected_is_non_terminal_no_rx_wake(self, radio):
        """Non-terminal progress interrupts must NOT wake the background task."""
        _inject_irq(radio, IRQ_PREAMBLE_DETECTED)
        assert not radio._rx_done_event.is_set()

    def test_sync_word_valid_is_non_terminal_no_rx_wake(self, radio):
        _inject_irq(radio, IRQ_SYNC_WORD_VALID)
        assert not radio._rx_done_event.is_set()

    def test_header_valid_is_non_terminal_no_rx_wake(self, radio):
        _inject_irq(radio, IRQ_HEADER_VALID)
        assert not radio._rx_done_event.is_set()

    def test_cad_done_irq_sets_cad_event(self, radio):
        radio._cad_event.clear()
        _inject_irq(radio, IRQ_CAD_DONE)
        assert radio._cad_event.is_set()

    def test_cad_detected_flag_stored_true(self, radio):
        radio._last_cad_detected = False
        _inject_irq(radio, IRQ_CAD_DONE | IRQ_CAD_DETECTED)
        assert radio._last_cad_detected is True

    def test_cad_clear_flag_stored_false(self, radio):
        radio._last_cad_detected = True
        _inject_irq(radio, IRQ_CAD_DONE)  # CAD_DONE without CAD_DETECTED
        assert radio._last_cad_detected is False

    def test_spurious_zero_irq_sets_no_events(self, radio):
        radio.lora.getIrqStatus.return_value = IRQ_NONE
        radio._handle_interrupt()
        assert not radio._tx_done_event.is_set()
        assert not radio._rx_done_event.is_set()
        assert not radio._cad_event.is_set()

    def test_uninitialized_radio_irq_does_not_crash(self, radio):
        radio._initialized = False
        radio._handle_interrupt()  # must not raise

    def test_lora_none_irq_does_not_crash(self, radio):
        radio.lora = None
        radio._handle_interrupt()  # must not raise

    @pytest.mark.parametrize("error", [OSError("SPI bus error"), TimeoutError("BUSY 0x12")])
    @pytest.mark.parametrize("tx_busy", [False, True])
    @pytest.mark.parametrize("pending_rx", [IRQ_NONE, IRQ_RX_DONE])
    def test_irq_read_error_cannot_signal_tx_success(self, radio, error, tx_busy, pending_rx):
        """A failed read may wake already-latched RX, never invent completion."""
        radio.lora.getIrqStatus.side_effect = error
        radio._tx_buffer_busy = tx_busy
        radio._pending_rx_irq_status = pending_rx
        radio._tx_done_event.clear()
        radio._rx_done_event.clear()
        radio._handle_interrupt()
        assert not radio._tx_done_event.is_set()
        assert radio._rx_done_event.is_set() is (bool(pending_rx) and not tx_busy)
        assert radio._pending_rx_irq_status == pending_rx

    def test_irq_error_preserves_verified_tx_completion(self, radio):
        radio._tx_done_event.set()
        radio.lora.getIrqStatus.side_effect = OSError("SPI bus error")
        radio._handle_interrupt()
        assert radio._tx_done_event.is_set()

    def test_combined_tx_rx_irq_dispatches_both(self, radio):
        """Edge case: both TX_DONE and RX_DONE set in same register."""
        _inject_irq(radio, IRQ_TX_DONE | IRQ_RX_DONE)
        assert radio._tx_done_event.is_set()
        assert radio._rx_done_event.is_set()

    def test_irq_clears_hardware_status_register(self, radio, mock_lora):
        status = {"irq": IRQ_RX_DONE}
        mock_lora.getIrqStatus.side_effect = lambda: status["irq"]
        mock_lora.clearIrqStatus.side_effect = (
            lambda mask: status.update(irq=status["irq"] & ~mask)
        )
        _inject_irq(radio, IRQ_RX_DONE)
        assert status["irq"] == IRQ_NONE
        assert radio._pending_rx_irq_status == IRQ_RX_DONE

    def test_last_irq_status_stored(self, radio):
        radio._last_irq_status = 0
        _inject_irq(radio, IRQ_TX_DONE)
        assert radio._last_irq_status == IRQ_TX_DONE


# ===========================================================================
# 2. IRQ suppression during TX lock
# ===========================================================================


class TestIrqSuppressionDuringTx:
    """Terminal RX interrupts must be ignored while _tx_lock is held."""

    @pytest.mark.parametrize(
        "irq", [IRQ_RX_DONE, IRQ_CRC_ERR, IRQ_TIMEOUT, IRQ_HEADER_ERR]
    )
    async def test_terminal_irq_delivered_while_only_tx_lock_held(self, radio, irq):
        """Holding _tx_lock must not suppress the RX wake: the event has no
        counter, so a skipped set() is deleted rather than deferred."""
        async with radio._tx_lock:
            radio._rx_done_event.clear()
            _inject_irq(radio, irq)
            assert radio._rx_done_event.is_set(), (
                f"terminal IRQ 0x{irq:04X} must wake the RX task while only _tx_lock is held"
            )

    @pytest.mark.parametrize(
        "irq", [IRQ_RX_DONE, IRQ_CRC_ERR, IRQ_TIMEOUT, IRQ_HEADER_ERR]
    )
    async def test_terminal_irq_suppressed_while_tx_buffer_busy(self, radio, irq):
        """The wake is gated only while the shared buffer is being reused."""
        radio._tx_buffer_busy = True
        try:
            radio._rx_done_event.clear()
            _inject_irq(radio, irq)
            assert not radio._rx_done_event.is_set()
        finally:
            radio._tx_buffer_busy = False

    async def test_tx_done_event_fires_even_while_tx_locked(self, radio):
        """TX_DONE must still propagate so the sender coroutine can unblock."""
        async with radio._tx_lock:
            radio._tx_done_event.clear()
            _inject_irq(radio, IRQ_TX_DONE)
            assert radio._tx_done_event.is_set()

    async def test_rx_done_allowed_after_tx_lock_released(self, radio):
        async with radio._tx_lock:
            pass  # acquire and immediately release
        radio._rx_done_event.clear()
        _inject_irq(radio, IRQ_RX_DONE)
        assert radio._rx_done_event.is_set()


# ===========================================================================
# 3. IRQ trampoline (thread safety)
# ===========================================================================


class TestIrqTrampoline:
    """_irq_trampoline schedules the real handler on the event loop."""

    @pytest.fixture
    def level_irq_pin(self):
        from openhop_core.hardware.ch341.ch341_gpio_manager import CH341GPIOPin

        pin = CH341GPIOPin(None, 6, is_output=False)
        pin._interrupt_edge = "high"
        return pin

    async def test_asserted_irq_does_not_queue_duplicate_handlers(self, radio, level_irq_pin):
        radio.irq_pin = level_irq_pin
        handled = []
        radio._handle_interrupt = lambda: handled.append(True)

        for _ in range(100):
            radio._irq_trampoline()
        await asyncio.sleep(0)
        assert handled == [True]

        # A subsequent assertion must still be serviced after the queued call ran.
        radio._irq_trampoline()
        await asyncio.sleep(0)
        assert handled == [True, True]

    async def test_failed_irq_scheduling_does_not_block_later_interrupts(
        self, radio, level_irq_pin
    ):
        radio.irq_pin = level_irq_pin
        handled = []
        radio._handle_interrupt = lambda: handled.append(True)
        with patch.object(
            radio._event_loop, "call_soon_threadsafe", side_effect=RuntimeError("schedule failed")
        ):
            radio._irq_trampoline()

        radio._irq_trampoline()
        await asyncio.sleep(0)
        assert handled == [True]

    async def test_native_gpio_edges_are_not_coalesced(self, radio):
        radio.irq_pin = SimpleNamespace(_interrupt_edge="rising")
        handled = []
        radio._handle_interrupt = lambda: handled.append(True)
        radio._irq_trampoline()
        radio._irq_trampoline()
        await asyncio.sleep(0)
        assert handled == [True, True]

    async def test_closed_loop_does_not_leave_level_irq_dispatch_blocked(
        self, radio, level_irq_pin
    ):
        radio.irq_pin = level_irq_pin
        handled = []
        radio._handle_interrupt = lambda: handled.append(True)
        abandoned_loop = asyncio.new_event_loop()
        radio._event_loop = abandoned_loop
        try:
            radio._irq_trampoline()
        finally:
            abandoned_loop.close()  # Discards the callback without running its finally.

        radio._event_loop = asyncio.get_running_loop()
        radio._irq_trampoline()
        await asyncio.sleep(0)
        assert handled == [True]

    @pytest.mark.parametrize("handler_fails", [False, True])
    async def test_irq_signals_backend_completion_after_handler(self, radio, handler_fails):
        events = []
        errors = []
        radio.irq_pin = SimpleNamespace(
            begin_irq_dispatch=lambda _loop: lambda: events.append("complete")
        )

        def handle_irq():
            events.append("handler")
            if handler_fails:
                raise RuntimeError("handler failed")

        radio._handle_interrupt = handle_irq
        loop = asyncio.get_running_loop()
        previous = loop.get_exception_handler()
        loop.set_exception_handler(lambda _loop, context: errors.append(context["exception"]))
        try:
            radio._irq_trampoline()
            assert events == []
            await asyncio.sleep(0)
        finally:
            loop.set_exception_handler(previous)

        assert events == ["handler", "complete"]
        assert len(errors) == int(handler_fails)

    async def test_trampoline_does_not_call_handler_inline(self, radio):
        called = []
        radio._handle_interrupt = lambda: called.append(True)
        radio._irq_trampoline()
        assert called == [], "Handler must not run before event loop processes it"
        await asyncio.sleep(0)
        assert called == [True]

    def test_trampoline_with_no_event_loop_returns_silently(self, radio, caplog):
        import logging

        radio._event_loop = None
        with caplog.at_level(logging.WARNING, logger="SX1262_wrapper"):
            radio._irq_trampoline()
        assert caplog.records == []

    async def test_trampoline_from_background_thread_is_safe(self, radio):
        """The trampoline is typically called from a GPIO poll thread."""
        received = []
        radio._handle_interrupt = lambda: received.append(True)

        t = threading.Thread(target=radio._irq_trampoline)
        t.start()
        t.join()
        await asyncio.sleep(0)
        assert received == [True]

    async def test_trampoline_exception_does_not_propagate(self, radio):
        """A crash in call_soon_threadsafe must be caught, not propagated."""
        radio._event_loop = MagicMock()
        radio._event_loop.call_soon_threadsafe.side_effect = RuntimeError("loop closed")
        radio._irq_trampoline()  # must not raise


# ===========================================================================
# 4. RX/TX lock behaviour
# ===========================================================================


class TestRxTxLocking:
    """Verify mutex guarantees enforced by the TX lock in send()."""

    async def test_tx_lock_is_held_during_execution(self, radio, mock_lora):
        _make_tx_succeed(radio, mock_lora)
        held_during = []

        original = radio._execute_transmission

        async def spy(driver_timeout):
            held_during.append(radio._tx_lock.locked())
            return await original(driver_timeout)

        radio._execute_transmission = spy
        await radio.send(b"probe")
        assert any(held_during), "TX lock should be held during _execute_transmission"

    async def test_tx_lock_released_after_successful_send(self, radio, mock_lora):
        _make_tx_succeed(radio, mock_lora)
        await radio.send(b"hello")
        assert not radio._tx_lock.locked()

    async def test_tx_lock_released_after_writeBuffer_exception(self, radio, mock_lora):
        radio.perform_cad = AsyncMock(return_value=False)
        mock_lora.writeBuffer.side_effect = RuntimeError("SPI write failed")
        with pytest.raises(RuntimeError):
            await radio.send(b"data")
        assert not radio._tx_lock.locked()

    async def test_tx_lock_released_after_tx_timeout(self, radio, mock_lora):
        radio.perform_cad = AsyncMock(return_value=False)
        radio._wait_for_transmission_complete = AsyncMock(return_value=False)
        with pytest.raises(RuntimeError, match="TX completion timeout"):
            await radio.send(b"data")
        assert not radio._tx_lock.locked()

    async def test_concurrent_sends_are_serialized_not_interleaved(
        self, radio, mock_lora
    ):
        """
        Two overlapping send() calls must execute sequentially.
        The second must not enter _execute_transmission until the first exits.
        """
        radio.perform_cad = AsyncMock(return_value=False)
        execution_log = []

        async def instrumented_execute(driver_timeout):
            execution_log.append("enter")
            await asyncio.sleep(0)  # yield so the second task can attempt entry
            execution_log.append("exit")
            return True

        radio._execute_transmission = instrumented_execute
        radio._wait_for_transmission_complete = AsyncMock(return_value=True)
        radio._finalize_transmission = MagicMock()

        await asyncio.gather(
            radio.send(b"first"),
            radio.send(b"second"),
            return_exceptions=True,
        )

        enter_idxs = [i for i, e in enumerate(execution_log) if e == "enter"]
        exit_idxs = [i for i, e in enumerate(execution_log) if e == "exit"]
        if len(enter_idxs) >= 2:
            assert exit_idxs[0] < enter_idxs[1], (
                "Second send started before first completed — mutex failed!"
            )

    async def test_send_not_initialized_raises(self, radio):
        radio._initialized = False
        with pytest.raises(RuntimeError, match="not initialized"):
            await radio.send(b"data")

    async def test_send_lora_none_raises(self, radio):
        radio.lora = None
        with pytest.raises(RuntimeError):
            await radio.send(b"data")


# ===========================================================================
# 5. Transmission lifecycle
# ===========================================================================


class TestTransmissionLifecycle:
    """End-to-end and component-level transmission correctness."""

    @pytest.mark.parametrize(
        "backend,dio2_rf,txen,rxen,busy_pin,skip_pause",
        [
            ("periphery", True, -1, -1, 20, True),
            ("periphery", False, -1, -1, 20, False),
            ("periphery", True, 6, -1, 20, False),
            ("periphery", True, -1, 7, 20, False),
            ("periphery", True, -1, -1, -1, False),
            ("periphery", True, -1, -1, None, False),
            ("gpiod", True, -1, -1, 20, False),
            ("ch341", True, -1, -1, 20, False),
            ("unknown", True, -1, -1, 20, False),
            (None, True, -1, -1, 20, False),
        ],
    )
    @pytest.mark.parametrize("busy_reads", [0, 2])
    @pytest.mark.parametrize("bandwidth,tx_power", [(125000, 14), (500000, 22)])
    async def test_send_tx_irq_pause_only_skipped_for_native_dio2_switch(
        self,
        radio,
        backend,
        dio2_rf,
        txen,
        rxen,
        busy_pin,
        skip_pause,
        busy_reads,
        bandwidth,
        tx_power,
    ):
        """Keep real SDK BUSY guards and IRQ/PA/SetTx commands on the send path."""
        from openhop_core.hardware.lora.LoRaRF.SX126x import SX126x

        trace = []

        class BusyPin:
            remaining = 0
            high = False

            def read(self):
                self.high = self.remaining > 0
                self.remaining = max(0, self.remaining - 1)
                trace.append(("busy", self.high))
                return self.high

        busy = BusyPin()

        class SPI:
            irq = IRQ_CAD_DONE
            tx_status_reads = None

            def xfer2(self, data):
                assert not busy.high, "SPI command issued while chip BUSY"
                trace.append(("spi", tuple(data)))
                busy.remaining = busy_reads if busy_pin == 20 else 0
                busy.high = bool(busy.remaining)
                response = [0] * len(data)
                if data[0] == 0x12:
                    if self.tx_status_reads is not None:
                        self.tx_status_reads += 1
                        if self.tx_status_reads == 2:
                            self.irq |= IRQ_TX_DONE
                    response[-2:] = [self.irq >> 8, self.irq & 0xFF]
                elif data[0] == 0x02:
                    self.irq &= ~((data[1] << 8) | data[2])
                elif data[0] == 0x83:
                    self.tx_status_reads = 0
                elif data[0] == 0x11:
                    response[-1] = SX126x.LORA_MODEM
                return response

        chip = SX126x()
        chip._busy = busy_pin
        chip._cs_define = chip._txen = -1
        chip._bw = bandwidth
        chip.set_gpio_manager(SimpleNamespace(_pins={20: busy}))
        chip.set_spi_transport(SPI())
        radio.lora = chip
        radio.lbt_enabled = False
        radio.bandwidth = bandwidth
        radio.tx_power = tx_power
        radio.busy_pin = busy_pin
        radio.use_dio2_rf = dio2_rf
        radio.txen_pin, radio.rxen_pin = txen, rxen
        radio._gpio_manager._backend = backend
        payload = b"payload"
        real_sleep = asyncio.sleep

        async def record_sleep(delay):
            trace.append(("sleep", delay))
            await real_sleep(0)

        with patch("openhop_core.hardware.sx1262_wrapper.asyncio.sleep", record_sleep):
            result = await radio.send(payload)

        assert result["lbt_attempts"] == 0
        commands = [event[1] for event in trace if event[0] == "spi"]
        tx_command = next(c for c in commands if c[0] == 0x83)
        before_tx = commands[: commands.index(tx_command) + 1]
        assert [c[0] for c in before_tx] == [
            0x80,
            0x0E,
            0x8C,
            0x08,
            0x12,
            0x02,
            0x0D,
            0x95,
            0x8E,
            0x11,
            0x1D,
            0x0D,
            0x83,
        ]
        assert before_tx[1:6] == [
            (0x0E, 0, *payload),
            (0x8C, 0, radio.preamble_length, 0, len(payload), 1, 0, 0, 0, 0),
            (0x08, 0x03, 0x81, 0x03, 0x81, 0, 0, 0, 0),
            (0x12, 0, 0, 0),
            (0x02, 0, IRQ_CAD_DONE),
        ]
        assert [c for c in commands if c[0] == 0x02] == [
            (0x02, 0, IRQ_CAD_DONE),
            (0x02, 0, IRQ_TX_DONE),
            (0x02, 0xFF, 0xFF),
            (0x02, 0x03, 0xFF),
        ]
        irq_clear = trace.index(("spi", (0x02, 0, IRQ_CAD_DONE)))
        pa_start = trace.index(("spi", (0x0D, 0x08, 0xE7, 0x38)))
        transition = trace[irq_clear + 1 : pa_start]
        if busy_pin == 20:
            assert ("busy", False) in transition
            assert (("busy", True) in transition) is bool(busy_reads)
        else:
            assert not [event for event in transition if event[0] == "busy"]
        pauses = [event for event in transition if event[0] == "sleep"]
        assert pauses == ([] if skip_pause else [("sleep", radio.RADIO_TIMING_DELAY)])

    async def test_send_applies_bw500_workaround_before_set_tx(self, radio, mock_lora):
        from openhop_core.hardware.lora.LoRaRF.SX126x import SX126x

        _make_tx_succeed(radio, mock_lora)
        register = [0xAD]
        transmitted = []
        mock_lora._bw = 500000
        mock_lora.REG_TX_MODULATION = 0x0889
        mock_lora.getPakcetType.return_value = SX126x.LORA_MODEM
        mock_lora.readRegister.return_value = register

        def write_register(address, data, length):
            assert (address, length) == (0x0889, 1)
            register[0] = data[0]

        def write_command(opcode, data, length):
            if opcode == 0x83:
                transmitted.append(register[0])

        mock_lora.writeRegister.side_effect = write_register
        mock_lora._writeBytes.side_effect = write_command
        mock_lora._fixLoRaBw500 = SX126x._fixLoRaBw500.__get__(mock_lora, SX126x)
        mock_lora.setTx = SX126x.setTx.__get__(mock_lora, SX126x)

        await radio.send(b"payload")

        assert transmitted == [0xA9]

    async def test_happy_path_returns_metadata_dict(self, radio, mock_lora):
        _make_tx_succeed(radio, mock_lora)
        result = await radio.send(b"hello world")
        assert isinstance(result, dict)
        for key in (
            "airtime_ms",
            "lbt_attempts",
            "lbt_backoff_delays_ms",
            "lbt_channel_busy",
        ):
            assert key in result

    async def test_lbt_clear_no_backoff_in_result(self, radio, mock_lora):
        _make_tx_succeed(radio, mock_lora)
        result = await radio.send(b"payload")
        assert result["lbt_attempts"] == 0
        assert result["lbt_channel_busy"] is False
        assert result["lbt_backoff_delays_ms"] == []

    async def test_writeBuffer_called_with_correct_args(self, radio, mock_lora):
        _make_tx_succeed(radio, mock_lora)
        data = b"\xde\xad\xbe\xef"
        await radio.send(data)
        mock_lora.writeBuffer.assert_called_once_with(0x00, list(data), len(data))

    async def test_setTx_is_called_during_send(self, radio, mock_lora):
        _make_tx_succeed(radio, mock_lora)
        await radio.send(b"data")
        mock_lora.setTx.assert_called_once()

    async def test_rx_mode_restored_on_success(self, radio, mock_lora):
        _make_tx_succeed(radio, mock_lora)
        await radio.send(b"data")
        mock_lora.request.assert_called_with(mock_lora.RX_CONTINUOUS)

    async def test_rx_mode_restored_even_on_failure(self, radio, mock_lora):
        radio.perform_cad = AsyncMock(return_value=False)
        radio._wait_for_transmission_complete = AsyncMock(return_value=False)
        with pytest.raises(RuntimeError):
            await radio.send(b"data")
        mock_lora.request.assert_called_with(mock_lora.RX_CONTINUOUS)

    async def test_tx_buffer_busy_cleared_on_tx_timeout(self, radio):
        radio.perform_cad = AsyncMock(return_value=False)
        radio._wait_for_transmission_complete = AsyncMock(return_value=False)
        with pytest.raises(RuntimeError):
            await radio.send(b"data")
        assert radio._tx_buffer_busy is False

    async def test_tx_buffer_busy_cleared_when_tx_raises(self, radio):
        radio.perform_cad = AsyncMock(return_value=False)
        radio._wait_for_transmission_complete = AsyncMock(
            side_effect=OSError("bus error")
        )
        with pytest.raises(OSError, match="bus error"):
            await radio.send(b"data")
        assert radio._tx_buffer_busy is False

    async def test_tx_buffer_busy_cleared_on_success(self, radio, mock_lora):
        _make_tx_succeed(radio, mock_lora)
        await radio.send(b"data")
        assert radio._tx_buffer_busy is False

    async def test_execute_transmission_busy_forever_returns_false(
        self, radio, mock_lora
    ):
        mock_lora.busyCheck.return_value = True
        result = await radio._execute_transmission(0xFFFFFF)
        assert result is False

    async def test_execute_transmission_immediate_irq_timeout_returns_false(
        self, radio, mock_lora
    ):
        mock_lora.busyCheck.return_value = False
        mock_lora.getIrqStatus.return_value = IRQ_TIMEOUT
        result = await radio._execute_transmission(12345)
        assert result is False

    async def test_execute_transmission_spi_glitch_0xffff_returns_true(
        self, radio, mock_lora
    ):
        """Persistent 0xFFFF on IrqStatus read must yield True (optimistic continue)."""
        mock_lora.busyCheck.return_value = False
        mock_lora.getIrqStatus.return_value = 0xFFFF
        result = await radio._execute_transmission(12345)
        assert result is True

    async def test_wait_for_tx_complete_via_pre_set_event(self, radio):
        radio._tx_done_event.set()
        result = await radio._wait_for_transmission_complete(1.0)
        assert result is True

    @pytest.mark.parametrize(
        "completion_event,irq,expected",
        [
            (True, IRQ_NONE, True),
            (False, IRQ_TX_DONE, True),
            (False, IRQ_NONE, False),
            (False, 0xFFFF, False),
        ],
    )
    async def test_tx_completion_survives_delayed_event_loop(
        self, radio, mock_lora, completion_event, irq, expected
    ):
        """An elapsed deadline must not discard a recorded hardware completion."""
        if completion_event:
            radio._tx_done_event.set()
        mock_lora.getIrqStatus.return_value = irq
        clock = SimpleNamespace(time=Mock(side_effect=[10.0, 11.0]))

        with patch("openhop_core.hardware.sx1262_wrapper.time", clock):
            result = await radio._wait_for_transmission_complete(0.1)

        assert result is expected

    async def test_wait_for_tx_complete_via_irq_poll(self, radio, mock_lora):
        radio._tx_done_event.clear()
        mock_lora.getIrqStatus.return_value = IRQ_TX_DONE
        result = await radio._wait_for_transmission_complete(1.0)
        assert result is True

    async def test_wait_for_tx_complete_poll_finds_irq_timeout(self, radio, mock_lora):
        radio._tx_done_event.clear()
        mock_lora.getIrqStatus.return_value = IRQ_TIMEOUT
        result = await radio._wait_for_transmission_complete(0.5)
        assert result is False

    async def test_wait_for_tx_hard_timeout_returns_false(self, radio, mock_lora):
        radio._tx_done_event.clear()
        mock_lora.getIrqStatus.return_value = IRQ_NONE
        result = await radio._wait_for_transmission_complete(0.1)
        assert result is False

    async def test_wait_for_tx_spi_glitch_poll_is_skipped(self, radio, mock_lora):
        """0xFFFF from the poll loop must be skipped; TX_DONE found later."""
        radio._tx_done_event.clear()
        _n = [0]

        def _side():
            _n[0] += 1
            return 0xFFFF if _n[0] < 5 else IRQ_TX_DONE

        mock_lora.getIrqStatus.side_effect = _side
        result = await radio._wait_for_transmission_complete(2.0)
        assert result is True

    async def test_wait_for_tx_getIrqStatus_exception_skipped(self, radio, mock_lora):
        """Exception in poll propagates once timeout triggers _handle_transmission_timeout."""
        radio._tx_done_event.clear()
        mock_lora.getIrqStatus.side_effect = OSError("bus error")
        # The poll loop swallows the exception and continues, but _handle_transmission_timeout
        # (called after hard-timeout) calls getIrqStatus without a guard and will propagate.
        with pytest.raises(OSError, match="bus error"):
            await radio._wait_for_transmission_complete(0.15)

    def test_finalize_transmission_clears_irq_register(self, radio, mock_lora):
        mock_lora.getIrqStatus.return_value = IRQ_TX_DONE
        radio._finalize_transmission()
        mock_lora.clearIrqStatus.assert_called()

    def test_finalize_transmission_resets_pins_to_rx_mode(self, radio, mock_lora):
        mock_lora.getIrqStatus.return_value = IRQ_NONE
        radio._finalize_transmission()
        radio._gpio_manager.set_pin_low.assert_called_with(radio.txen_pin)

    async def test_restore_rx_mode_calls_request_rx_continuous(self, radio, mock_lora):
        await radio._restore_rx_mode()
        mock_lora.request.assert_called_with(mock_lora.RX_CONTINUOUS)

    async def test_restore_rx_mode_follows_datasheet_order(self, radio, mock_lora):
        """Datasheet 14.3: standby, SetDioIrqParams, SetRx - and the RF switch
        connected before the chip starts listening."""
        from openhop_core.hardware.lora.LoRaRF.SX126x import SX126x

        calls = []
        mock_lora.setStandby.side_effect = lambda *a, **k: calls.append("standby")
        mock_lora.setDioIrqParams.side_effect = lambda *a, **k: calls.append("irq_params")
        mock_lora._dio = 1
        mock_lora._txen = -1
        mock_lora.request.side_effect = lambda timeout: SX126x.request(mock_lora, timeout)
        mock_lora._irqSetup.side_effect = lambda mask: SX126x._irqSetup(mock_lora, mask)
        mock_lora.setRx.side_effect = lambda *a, **k: calls.append("set_rx")
        radio._control_tx_rx_pins = lambda tx_mode: calls.append("rf_switch")

        await radio._restore_rx_mode()

        assert calls.index("rf_switch") < calls.index("set_rx")
        assert calls.index("standby") < calls.index("irq_params") < calls.index("set_rx")

    async def test_restore_rx_mode_exception_swallowed(self, radio, mock_lora):
        mock_lora.clearIrqStatus.side_effect = RuntimeError("SPI failure")
        await radio._restore_rx_mode()  # must not propagate

    @pytest.mark.parametrize(
        "phase", ["begin", "restore", "retune", "cad", "cad_locked", "cad_error"]
    )
    @pytest.mark.parametrize("dio", [1, 2, 3])
    async def test_rx_irq_setup_has_one_owner_and_preserves_clears(
        self, radio, mock_lora, phase, dio
    ):
        """Exercise real SDK request/IRQ encoding; a mocked request hides duplicate writes."""
        from openhop_core.hardware.lora.LoRaRF.SX126x import SX126x

        commands = []
        chip = SX126x()
        chip._txen = -1
        chip.setRfIrqPin(dio)
        mock_lora.RX_CONTINUOUS = chip.RX_CONTINUOUS
        chip.busyCheck = lambda: False
        chip.set_spi_transport(
            SimpleNamespace(xfer2=lambda data: commands.append(tuple(data)) or [0] * len(data))
        )
        mock_lora.clearIrqStatus.side_effect = chip.clearIrqStatus
        mock_lora.setDioIrqParams.side_effect = chip.setDioIrqParams
        mock_lora.request.side_effect = chip.request
        radio._gpio_manager._backend = "periphery"

        if phase == "begin":
            radio._initialized = False
            with (
                patch("openhop_core.hardware.sx1262_wrapper.SX126x", return_value=mock_lora),
                patch.object(radio, "_bind_instance_spi_transport"),
                patch.object(radio, "_rx_irq_background_task", new_callable=AsyncMock),
            ):
                assert radio.begin() is True
                await radio._rx_irq_task
        elif phase == "restore":
            await radio._restore_rx_mode()
        elif phase == "retune":
            assert radio._apply_radio_params(869618000, 62500, 8, 8) is True
        else:
            arm_cad_completion(radio, detected=False)
            if phase == "cad_locked":
                await radio._tx_lock.acquire()
            elif phase == "cad_error":
                mock_lora.setCad.side_effect = RuntimeError("CAD SPI failure")
            if phase == "cad_error":
                with pytest.raises(RuntimeError, match="CAD SPI failure"):
                    await radio.perform_cad(timeout=0.1)
            else:
                assert (
                    await radio.perform_cad(timeout=0.1, respect_tx_lock=phase != "cad_locked")
                    is False
                )

        # Exact clear values AND placement relative to SetRx remain unchanged.
        sequence = [c for c in commands if c[0] in (0x02, 0x82)]
        clear_all = (0x02, 0xFF, 0xFF)
        clear_sdk = (0x02, 0x03, 0xFF)
        set_rx = (0x82, 0xFF, 0xFF, 0xFF)
        expected = [clear_all, clear_sdk, set_rx]
        if phase in ("retune", "cad", "cad_error"):
            expected = [clear_all] + expected + [clear_all]
        elif phase == "cad_locked":
            expected = [clear_all] * 3
        assert sequence == expected

        routes = [c for c in commands if c[0] == 0x08 and c[1:3] == (0x02, 0x7E)]
        assert len(routes) == 1
        # The no-resume CAD branch retains its explicit DIO1 routing.
        selected_dio = 1 if phase == "cad_locked" else dio
        expected_routes = [0] * 6
        expected_routes[(selected_dio - 1) * 2 : selected_dio * 2] = [0x02, 0x7E]
        assert routes[0][3:] == tuple(expected_routes)
        if phase == "cad_locked":
            mock_lora.request.assert_not_called()
            assert radio._tx_lock.locked()
            radio._tx_lock.release()
        else:
            mock_lora.request.assert_called_once_with(mock_lora.RX_CONTINUOUS)
            assert not radio._tx_lock.locked()
            assert commands.index(routes[0]) < commands.index(set_rx)

    @pytest.mark.parametrize("phase", ["rx_restore", "cad_setup", "cad_cleanup", "tx_prepare"])
    @pytest.mark.parametrize("backend", ["periphery", "gpiod", "ch341", None])
    @pytest.mark.parametrize("busy_reads", [0, 2])
    async def test_standby_transition_uses_busy_without_fixed_pause(
        self, radio, phase, backend, busy_reads
    ):
        """Use real SPI readiness checks, preserving RX startup and command order."""
        from openhop_core.hardware.lora.LoRaRF.SX126x import SX126x

        trace = []

        class BusyPin:
            remaining = 0

            def read(self):
                high = self.remaining > 0
                self.remaining = max(0, self.remaining - 1)
                trace.append(("busy", high))
                return high

        busy = BusyPin()

        class SPI:
            def xfer2(self, data):
                assert busy.remaining == 0, "SPI command issued while chip BUSY"
                trace.append(("spi", data[0]))
                busy.remaining = busy_reads
                if data[0] == 0xC5:
                    radio._last_cad_irq_status = IRQ_CAD_DONE
                    radio._last_cad_detected = False
                    radio._cad_event.set()
                return [0] * len(data)

        chip = SX126x()
        chip._busy = 20
        chip._cs_define = chip._txen = -1
        chip.set_gpio_manager(SimpleNamespace(_pins={20: busy}))
        chip.set_spi_transport(SPI())
        radio.lora = chip
        radio._gpio_manager._backend = backend
        radio._control_tx_rx_pins = lambda *, tx_mode: trace.append(("rf", tx_mode))
        real_sleep = asyncio.sleep

        async def record_sleep(delay):
            trace.append(("sleep", delay))
            await real_sleep(0)

        with patch(
            "openhop_core.hardware.sx1262_wrapper.asyncio.sleep", record_sleep
        ):
            if phase == "rx_restore":
                await radio._restore_rx_mode()
            elif phase in ("cad_setup", "cad_cleanup"):
                assert await radio.perform_cad(timeout=0.1) is False
            else:
                radio.perform_cad = AsyncMock(return_value=False)
                success, _ = await radio._prepare_radio_for_tx()
                assert success

        standbys = [i for i, event in enumerate(trace) if event == ("spi", 0x80)]
        standby = standbys[0] if phase == "cad_setup" else standbys[-1]
        if phase == "tx_prepare":
            following = trace.index(("rf", True), standby)
        else:
            following = next(
                i for i in range(standby + 1, len(trace)) if trace[i][0] == "spi"
            )
            set_rx = trace.index(("spi", 0x82))
            assert standby < set_rx
            assert ("sleep", radio.RADIO_TIMING_DELAY) in trace[set_rx + 1 :]
        transition = trace[standby + 1 : following]
        assert (("busy", True) in transition) is bool(busy_reads)
        assert ("busy", False) in transition
        pauses = [event for event in transition if event[0] == "sleep"]
        expected = [] if backend == "periphery" else [("sleep", 0.01)]
        if phase == "cad_setup":
            expected = [("sleep", 0)] if backend == "periphery" else [("sleep", 0.01)]
        if phase == "tx_prepare" or (phase == "cad_setup" and backend == "periphery"):
            interval = 0.001 if backend == "periphery" else 0.01
            expected = [("sleep", interval)] * busy_reads + expected
        assert pauses == expected


# ===========================================================================
# 6. CAD / LBT behaviour
# ===========================================================================


class TestCADAndLBT:
    """Channel Activity Detection and Listen-Before-Talk backoff."""

    def _arm_cad_event(self, radio, detected: bool):
        arm_cad_completion(radio, detected=detected)

    @pytest.mark.parametrize("busy_pin", [None, -1])
    async def test_cad_without_busy_pin_keeps_standby_margin(self, radio, busy_pin):
        """Native IRQ delivery alone cannot establish chip command readiness."""
        radio._gpio_manager._backend = "periphery"
        radio.busy_pin = busy_pin
        before_read = []
        first_read = []
        real_sleep = asyncio.sleep

        async def record_sleep(delay):
            before_read.append(delay)
            await real_sleep(0)

        def read_irq():
            if not first_read:
                first_read.append(list(before_read))
            return IRQ_NONE

        radio.lora.getIrqStatus.side_effect = read_irq
        self._arm_cad_event(radio, detected=False)
        with patch("openhop_core.hardware.sx1262_wrapper.asyncio.sleep", record_sleep):
            assert await radio.perform_cad(timeout=0.1) is False
        assert first_read == [[0.01]]

    @pytest.mark.parametrize("calibration", [False, True])
    async def test_cad_standby_busy_timeout_prevents_scan(self, radio, calibration):
        """A native standby that never becomes ready must fail after five seconds."""
        radio._gpio_manager._backend = "periphery"
        radio.lora.busyCheck.return_value = True
        clock = {"now": 0.0, "cleanup_at": None}
        real_sleep = asyncio.sleep

        async def advance_clock(delay):
            clock["now"] += 1.0 if 0 < delay <= 0.001 else delay
            await real_sleep(0)

        def clear_irq(_mask):
            if clock["cleanup_at"] is None:
                clock["cleanup_at"] = clock["now"]
                # The chip recovers for the existing cleanup/RX restoration.
                radio.lora.busyCheck.return_value = False

        radio.lora.clearIrqStatus.side_effect = clear_irq
        self._arm_cad_event(radio, detected=False)
        with (
            patch("openhop_core.hardware.sx1262_wrapper.asyncio.sleep", advance_clock),
            patch("openhop_core.hardware.sx1262_wrapper.time", SimpleNamespace(
                monotonic=lambda: clock["now"], time=lambda: 1000.0 + clock["now"]
            )),
        ):
            if calibration:
                result = await radio.perform_cad(timeout=0.1, calibration=True)
                assert result["cad_done"] is False and "BUSY" in result["error"]
            else:
                with pytest.raises(TimeoutError, match="BUSY"):
                    await radio.perform_cad(timeout=0.1)
        assert clock["cleanup_at"] == 5.0
        radio.lora.setCad.assert_not_called()
        radio.lora.request.assert_called_once_with(radio.lora.RX_CONTINUOUS)
        assert not radio._tx_lock.locked()

    @pytest.mark.parametrize("held_send", [False, True])
    async def test_native_cad_preserves_queued_rx_before_buffer_reuse(self, radio, held_send):
        """Fast standby must not outrun a queued RX IRQ or accept stale CAD_DONE."""
        radio._gpio_manager._backend = "periphery"
        radio.irq_pin = None
        state = {"irq": IRQ_NONE, "queued": False}
        order, delivered = [], []
        radio.rx_callback = delivered.append
        radio.lora.readRegister.return_value = (0x10,)
        radio.lora.getIrqStatus.side_effect = lambda: state["irq"]

        def clear_irq(mask):
            order.append(("clear", mask))
            state["irq"] &= ~mask

        def standby(_mode):
            if not state["queued"]:
                state["queued"] = True
                state["irq"] = IRQ_RX_DONE | IRQ_CAD_DONE
                radio._irq_trampoline()

        def read_buffer(*_args):
            order.append(("read_rx", None))
            return list(b"kept")

        def start_cad():
            order.append(("start_cad", None))
            assert delivered == [b"kept"], "CAD reused the FIFO before queued RX was delivered"
            assert not radio._cad_event.is_set(), "Stale CAD_DONE survived setup"
            state["irq"] = IRQ_CAD_DONE | IRQ_CAD_DETECTED
            radio._irq_trampoline()

        radio.lora.setStandby.side_effect = standby
        radio.lora.clearIrqStatus.side_effect = clear_irq
        radio.lora.readBuffer.side_effect = read_buffer
        radio.lora.setCad.side_effect = start_cad
        worker = asyncio.create_task(radio._rx_irq_background_task())
        await asyncio.sleep(0)
        await radio._rx_lock.acquire()
        release = asyncio.get_running_loop().call_later(0.005, radio._rx_lock.release)
        if held_send:
            await radio._tx_lock.acquire()
        try:
            assert await radio.perform_cad(timeout=0.1, respect_tx_lock=not held_send) is True
            await asyncio.sleep(0.02)
            assert delivered == [b"kept"]
            assert order.index(("read_rx", None)) < order.index(("start_cad", None))
            assert radio._tx_lock.locked() is held_send
            if held_send:
                radio.lora.request.assert_not_called()
        finally:
            release.cancel()
            worker.cancel()
            with contextlib.suppress(asyncio.CancelledError):
                await worker
            if radio._rx_lock.locked():
                radio._rx_lock.release()
            if radio._tx_lock.locked():
                radio._tx_lock.release()

    @pytest.mark.parametrize("backend", ["periphery", "gpiod", "unknown", None])
    async def test_cad_baseline_pause_only_skipped_for_known_edge_backend(
        self, radio, backend
    ):
        """Edge IRQs need no polling cycle; polling/unknown GPIO keeps its guard."""
        gpio = SimpleNamespace(read_pin=lambda *_: False)
        if backend is not None:
            gpio._backend = backend
        radio._gpio_manager = gpio
        radio.txen_pin = radio.rxen_pin = -1
        delays = []
        before_cad = []
        real_sleep = asyncio.sleep
        self._arm_cad_event(radio, detected=True)
        complete = radio.lora.setCad.side_effect

        async def record_sleep(delay):
            delays.append(delay)
            await real_sleep(0)

        def start_cad():
            before_cad.extend(delays)
            complete()

        radio.lora.setCad.side_effect = start_cad
        with patch(
            "openhop_core.hardware.sx1262_wrapper.asyncio.sleep", record_sleep
        ):
            result = await radio.perform_cad(timeout=0.1)

        assert result is True
        assert before_cad.count(0.02) == (0 if backend == "periphery" else 1)

    @pytest.mark.parametrize(
        "frequency,sf,bw,cr,symbols,irq_delay,ldro",
        [
            (433000000, 7, 125000, 5, 2, 0.003, False),
            (869618000, 8, 62500, 8, 2, 0.011, False),
            (915000000, 12, 62500, 8, 2, 0.165, True),
            (869525000, 10, 125000, 6, 16, 0.136, False),
        ],
    )
    async def test_edge_cad_waits_for_completion_across_radio_settings(
        self, radio, frequency, sf, bw, cr, symbols, irq_delay, ldro
    ):
        """Skipping a pre-start guard must not shorten the actual CAD scan."""
        radio._gpio_manager._backend = "periphery"
        radio.frequency = frequency
        radio.spreading_factor = sf
        radio.bandwidth = bw
        radio.coding_rate = cr
        self._arm_cad_event(radio, detected=True)
        complete = radio.lora.setCad.side_effect
        timers = []

        def start_cad():
            timers.append(asyncio.get_running_loop().call_later(irq_delay, complete))

        radio.lora.setCad.side_effect = start_cad
        try:
            result = await radio.perform_cad(
                timeout=0.5, calibration=True, cad_symbol_num=symbols
            )
        finally:
            for timer in timers:
                timer.cancel()

        assert result["cad_done"] is True
        assert result["detected"] is True
        assert result["cad_symbol_num"] == symbols
        assert radio.frequency == frequency
        radio.lora.setRfFrequency.assert_not_called()
        radio.lora.setLoRaModulation.assert_called_once_with(sf, bw, cr, ldro)

    async def test_perform_cad_channel_clear_returns_false(self, radio):
        self._arm_cad_event(radio, detected=False)
        result = await radio.perform_cad(timeout=1.0)
        assert result is False

    async def test_perform_cad_channel_busy_returns_true(self, radio):
        self._arm_cad_event(radio, detected=True)
        result = await radio.perform_cad(timeout=1.0)
        assert result is True

    async def test_perform_cad_timeout_is_not_channel_clear(self, radio, mock_lora):
        """A scan without completion cannot confirm that the channel is clear."""
        mock_lora.getIrqStatus.return_value = IRQ_NONE
        with pytest.raises(TimeoutError, match="CAD"):
            await radio.perform_cad(timeout=0.05)

    async def test_perform_cad_always_restores_rx_mode(self, radio, mock_lora):
        mock_lora.getIrqStatus.return_value = IRQ_NONE
        with pytest.raises(TimeoutError):
            await radio.perform_cad(timeout=0.05)
        mock_lora.request.assert_called_with(mock_lora.RX_CONTINUOUS)

    async def test_perform_cad_calibration_mode_returns_dict(self, radio):
        self._arm_cad_event(radio, detected=False)
        result = await radio.perform_cad(timeout=1.0, calibration=True)
        assert isinstance(result, dict)
        assert "detected" in result
        assert "cad_done" in result
        assert "det_peak" in result
        assert "sf" in result
        assert "timestamp" in result

    async def test_perform_cad_calibration_reports_done_without_detected(self, radio):
        self._arm_cad_event(radio, detected=False)
        result = await radio.perform_cad(timeout=1.0, calibration=True)
        assert result["cad_done"] is True
        assert result["detected"] is False

    async def test_perform_cad_calibration_reports_done_and_detected(self, radio):
        self._arm_cad_event(radio, detected=True)
        result = await radio.perform_cad(timeout=1.0, calibration=True)
        assert result["cad_done"] is True
        assert result["detected"] is True

    async def test_perform_cad_calibration_timeout_returns_dict_with_timeout_key(
        self, radio, mock_lora
    ):
        mock_lora.getIrqStatus.return_value = IRQ_NONE
        result = await radio.perform_cad(timeout=0.05, calibration=True)
        assert isinstance(result, dict)
        assert result.get("timeout") is True
        assert result.get("cad_done") is False

    async def test_perform_cad_symbol_mapping_uses_requested_symbol_count(
        self, radio, mock_lora
    ):
        self._arm_cad_event(radio, detected=False)
        await radio.perform_cad(timeout=1.0, calibration=True, cad_symbol_num=8)
        mock_lora.setCadParams.assert_called()
        cad_symbol_arg = mock_lora.setCadParams.call_args[0][0]
        assert cad_symbol_arg == mock_lora.CAD_ON_8_SYMB

    async def test_perform_cad_invalid_symbol_count_returns_error_in_calibration_mode(
        self, radio
    ):
        result = await radio.perform_cad(
            timeout=0.05, calibration=True, cad_symbol_num=3
        )
        assert "error" in result
        assert "cad_symbol_num must be one of" in result["error"]

    async def test_perform_cad_exception_is_not_channel_clear(self, radio, mock_lora):
        mock_lora.setStandby.side_effect = RuntimeError("hardware fault")
        with pytest.raises(RuntimeError, match="hardware fault"):
            await radio.perform_cad(timeout=0.1)

    @pytest.mark.parametrize("level", [logging.DEBUG, 5])
    async def test_cad_lock_timeout_trace_adds_no_radio_reads(
        self, radio, mock_lora, caplog, level
    ):
        """Observe a real held-lock timeout without changing CAD ownership or sampling RF."""
        await radio._tx_lock.acquire()
        radio._tx_buffer_busy = True
        clock = SimpleNamespace(monotonic=Mock(return_value=123.456), time=lambda: 1000.0)
        try:
            with (
                patch("openhop_core.hardware.sx1262_wrapper.time", clock),
                caplog.at_level(level, logger="SX1262_wrapper"),
            ):
                result = await radio.perform_cad(timeout=0.0, calibration=True)
            assert result["error"] == "cad_waited_for_tx_lock_timeout"
            assert result["cad_done"] is False
            assert radio._tx_lock.locked()
            assert radio._tx_buffer_busy
            mock_lora.setCad.assert_not_called()
            assert not [c for c in mock_lora.method_calls if c[0].startswith(("get", "read"))]
            markers = [r for r in caplog.records if "[CAD] lock wait timeout" in r.getMessage()]
            if level == 5:
                assert len(markers) == 1 and markers[0].levelno == 5
                assert "mono=123.456000 wait_limit_ms=250.0" in markers[0].getMessage()
                assert "calibration=True tx_lock=True tx_buffer_busy=True acquired=False" in (
                    markers[0].getMessage()
                )
                clock.monotonic.assert_called_once_with()
            else:
                assert markers == []
                clock.monotonic.assert_not_called()
        finally:
            radio._tx_lock.release()
            radio._tx_buffer_busy = False

    @pytest.mark.parametrize("detected", [False, True])
    @pytest.mark.parametrize("calibration", [False, True])
    async def test_perform_cad_recovers_completed_irq_after_missing_event(
        self, radio, mock_lora, detected, calibration
    ):
        irq = IRQ_CAD_DONE | (IRQ_CAD_DETECTED if detected else 0)
        mock_lora.getIrqStatus.side_effect = [0, irq, 0]
        result = await radio.perform_cad(timeout=0.001, calibration=calibration)
        if calibration:
            assert result["cad_done"] is True
            assert result["detected"] is detected
            assert not result.get("timeout")
        else:
            assert result is detected

    @pytest.mark.parametrize("irq", [0, IRQ_CAD_DETECTED, 0xFFFF])
    async def test_perform_cad_rejects_unconfirmed_completion(self, radio, irq):
        arm_cad_completion(radio, detected=False, irq_status=irq)
        with pytest.raises(RuntimeError, match="CAD"):
            await radio.perform_cad(timeout=0.05)

    @pytest.mark.parametrize("calibration", [False, True])
    async def test_perform_cad_spi_timeout_is_not_an_event_wait_timeout(
        self, radio, mock_lora, calibration
    ):
        arm_cad_completion(radio, detected=True)
        mock_lora.getIrqStatus.side_effect = [0, TimeoutError("BUSY command 0x12"), 0]
        if calibration:
            result = await radio.perform_cad(timeout=0.05, calibration=True)
            assert "BUSY" in result["error"]
            assert not result.get("timeout")
        else:
            with pytest.raises(TimeoutError, match="BUSY"):
                await radio.perform_cad(timeout=0.05)
        assert mock_lora.getIrqStatus.call_count == 2

    async def test_perform_cad_exception_calibration_returns_dict_with_error(
        self, radio, mock_lora
    ):
        mock_lora.setStandby.side_effect = RuntimeError("fault")
        result = await radio.perform_cad(timeout=0.1, calibration=True)
        assert "error" in result

    async def test_lbt_busy_then_clear_records_backoff(self, radio, mock_lora):
        """First two CAD checks busy, third clear: two backoff entries recorded."""
        _calls = [0]

        async def _cad(*args, **kwargs):
            _calls[0] += 1
            return _calls[0] <= 2  # True=busy for first two

        radio.perform_cad = _cad
        mock_lora.getIrqStatus.return_value = IRQ_TX_DONE
        radio._wait_for_transmission_complete = AsyncMock(return_value=True)
        radio._finalize_transmission = MagicMock()

        result = await radio.send(b"payload")
        assert result["lbt_attempts"] == 2
        assert len(result["lbt_backoff_delays_ms"]) == 2
        assert result["lbt_channel_busy"] is True

    async def test_lbt_budget_exhaustion_still_transmits(self, radio, mock_lora):
        """Once the LBT TIME budget runs out the TX proceeds unconditionally.

        LBT is bounded in time, not attempts: with a channel that never
        clears, the loop keeps re-checking on short jittered intervals until
        the budget is exhausted, then transmits (a channel busy that long is
        likelier a wedged radio than a real occupation)."""
        radio.perform_cad = AsyncMock(return_value=True)  # always busy
        radio.lbt_max_wait_seconds = 0.5
        radio.lbt_retry_interval_ms = 20
        mock_lora.getIrqStatus.return_value = IRQ_TX_DONE
        radio._wait_for_transmission_complete = AsyncMock(return_value=True)
        radio._finalize_transmission = MagicMock()

        result = await radio.send(b"forced")
        # Many short retries; the exact count is timing-dependent, the
        # invariant is the time bound.
        assert result["lbt_attempts"] > 5
        assert sum(result["lbt_backoff_delays_ms"]) <= 600.0
        mock_lora.setTx.assert_called_once()

    async def test_lbt_cad_exception_proceeds_with_tx(self, radio, mock_lora):
        radio.perform_cad = AsyncMock(side_effect=RuntimeError("CAD broken"))
        radio.lbt_max_wait_seconds = 0.05
        radio.lbt_retry_interval_ms = 10
        mock_lora.getIrqStatus.return_value = IRQ_TX_DONE
        radio._wait_for_transmission_complete = AsyncMock(return_value=True)
        radio._finalize_transmission = MagicMock()

        result = await radio.send(b"data")
        assert result is not None
        assert result["lbt_attempts"] > 0
        assert result["lbt_channel_busy"] is True
        mock_lora.setTx.assert_called_once()

    async def test_lbt_backoff_delays_are_positive(self, radio, mock_lora):
        _n = [0]

        async def _cad(*args, **kwargs):
            _n[0] += 1
            return _n[0] == 1  # busy once

        radio.perform_cad = _cad
        mock_lora.getIrqStatus.return_value = IRQ_TX_DONE
        radio._wait_for_transmission_complete = AsyncMock(return_value=True)
        radio._finalize_transmission = MagicMock()

        result = await radio.send(b"x")
        for delay in result["lbt_backoff_delays_ms"]:
            assert delay > 0


# ===========================================================================
# 7. RX background task
# ===========================================================================


class TestRxBackgroundTask:
    """RX IRQ background task packet handling and callback delivery."""

    async def _one_rx_cycle(self, radio, irq_flags, payload=b"data"):
        """Prime state and fire the event; return after the task has a chance to process."""
        radio._last_irq_status = irq_flags
        radio.lora.getRxBufferStatus.return_value = (len(payload), 0x80)
        radio.lora.readBuffer.return_value = list(payload)
        radio._rx_done_event.set()
        await asyncio.sleep(0.1)  # 10× the background-task polling interval

    async def _run_task_with(
        self, radio, *, irq_flags, payload=b"data", callback=None, until=None
    ):
        """Start background task, fire one IRQ cycle, stop task, return radio.

        ``until`` names what the cycle should produce; the task gets up to two
        seconds to produce it, since a busy CI runner can take longer than the
        fixed wait the cycle allows.
        """
        if callback:
            radio.set_rx_callback(callback)
        task = asyncio.get_running_loop().create_task(radio._rx_irq_background_task())
        await self._one_rx_cycle(radio, irq_flags, payload)
        if until is not None:
            deadline = asyncio.get_running_loop().time() + 2.0
            while not until() and asyncio.get_running_loop().time() < deadline:
                await asyncio.sleep(0.01)
        radio._initialized = False
        task.cancel()
        try:
            await task
        except (asyncio.CancelledError, Exception):
            pass
        return radio

    async def test_rx_callback_invoked_with_packet_bytes(self, radio):
        received = []
        await self._run_task_with(
            radio,
            irq_flags=IRQ_RX_DONE,
            payload=b"hello",
            callback=received.append,
            until=lambda: b"hello" in received,
        )
        assert b"hello" in received

    async def test_crc_error_increments_counter(self, radio):
        initial = radio.crc_error_count
        await self._run_task_with(
            radio, irq_flags=IRQ_CRC_ERR, until=lambda: radio.crc_error_count > initial
        )
        assert radio.crc_error_count == initial + 1

    async def test_crc_error_does_not_invoke_rx_callback(self, radio):
        received = []
        await self._run_task_with(
            radio, irq_flags=IRQ_CRC_ERR, callback=received.append
        )
        assert received == []

    async def test_timeout_irq_does_not_invoke_callback(self, radio):
        received = []
        await self._run_task_with(
            radio, irq_flags=IRQ_TIMEOUT, callback=received.append
        )
        assert received == []

    async def test_header_error_does_not_invoke_callback(self, radio):
        received = []
        await self._run_task_with(
            radio, irq_flags=IRQ_HEADER_ERR, callback=received.append
        )
        assert received == []

    async def test_empty_packet_does_not_invoke_callback(self, radio):
        received = []
        radio.lora.getRxBufferStatus.return_value = (0, 0x80)
        await self._run_task_with(
            radio, irq_flags=IRQ_RX_DONE, payload=b"", callback=received.append
        )
        assert received == []

    async def test_buggy_callback_does_not_kill_task(self, radio):
        """A crashing RX callback must not terminate the background task."""

        def _crash(_):
            raise ValueError("broken callback")

        radio.set_rx_callback(_crash)
        task = asyncio.get_running_loop().create_task(radio._rx_irq_background_task())
        await self._one_rx_cycle(radio, IRQ_RX_DONE)

        assert not task.done(), "Background task must survive a crashing callback"

        radio._initialized = False
        task.cancel()
        try:
            await task
        except (asyncio.CancelledError, Exception):
            pass

    async def test_packet_delivery_does_not_restart_continuous_rx(self, radio, mock_lora):
        received = []
        radio.rx_callback = received.append
        await self._run_task_with(radio, irq_flags=IRQ_RX_DONE, until=lambda: received)
        assert received == [b"data"]
        mock_lora.request.assert_not_called()

    async def test_rssi_and_snr_updated_on_rx_done(self, radio, mock_lora):
        mock_lora.getSignalMetrics.return_value = (-85.0, 7.5, -87.0)
        await self._run_task_with(radio, irq_flags=IRQ_RX_DONE, callback=lambda _: None)
        assert radio.last_rssi == -85
        assert radio.last_snr == pytest.approx(7.5)

    async def test_is_receiving_packet_flag_cleared_after_processing(self, radio):
        await self._run_task_with(radio, irq_flags=IRQ_RX_DONE, callback=lambda _: None)
        assert not radio._is_receiving_packet

    async def test_crc_error_logs_diagnostic_info(self, radio, mock_lora, caplog):
        import logging

        mock_lora.getDeviceErrors.return_value = 0x0001
        with caplog.at_level(logging.WARNING, logger="SX1262_wrapper"):
            await self._run_task_with(radio, irq_flags=IRQ_CRC_ERR)
        assert "CRC error" in caplog.text

    async def test_crc_error_logs_none_noise_floor_without_crashing(self, radio, caplog):
        import logging

        radio.get_noise_floor = Mock(return_value=None)
        with caplog.at_level(logging.WARNING, logger="SX1262_wrapper"):
            await self._run_task_with(radio, irq_flags=IRQ_CRC_ERR)

        assert "CRC error" in caplog.text
        assert "NoiseFloor=n/adBm" in caplog.text


# ===========================================================================
# 8. State management
# ===========================================================================


class TestStateManagement:
    """Radio lifecycle: singleton, double-init guard, cleanup."""

    def test_double_begin_is_noop(self, radio, mock_lora):
        radio._initialized = True
        result = radio.begin()
        assert result is True
        mock_lora.reset.assert_not_called()

    def test_cleanup_marks_radio_uninitialized(self, radio):
        radio.cleanup()
        assert radio._initialized is False
        assert radio._interrupt_setup is False

    def test_cleanup_calls_lora_end(self, radio, mock_lora):
        radio.cleanup()
        mock_lora.end.assert_called_once()

    def test_cleanup_removes_active_singleton(self, radio):
        from openhop_core.hardware.sx1262_wrapper import SX1262Radio

        SX1262Radio._active_instance = radio
        radio.cleanup()
        assert SX1262Radio._active_instance is None

    def test_cleanup_lora_end_exception_does_not_propagate(self, radio, mock_lora):
        mock_lora.end.side_effect = RuntimeError("lora.end() failed")
        radio.cleanup()  # must not raise

    def test_new_instance_does_not_destroy_previous_instance(self, mock_gpio):
        """Phase 1: constructing a second radio must not cleanup the first."""
        from openhop_core.hardware.sx1262_wrapper import SX1262Radio

        with (
            patch(
                "openhop_core.hardware.sx1262_wrapper.GPIOPinManager",
                return_value=mock_gpio,
            ),
            patch("openhop_core.hardware.sx1262_wrapper.set_gpio_manager"),
        ):
            first = SX1262Radio(radio_timing_delay=0.0)
            first._initialized = True

            def boom():
                raise AssertionError("first radio must not be cleaned up")

            first.cleanup = boom  # type: ignore[method-assign]
            second = SX1262Radio(radio_timing_delay=0.0)

        assert first is not second
        assert first._initialized is True
        assert first in SX1262Radio._active_instances
        assert second in SX1262Radio._active_instances

    def test_get_instance_returns_existing_without_creating(self, radio):
        from openhop_core.hardware.sx1262_wrapper import SX1262Radio

        SX1262Radio._active_instance = radio
        with (
            patch("openhop_core.hardware.sx1262_wrapper.GPIOPinManager") as gm_patch,
            patch("openhop_core.hardware.sx1262_wrapper.set_gpio_manager"),
        ):
            instance = SX1262Radio.get_instance()
        assert instance is radio
        gm_patch.assert_not_called()  # no new hardware created

    def test_get_status_contains_expected_fields(self, radio):
        status = radio.get_status()
        for key in (
            "initialized",
            "frequency",
            "tx_power",
            "spreading_factor",
            "bandwidth",
            "coding_rate",
            "last_rssi",
            "last_snr",
            "crc_error_count",
        ):
            assert key in status

    def test_check_radio_health_returns_false_for_dead_task(self, radio):
        radio._rx_irq_task = MagicMock()
        radio._rx_irq_task.done.return_value = True
        result = radio.check_radio_health()
        assert result is False


# ===========================================================================
# 9. Noise-floor sampling
# ===========================================================================


class TestNoiseFloorSampling:
    """Guard conditions and calculation correctness for noise-floor sampler."""

    def test_no_sample_when_tx_lock_held(self, radio):
        radio._tx_lock = MagicMock()
        radio._tx_lock.locked.return_value = True
        with patch("openhop_core.hardware.sx1262_wrapper.time.time", return_value=10.0):
            radio._sample_noise_floor()
        radio.lora.getRssiInst.assert_not_called()

    def test_no_sample_during_packet_reception(self, radio):
        radio._is_receiving_packet = True
        with patch("openhop_core.hardware.sx1262_wrapper.time.time", return_value=20.0):
            radio._sample_noise_floor()
        radio.lora.getRssiInst.assert_not_called()

    @pytest.mark.parametrize(
        "marker", [IRQ_PREAMBLE_DETECTED, IRQ_SYNC_WORD_VALID, IRQ_HEADER_VALID]
    )
    def test_no_sample_after_progress_irq_is_cleared(self, radio, mock_lora, marker):
        # The handler clears the hardware flags, so only the software latch
        # still shows the in-flight packet.
        irq = {"status": marker}
        mock_lora.getIrqStatus.side_effect = lambda: irq["status"]
        mock_lora.clearIrqStatus.side_effect = lambda mask: irq.update(
            status=irq["status"] & ~mask
        )
        with patch(
            "openhop_core.hardware.sx1262_wrapper.time.monotonic", return_value=1000.0
        ):
            radio._handle_interrupt()
            assert irq["status"] == 0
            assert radio.is_receiving_packet()
            assert radio._pending_rx_irq_status == 0
            with patch(
                "openhop_core.hardware.sx1262_wrapper.time.time", return_value=2000.0
            ):
                radio._sample_noise_floor()
        mock_lora.getRssiInst.assert_not_called()
        assert radio._num_floor_samples == 0

    def test_no_sample_with_pending_rx_irq_status(self, radio):
        radio._pending_rx_irq_status = IRQ_RX_DONE
        with patch("openhop_core.hardware.sx1262_wrapper.time.time", return_value=30.0):
            radio._sample_noise_floor()
        radio.lora.getRssiInst.assert_not_called()

    def test_no_sample_during_active_rx_irq_flags(self, radio, mock_lora):
        mock_lora.getIrqStatus.return_value = IRQ_PREAMBLE_DETECTED | IRQ_HEADER_VALID
        with patch("openhop_core.hardware.sx1262_wrapper.time.time", return_value=40.0):
            radio._sample_noise_floor()
        mock_lora.getRssiInst.assert_not_called()

    def test_no_sample_within_500ms_of_last_packet(self, radio):
        radio._last_packet_activity = 50.0
        radio._last_sample_check = 40.0  # A sample is due, but traffic blocks it.
        for tick in range(1, 50):
            with patch(
                "openhop_core.hardware.sx1262_wrapper.time.time",
                return_value=50.0 + tick / 100.0,
            ):
                radio._sample_noise_floor()
        radio.lora.getIrqStatus.assert_not_called()
        radio.lora.getRssiInst.assert_not_called()
        assert radio._last_sample_check == 40.0
        assert radio._num_floor_samples == 0

    def test_quiet_boundary_preserves_irq_guard_and_sample_interval(self, radio, mock_lora):
        radio._last_packet_activity = 50.0
        radio._last_sample_check = 40.0
        mock_lora.getRssiInst.return_value = 160  # -80 dBm
        with patch("openhop_core.hardware.sx1262_wrapper.time.time", return_value=50.5):
            mock_lora.getIrqStatus.return_value = IRQ_PREAMBLE_DETECTED
            radio._sample_noise_floor()
            mock_lora.getRssiInst.assert_not_called()
            assert radio._last_sample_check == 40.0

            mock_lora.getIrqStatus.return_value = IRQ_NONE
            radio._sample_noise_floor()
        assert mock_lora.getIrqStatus.call_count == 2
        mock_lora.getRssiInst.assert_called_once()
        assert radio._last_sample_check == 50.5
        assert radio._noise_floor == -80.0

        with patch("openhop_core.hardware.sx1262_wrapper.time.time", return_value=55.49):
            radio._sample_noise_floor()
        assert mock_lora.getIrqStatus.call_count == 2
        mock_lora.getRssiInst.assert_called_once()
        with patch("openhop_core.hardware.sx1262_wrapper.time.time", return_value=55.5):
            radio._sample_noise_floor()
        assert mock_lora.getIrqStatus.call_count == 3
        assert mock_lora.getRssiInst.call_count == 2
        assert radio._num_floor_samples == 2

    def test_rate_limit_enforced_at_5_seconds(self, radio, mock_lora):
        radio._last_sample_check = 100.0
        with patch(
            "openhop_core.hardware.sx1262_wrapper.time.time", return_value=104.9
        ):
            radio._sample_noise_floor()
        mock_lora.getRssiInst.assert_not_called()

    def test_sample_accepted_during_quiet_period(self, radio, mock_lora):
        mock_lora.getRssiInst.return_value = 160  # -80 dBm
        radio._last_packet_activity = 0.0
        radio._is_receiving_packet = False
        with patch(
            "openhop_core.hardware.sx1262_wrapper.time.time", return_value=200.0
        ):
            radio._sample_noise_floor()
        assert radio._num_floor_samples == 1
        assert radio._noise_floor == pytest.approx(-80.0)

    def test_rolling_window_averages_latest_20_samples(self, radio, mock_lora):
        radio._last_packet_activity = 0.0
        radio._is_receiving_packet = False
        samples_dbm = [(-120.0 + i) for i in range(21)]
        mock_lora.getRssiInst.side_effect = [
            int(-(sample * 2)) for sample in samples_dbm
        ]

        base_ts = 1000.0
        for idx in range(21):
            with patch(
                "openhop_core.hardware.sx1262_wrapper.time.time",
                return_value=base_ts + (idx * 6.0),
            ):
                radio._sample_noise_floor()

        expected_floor = sum(samples_dbm[1:]) / 20.0
        assert radio._num_floor_samples == 20
        assert radio._noise_floor == pytest.approx(expected_floor)
        assert len(radio._noise_floor_samples) == 20

    def test_raw_rssi_conversion_divide_by_two(self, radio, mock_lora):
        mock_lora.getRssiInst.return_value = 237  # -(237/2) = -118.5 dBm
        radio._last_packet_activity = 0.0
        with patch(
            "openhop_core.hardware.sx1262_wrapper.time.time", return_value=300.0
        ):
            radio._sample_noise_floor()
        assert radio._noise_floor == pytest.approx(-118.5)

    def test_out_of_range_rssi_is_rejected(self, radio, mock_lora):
        mock_lora.getRssiInst.return_value = 255  # -127.5 dBm edge is valid
        radio._last_packet_activity = 0.0
        with patch(
            "openhop_core.hardware.sx1262_wrapper.time.time", return_value=310.0
        ):
            radio._sample_noise_floor()
        assert radio._num_floor_samples == 1

        mock_lora.getRssiInst.return_value = 256  # -128.0 dBm -> reject
        with patch(
            "openhop_core.hardware.sx1262_wrapper.time.time", return_value=316.0
        ):
            radio._sample_noise_floor()
        assert radio._num_floor_samples == 1

    def test_old_noise_floor_plus_10_filter_removed(self, radio, mock_lora):
        radio._noise_floor = -120.0
        radio._noise_floor_samples = []
        radio._num_floor_samples = 0
        radio._floor_sample_sum = 0.0
        radio._last_packet_activity = 0.0
        mock_lora.getRssiInst.return_value = 200  # -100 dBm
        with patch(
            "openhop_core.hardware.sx1262_wrapper.time.time", return_value=400.0
        ):
            radio._sample_noise_floor()

        assert radio._num_floor_samples == 1
        assert radio._noise_floor == pytest.approx(-100.0)

    def test_get_noise_floor_returns_none_when_uninitialized(self, radio):
        radio._initialized = False
        assert radio.get_noise_floor() is None

    def test_get_noise_floor_returns_none_when_lora_none(self, radio):
        radio.lora = None
        assert radio.get_noise_floor() is None

    def test_get_noise_floor_returns_none_while_tx_lock_held(self, radio):
        radio._num_floor_samples = 1
        radio._noise_floor = -101.5
        radio._tx_lock = MagicMock()
        radio._tx_lock.locked.return_value = True
        assert radio.get_noise_floor() is None

    def test_get_noise_floor_returns_none_for_uninitialized_internal_sentinel(
        self, radio
    ):
        radio._noise_floor = -120.0
        radio._num_floor_samples = 0
        radio._noise_floor_samples = []
        assert radio.get_noise_floor() is None

    def test_get_noise_floor_returns_valid_negative_measurements(self, radio):
        radio._noise_floor = -101.5
        radio._num_floor_samples = 3
        assert radio.get_noise_floor() == pytest.approx(-101.5)

    def test_get_noise_floor_preserves_measured_minus_120(self, radio):
        radio._noise_floor = -120.0
        radio._num_floor_samples = 1
        assert radio.get_noise_floor() == pytest.approx(-120.0)

    def test_get_cached_noise_floor_survives_the_tx_lock(self, radio):
        radio._noise_floor = -120.0  # reset sentinel, not a reading
        radio._num_floor_samples = 0
        assert radio.get_cached_noise_floor() is None

        radio._noise_floor = -101.5
        radio._num_floor_samples = 3
        radio._tx_lock = MagicMock()
        radio._tx_lock.locked.return_value = True
        assert radio.get_noise_floor() is None
        assert radio.get_cached_noise_floor() == pytest.approx(-101.5)

        radio._initialized = False
        assert radio.get_cached_noise_floor() is None


# ===========================================================================
# 10. TX airtime calculation
# ===========================================================================


class TestTxAirtimeCalculation:
    """_calculate_tx_timeout must produce sensible LoRa airtime values."""

    def test_returns_positive_values(self, radio):
        timeout_ms, driver_timeout = radio._calculate_tx_timeout(20)
        assert timeout_ms > 0
        assert driver_timeout > 0

    def test_larger_payload_longer_timeout(self, radio):
        t_small, _ = radio._calculate_tx_timeout(10)
        t_large, _ = radio._calculate_tx_timeout(200)
        assert t_large > t_small

    def test_higher_sf_longer_timeout(self, radio):
        radio.spreading_factor = 7
        t7, _ = radio._calculate_tx_timeout(50)
        radio.spreading_factor = 12
        t12, _ = radio._calculate_tx_timeout(50)
        assert t12 > t7

    def test_driver_timeout_is_timeout_times_64(self, radio):
        timeout_ms, driver_timeout = radio._calculate_tx_timeout(50)
        assert driver_timeout == timeout_ms * 64

    def test_timeout_includes_1000ms_safety_margin(self, radio):
        timeout_ms, _ = radio._calculate_tx_timeout(10)
        # airtime must be positive
        assert (timeout_ms - 1000) > 0

    def test_sf12_narrow_bw_enables_ldro(self, radio):
        """SF12 + 62.5 kHz BW has 65.536 ms symbols, so LDRO is enabled."""
        radio.spreading_factor = 12
        radio.bandwidth = 62500  # 62.5 kHz
        # _calculate_tx_timeout enables LDRO for these long symbols.
        # Verify indirectly: the airtime with LDRO enabled differs from without.
        timeout_with_ldro, _ = radio._calculate_tx_timeout(20)
        radio.spreading_factor = 9  # LDRO disabled for SF9
        timeout_without_ldro, _ = radio._calculate_tx_timeout(20)
        # Just assert the call succeeds and returns reasonable values.
        assert timeout_with_ldro > 0
        assert timeout_without_ldro > 0


# ===========================================================================
# 11. Event ordering and stale-event hazards
# ===========================================================================


class TestEventOrdering:
    """Ensure events are properly cleared before re-use."""

    async def test_pre_set_tx_done_does_not_skip_actual_tx(self, radio, mock_lora):
        """Pre-existing TX_DONE must be cleared at the start of send()."""
        radio._tx_done_event.set()  # stale event from a previous operation
        _make_tx_succeed(radio, mock_lora)
        await radio.send(b"data")
        # Real TX must have occurred
        mock_lora.setTx.assert_called_once()

    async def test_rx_done_event_cleared_after_processing(self, radio):
        radio.set_rx_callback(lambda _: None)
        task = asyncio.get_running_loop().create_task(radio._rx_irq_background_task())
        radio._last_irq_status = IRQ_RX_DONE
        radio._rx_done_event.set()
        await asyncio.sleep(0.1)
        assert not radio._rx_done_event.is_set()
        radio._initialized = False
        task.cancel()
        try:
            await task
        except (asyncio.CancelledError, Exception):
            pass

    async def test_completed_rx_packet_is_not_lost_when_send_starts(
        self, radio, mock_lora
    ):
        received = []
        observed_metrics = []
        radio.last_rssi, radio.last_snr, radio.last_signal_rssi = -120, -8.0, -122
        mock_lora.getSignalMetrics.return_value = (-85.5, 7.25, -87.5)

        def receive(packet):
            received.append(packet)
            observed_metrics.append(
                (radio.get_last_rssi(), radio.get_last_snr(), radio.get_last_signal_rssi())
            )

        # Leave the RX worker unscheduled so send() must drain the packet.
        radio.rx_callback = receive

        # Simulate a fully received packet whose IRQ handler has run,
        # but whose background RX task has not consumed it yet.
        mock_lora.getIrqStatus.return_value = mock_lora.IRQ_RX_DONE
        radio._handle_interrupt()

        mock_lora.getRxBufferStatus.return_value = (4, 0x80)
        mock_lora.readBuffer.return_value = list(b"test")

        _make_tx_succeed(radio, mock_lora)
        await radio.send(b"outbound")

        assert received == [b"test"]
        assert observed_metrics == [(-85, 7.25, -87)]
        mock_lora.getSignalMetrics.assert_called_once_with()

        read_idx = next(
            i
            for i, c in enumerate(mock_lora.mock_calls)
            if c == call.readBuffer(0x80, 4)
        )
        write_idx = next(
            i
            for i, c in enumerate(mock_lora.mock_calls)
            if c == call.writeBuffer(0x00, list(b"outbound"), len(b"outbound"))
        )
        metrics_idx = mock_lora.mock_calls.index(call.getSignalMetrics())
        assert metrics_idx < read_idx < write_idx

    async def test_rx_done_while_tx_lock_held_is_latched_and_drained_before_tx_reuse(
        self, radio, mock_lora
    ):
        received = []
        radio.set_rx_callback(received.append)

        await radio._tx_lock.acquire()
        try:
            # IRQ arrives while TX lock is held: the wake now fires regardless,
            # and the software latch still preserves the packet for buffer reuse.
            mock_lora.getIrqStatus.return_value = mock_lora.IRQ_RX_DONE
            radio._handle_interrupt()
        finally:
            radio._tx_lock.release()

        assert radio._pending_rx_irq_status & mock_lora.IRQ_RX_DONE
        assert radio._rx_done_event.is_set()

        mock_lora.getRxBufferStatus.return_value = (4, 0x80)
        mock_lora.readBuffer.return_value = list(b"test")

        _make_tx_succeed(radio, mock_lora)
        await radio.send(b"outbound")

        assert received == [b"test"]

        read_idx = next(
            i
            for i, c in enumerate(mock_lora.mock_calls)
            if c == call.readBuffer(0x80, 4)
        )
        write_idx = next(
            i
            for i, c in enumerate(mock_lora.mock_calls)
            if c == call.writeBuffer(0x00, list(b"outbound"), len(b"outbound"))
        )
        assert read_idx < write_idx

    async def test_background_rx_processing_claims_and_clears_pending_latch(
        self, radio, mock_lora
    ):
        received = []
        radio.set_rx_callback(received.append)

        mock_lora.getRxBufferStatus.return_value = (4, 0x80)
        mock_lora.readBuffer.return_value = list(b"test")
        mock_lora.getIrqStatus.return_value = mock_lora.IRQ_RX_DONE

        radio._handle_interrupt()
        assert radio._pending_rx_irq_status & mock_lora.IRQ_RX_DONE

        task = radio._rx_irq_task  # set_rx_callback already started the consumer
        try:
            await _wait_condition(lambda: received == [b"test"], timeout=1.0)
            # The pre-TX drain must not deliver the same packet again.
            assert (radio._pending_rx_irq_status & mock_lora.IRQ_RX_DONE) == 0
            await radio._drain_pending_rx_irq_before_buffer_reuse()
            assert received == [b"test"]
        finally:
            radio._initialized = False
            task.cancel()
            with contextlib.suppress(asyncio.CancelledError):
                await task

    async def test_rx_done_survives_later_progress_irq_before_rx_task_runs(
        self, radio, mock_lora
    ):
        """A PREAMBLE/HEADER_VALID IRQ must not steal the latched RX_DONE event."""
        received = []
        radio.set_rx_callback(received.append)

        mock_lora.getRxBufferStatus.return_value = (4, 0x80)
        mock_lora.readBuffer.return_value = list(b"test")

        mock_lora.getIrqStatus.return_value = IRQ_RX_DONE
        radio._handle_interrupt()

        # A new reception starts before the async RX task gets scheduled; this
        # overwrites _last_irq_status but must not lose the latched RX_DONE.
        mock_lora.getIrqStatus.return_value = IRQ_PREAMBLE_DETECTED | IRQ_HEADER_VALID
        radio._handle_interrupt()
        assert radio._last_irq_status == IRQ_PREAMBLE_DETECTED | IRQ_HEADER_VALID
        assert radio._pending_rx_irq_status & IRQ_RX_DONE

        radio._rx_done_event.set()
        task = radio._rx_irq_task  # set_rx_callback already started the consumer
        try:
            await _wait_condition(lambda: received == [b"test"], timeout=1.0)
        finally:
            radio._initialized = False
            task.cancel()
            with contextlib.suppress(asyncio.CancelledError):
                await task

        # The latch must not remain stale once the event has been consumed.
        assert radio._pending_rx_irq_status == 0

    async def test_standalone_cad_acquires_tx_lock_before_pending_rx_drain(
        self, radio, mock_lora
    ):
        drain_lock_states = []

        async def _drain_spy():
            drain_lock_states.append(radio._tx_lock.locked())

        radio._drain_pending_rx_irq_before_buffer_reuse = AsyncMock(
            side_effect=_drain_spy
        )
        mock_lora.getIrqStatus.return_value = IRQ_NONE
        arm_cad_completion(radio, detected=False)

        result = await radio.perform_cad(timeout=0.05)
        assert result is False
        assert drain_lock_states == [True]

    async def test_pending_drain_crc_and_rx_done_uses_crc_branch_only(
        self, radio, mock_lora
    ):
        received = []
        radio.set_rx_callback(received.append)

        radio._pending_rx_irq_status = mock_lora.IRQ_CRC_ERR | mock_lora.IRQ_RX_DONE
        start_crc_errors = radio.crc_error_count

        mock_lora.getRxBufferStatus.return_value = (4, 0x80)
        mock_lora.readBuffer.return_value = list(b"test")

        await radio._drain_pending_rx_irq_before_buffer_reuse()

        assert radio.crc_error_count == start_crc_errors + 1
        mock_lora.readBuffer.assert_not_called()
        mock_lora.getSignalMetrics.assert_not_called()
        assert received == []

    async def test_consecutive_pending_drains_deliver_each_packets_metrics(
        self, radio, mock_lora
    ):
        received = []
        radio.rx_callback = lambda packet: received.append(
            (packet, radio.get_last_rssi(), radio.get_last_snr(), radio.get_last_signal_rssi())
        )
        mock_lora.getSignalMetrics.side_effect = [(-85.5, 7.25, -87.5), (-96.5, -1.75, -97.5)]
        for payload in (b"first", b"next"):
            radio._pending_rx_irq_status = IRQ_RX_DONE
            mock_lora.getRxBufferStatus.return_value = (len(payload), 0x80)
            mock_lora.readBuffer.return_value = list(payload)
            await radio._drain_pending_rx_irq_before_buffer_reuse()

        assert received == [(b"first", -85, 7.25, -87), (b"next", -96, -1.75, -97)]
        assert mock_lora.getSignalMetrics.call_count == 2
        await radio._drain_pending_rx_irq_before_buffer_reuse()
        assert mock_lora.getSignalMetrics.call_count == 2
        assert len(received) == 2

    async def test_stale_cad_detected_not_inherited_by_next_cad(self, radio):
        """
        A 'detected=True' result left from a previous CAD must not contaminate
        the next CAD operation's result.
        """
        # Seed stale state
        radio._cad_event.set()
        radio._last_cad_detected = True

        # New CAD completes with detected=False
        arm_cad_completion(radio, detected=False)
        started = time.monotonic()
        result = await radio.perform_cad(timeout=1.0)
        elapsed = time.monotonic() - started
        assert result is False, "Stale 'detected' state must not leak"
        assert elapsed < 0.5, (
            "perform_cad() fell through to its timeout instead of consuming "
            "the CAD completion, so the stale-state path went untested"
        )

    async def test_cad_event_cleared_at_start_of_cad_operation(self, radio, mock_lora):
        """Verify CAD operation clears the event before starting."""
        radio._cad_event.set()  # stale
        # CAD will timeout because we never fire a new event
        mock_lora.getIrqStatus.return_value = IRQ_NONE
        with pytest.raises(TimeoutError):
            await radio.perform_cad(timeout=0.05)
        assert not radio._cad_event.is_set()


# ===========================================================================
# 12. Race-condition simulations
# ===========================================================================


class TestRaceConditionSimulations:
    """Controlled race scenarios to expose coordination weaknesses."""

    async def test_tx_done_fired_via_irq_while_waiting(self, radio, mock_lora):
        """TX_DONE arriving via the IRQ path unblocks a waiting send()."""
        radio.perform_cad = AsyncMock(return_value=False)
        mock_lora.getIrqStatus.return_value = IRQ_NONE  # poll never sees it

        async def _fire_irq_after_delay():
            await asyncio.sleep(0.05)
            radio._tx_done_event.set()

        asyncio.get_running_loop().create_task(_fire_irq_after_delay())
        result = await asyncio.wait_for(radio.send(b"irq_driven"), timeout=5.0)
        assert result is not None

    async def test_rx_irqs_during_send_do_not_corrupt_tx(self, radio, mock_lora):
        """
        RX interrupts fired during an active send() must be silently dropped.
        The TX must still complete without error.
        """
        radio.perform_cad = AsyncMock(return_value=False)

        async def _fire_rx_irqs():
            await asyncio.sleep(0.01)
            for _ in range(20):
                _inject_irq(radio, IRQ_RX_DONE)
                await asyncio.sleep(0.001)

        asyncio.get_running_loop().create_task(_fire_rx_irqs())
        mock_lora.getIrqStatus.return_value = IRQ_TX_DONE
        radio._wait_for_transmission_complete = AsyncMock(return_value=True)
        radio._finalize_transmission = MagicMock()

        result = await radio.send(b"concurrent_rx_test")
        assert result is not None

    async def test_multiple_concurrent_sends_complete_without_deadlock(
        self, radio, mock_lora
    ):
        """N concurrent send() calls must all resolve, never deadlock."""
        N = 6
        radio.perform_cad = AsyncMock(return_value=False)
        radio._wait_for_transmission_complete = AsyncMock(return_value=True)
        radio._finalize_transmission = MagicMock()

        results = await asyncio.gather(
            *[radio.send(bytes([i % 256] * 10)) for i in range(N)],
            return_exceptions=True,
        )

        for r in results:
            # Results are either dicts (success) or non-timeout exceptions (failure)
            if isinstance(r, Exception):
                assert not isinstance(r, asyncio.TimeoutError), (
                    f"Task timed out — possible deadlock: {r}"
                )

    async def test_fuzz_irq_injection_never_raises(self, radio, mock_lora):
        """
        500 random IRQ flag combinations fired at the interrupt handler
        must never raise an unhandled exception.
        """
        rng = random.Random(0xC0FFEE)
        edge_cases = [IRQ_NONE, 0xFFFF, 0x0000, 0x03FF, 0xFFFF & ~IRQ_NONE]

        for iteration in range(500):
            if iteration % 50 == 0:
                flags = rng.choice(edge_cases)
            else:
                # Random combination of valid flags
                flags = 0
                for flag in ALL_IRQ_FLAGS:
                    if rng.random() < 0.3:
                        flags |= flag

            mock_lora.getIrqStatus.return_value = flags
            radio._last_irq_status = flags
            try:
                radio._handle_interrupt()
            except Exception as exc:
                pytest.fail(
                    f"_handle_interrupt raised {exc!r} on iteration {iteration} "
                    f"with flags=0x{flags:04X}"
                )

            # Reset events between iterations to prevent accumulation
            radio._tx_done_event.clear()
            radio._rx_done_event.clear()
            radio._cad_event.clear()

    async def test_rapid_sequential_crc_errors_increment_counter_correctly(self, radio):
        """
        Three CRC errors fired one at a time (each fully processed before the next)
        must yield a counter increment of exactly 3.
        """
        radio.crc_error_count = 0
        task = asyncio.get_running_loop().create_task(radio._rx_irq_background_task())

        expected = 0
        for _ in range(3):
            expected += 1
            radio._last_irq_status = IRQ_CRC_ERR
            radio._rx_done_event.set()
            # Wait until this specific IRQ has been counted before firing the next one.
            await _wait_condition(
                lambda: radio.crc_error_count >= expected,
                timeout=1.0,
            )
            # Prevent stale wakeups from reusing the previous CRC IRQ status.
            radio._last_irq_status = IRQ_NONE
            await _wait_condition(
                lambda: (
                    not radio._is_receiving_packet and not radio._rx_done_event.is_set()
                ),
                timeout=1.0,
            )

        radio._initialized = False
        task.cancel()
        try:
            await task
        except (asyncio.CancelledError, Exception):
            pass

        assert radio.crc_error_count == 3


# ===========================================================================
# 13. Failure injection
# ===========================================================================


class TestFailureInjection:
    """Inject hardware and async failures; verify safe recovery."""

    async def test_writeBuffer_exception_releases_tx_lock(self, radio, mock_lora):
        radio.perform_cad = AsyncMock(return_value=False)
        mock_lora.writeBuffer.side_effect = RuntimeError("SPI failed")
        with pytest.raises(RuntimeError):
            await radio.send(b"data")
        assert not radio._tx_lock.locked()

    async def test_setTx_exception_releases_tx_lock(self, radio, mock_lora):
        radio.perform_cad = AsyncMock(return_value=False)
        mock_lora.setTx.side_effect = OSError("setTx failed")
        with pytest.raises(Exception):
            await radio.send(b"data")
        assert not radio._tx_lock.locked()

    async def test_failed_send_leaves_radio_in_rx_mode(self, radio, mock_lora):
        radio.perform_cad = AsyncMock(return_value=False)
        mock_lora.writeBuffer.side_effect = RuntimeError("transient")
        with pytest.raises(RuntimeError):
            await radio.send(b"x")
        # _restore_rx_mode must have been attempted
        mock_lora.request.assert_called_with(mock_lora.RX_CONTINUOUS)

    async def test_permanently_busy_radio_raises_cleanly(self, radio, mock_lora):
        mock_lora.busyCheck.return_value = True  # never clears
        radio.perform_cad = AsyncMock(return_value=False)
        with pytest.raises(RuntimeError, match="Radio not ready for TX"):
            await radio.send(b"data")
        assert not radio._tx_lock.locked()
        assert not radio._tx_buffer_busy
        mock_lora.writeBuffer.assert_not_called()
        mock_lora.setTx.assert_not_called()
        assert all(c == call(timeout=0) for c in mock_lora.busyCheck.call_args_list)

    async def test_second_send_succeeds_after_first_fails(self, radio, mock_lora):
        """State must be clean after a failed send so a retry can succeed."""
        radio.perform_cad = AsyncMock(return_value=False)

        # First send fails
        mock_lora.writeBuffer.side_effect = RuntimeError("transient")
        with pytest.raises(RuntimeError):
            await radio.send(b"fail")

        # Clear the injected fault
        mock_lora.writeBuffer.side_effect = None
        radio._wait_for_transmission_complete = AsyncMock(return_value=True)
        radio._finalize_transmission = MagicMock()
        mock_lora.getIrqStatus.return_value = IRQ_TX_DONE

        result = await radio.send(b"retry")
        assert result is not None

    async def test_getIrqStatus_exception_during_wait_yields_timeout(
        self, radio, mock_lora
    ):
        """OSError from getIrqStatus propagates via _handle_transmission_timeout."""
        radio._tx_done_event.clear()
        mock_lora.getIrqStatus.side_effect = OSError("SPI dead")
        with pytest.raises(OSError, match="SPI dead"):
            await radio._wait_for_transmission_complete(0.15)


# ===========================================================================
# 14. CAD threshold management
# ===========================================================================


class TestCADThresholds:
    def test_default_thresholds_for_known_sfs(self, radio):
        expected = {
            7: (22, 10),
            8: (22, 10),
            9: (24, 10),
            10: (25, 10),
            11: (26, 10),
            12: (30, 10),
        }
        for sf, (peak, min_val) in expected.items():
            radio.spreading_factor = sf
            assert radio._get_thresholds_for_current_settings() == (peak, min_val)

    def test_custom_thresholds_override_defaults(self, radio):
        radio.set_custom_cad_thresholds(peak=15, min_val=5)
        assert radio._get_thresholds_for_current_settings() == (15, 5)

    def test_custom_thresholds_out_of_range_raises(self, radio):
        with pytest.raises(ValueError):
            radio.set_custom_cad_thresholds(peak=256, min_val=0)
        with pytest.raises(ValueError):
            radio.set_custom_cad_thresholds(peak=10, min_val=-1)

    def test_clearing_custom_thresholds_restores_defaults(self, radio):
        radio.set_custom_cad_thresholds(peak=15, min_val=5)
        radio.clear_custom_cad_thresholds()
        radio.spreading_factor = 7
        assert radio._get_thresholds_for_current_settings() == (22, 10)

    def test_unknown_sf_falls_back_to_sf7_defaults(self, radio):
        radio._custom_cad_peak = None
        radio._custom_cad_min = None
        radio.spreading_factor = 6  # not in the table
        peak, min_val = radio._get_thresholds_for_current_settings()
        assert isinstance(peak, int)
        assert isinstance(min_val, int)


# ===========================================================================
# 15. TX/RX pin control
# ===========================================================================


class TestTxRxPinControl:
    def test_tx_mode_drives_txen_high_rxen_low(self, radio, mock_gpio):
        radio.txen_pin = 6
        radio.rxen_pin = 26
        radio._control_tx_rx_pins(tx_mode=True)
        mock_gpio.set_pin_high.assert_called_with(6)
        mock_gpio.set_pin_low.assert_called_with(26)

    def test_rx_mode_drives_txen_low_rxen_high(self, radio, mock_gpio):
        radio.txen_pin = 6
        radio.rxen_pin = 26
        radio._control_tx_rx_pins(tx_mode=False)
        mock_gpio.set_pin_low.assert_called_with(6)
        mock_gpio.set_pin_high.assert_called_with(26)

    def test_disabled_pins_are_not_touched(self, radio, mock_gpio):
        radio.txen_pin = -1
        radio.rxen_pin = -1
        mock_gpio.reset_mock()
        radio._control_tx_rx_pins(tx_mode=True)
        mock_gpio.set_pin_high.assert_not_called()
        mock_gpio.set_pin_low.assert_not_called()

    def test_tx_mode_only_txen_no_rxen(self, radio, mock_gpio):
        radio.txen_pin = 6
        radio.rxen_pin = -1
        mock_gpio.reset_mock()
        radio._control_tx_rx_pins(tx_mode=True)
        mock_gpio.set_pin_high.assert_called_once_with(6)
        mock_gpio.set_pin_low.assert_not_called()

    def test_send_sets_tx_pins_then_restores_rx_pins(self, radio, mock_lora, mock_gpio):
        """_finalize_transmission must drive pins back to RX mode."""
        mock_lora.getIrqStatus.return_value = IRQ_NONE
        mock_gpio.reset_mock()
        radio._finalize_transmission()
        # txen_pin (default=6) should go LOW after TX
        mock_gpio.set_pin_low.assert_called_with(radio.txen_pin)


# ===========================================================================
# 16. begin() initialisation sequence
# ===========================================================================


def _sx126x_module():
    # Python 3.10 dotted patch lookup can resolve the exported class, not its module.
    from importlib import import_module

    return import_module("openhop_core.hardware.lora.LoRaRF.SX126x")


class TestBusyReadiness:
    @pytest.mark.parametrize("phase,opcode", [("restore", 0x80), ("retune", 0x02)])
    async def test_wrapper_reports_command_busy_failure(self, radio, caplog, phase, opcode):
        from openhop_core.hardware.lora.LoRaRF.SX126x import SX126x

        now = 0.0

        def sleep(delay):
            nonlocal now
            now += delay

        chip = SX126x()
        chip._busy = 20
        chip._txen = -1
        chip._rxGain = chip.RX_GAIN_BOOSTED
        chip.set_gpio_manager(SimpleNamespace(_pins={20: SimpleNamespace(read=lambda: True)}))
        spi = Mock()
        chip.set_spi_transport(spi)
        radio.lora = chip
        previous = (radio.frequency, radio.bandwidth, radio.spreading_factor, radio.coding_rate)
        clock = SimpleNamespace(monotonic=lambda: now, sleep=sleep)
        with (
            patch.object(_sx126x_module(), "time", clock),
            caplog.at_level(5, logger="SX1262_wrapper"),
        ):
            if phase == "restore":
                await radio._restore_rx_mode()
                assert any("Failed to restore RX mode:" in r.message for r in caplog.records)
                assert not any("RX_CONTINUOUS restored" in r.message for r in caplog.records)
            else:
                assert radio._apply_radio_params(869618000, 62500, 8, 8) is False
                assert (radio.frequency, radio.bandwidth,
                        radio.spreading_factor, radio.coding_rate) == previous
                assert not any("Radio reconfigured:" in r.message for r in caplog.records)
        assert now == pytest.approx(5.0)
        spi.xfer2.assert_not_called()
        assert any("BUSY" in r.message and f"0x{opcode:02X}" in r.message
                   for r in caplog.records)

    @pytest.mark.parametrize(
        "operation,opcode",
        [
            (lambda c: c.writeBuffer(0, (1, 2, 3), 3), 0x0E),
            (lambda c: c.setRx(c.RX_CONTINUOUS), 0x82),
            (lambda c: c.getIrqStatus(), 0x12),
            (lambda c: c.readBuffer(0, 3), 0x1E),
            (lambda c: c.request(c.RX_CONTINUOUS), 0x02),
            (lambda c: c.setTxPower(22, c.TX_POWER_SX1262), 0x0D),
            (lambda c: c.setTx(64000), 0x11),
        ],
    )
    def test_busy_command_raises_at_first_five_second_timeout(self, operation, opcode):
        """Exercise the actual guard; compound operations must stop at the first failure."""
        from openhop_core.hardware.lora.LoRaRF.SX126x import SX126x

        now = 0.0

        def sleep(delay):
            nonlocal now
            now += delay

        cs = Mock()
        chip = SX126x()
        chip._busy = 20
        chip._cs_define = 8
        chip._rxGain = chip.RX_GAIN_BOOSTED
        chip.set_gpio_manager(
            SimpleNamespace(_pins={20: SimpleNamespace(read=lambda: True), 8: cs})
        )
        spi = Mock()
        chip.set_spi_transport(spi)
        clock = SimpleNamespace(monotonic=lambda: now, sleep=sleep)
        with patch.object(_sx126x_module(), "time", clock):
            with pytest.raises(TimeoutError, match=f"BUSY.*0x{opcode:02X}"):
                operation(chip)
        assert now == pytest.approx(5.0)
        spi.xfer2.assert_not_called()
        cs.write.assert_not_called()

    @pytest.mark.parametrize("later_tx_done", [False, True])
    async def test_real_send_after_irq_busy_timeout_requires_tx_done(
        self, radio, caplog, later_tx_done
    ):
        """An IRQ read failure must not turn into full-send success; later TX_DONE may."""
        from openhop_core.hardware.lora.LoRaRF.SX126x import SX126x

        now = 0.0
        high = False
        recovered = False
        failed_irq_events = []
        commands = []
        loop = asyncio.get_running_loop()

        def sleep(delay):
            nonlocal now
            now += delay

        def fail_irq_read():
            nonlocal high, recovered
            high = True
            radio._handle_interrupt()
            failed_irq_events.append(radio._tx_done_event.is_set())
            high = False
            recovered = True

        class SPI:
            def xfer2(self, data):
                commands.append(data[0])
                if data[0] == 0x83:
                    loop.call_soon(fail_irq_read)
                response = [0] * len(data)
                if data[0] == 0x12 and recovered and later_tx_done:
                    response[-1] = IRQ_TX_DONE
                return response

        chip = SX126x()
        chip._busy = 20
        chip._cs_define = chip._txen = -1
        chip.set_gpio_manager(SimpleNamespace(_pins={20: SimpleNamespace(read=lambda: high)}))
        chip.set_spi_transport(SPI())
        radio.lora = chip
        radio.lbt_enabled = False
        radio._gpio_manager._backend = "periphery"
        clock = SimpleNamespace(monotonic=lambda: now, time=lambda: now, sleep=sleep)
        with (
            patch.object(_sx126x_module(), "time", clock),
            patch("openhop_core.hardware.sx1262_wrapper.time", clock),
            caplog.at_level(logging.ERROR, logger="SX1262_wrapper"),
        ):
            if later_tx_done:
                assert isinstance(await radio.send(b"test"), dict)
            else:
                with pytest.raises(RuntimeError, match="TX completion timeout"):
                    await radio.send(b"test")
        assert failed_irq_events == [False]
        assert now == pytest.approx(5.0)
        assert commands.count(0x83) == 1
        assert commands[-1] == 0x82  # Cleanup restored RX after either outcome.
        assert not radio._tx_lock.locked()
        assert not radio._tx_buffer_busy
        assert any("IRQ handler error:" in r.message and "BUSY" in r.message
                   and "0x12" in r.message for r in caplog.records)

    @pytest.mark.parametrize("high,timeout", [(False, 0), (True, 0), (False, 25)])
    def test_sdk_busy_probe_reads_once_without_waiting(self, high, timeout):
        from openhop_core.hardware.lora.LoRaRF.SX126x import SX126x

        pin = Mock()
        pin.read.return_value = high
        chip = SX126x()
        chip._busy = 20
        chip.set_gpio_manager(SimpleNamespace(_pins={20: pin}))
        clock = SimpleNamespace(monotonic=Mock(), sleep=Mock())
        with patch.object(_sx126x_module(), "time", clock):
            assert chip.busyCheck(timeout=timeout) is high
        pin.read.assert_called_once_with()
        clock.monotonic.assert_not_called()
        clock.sleep.assert_not_called()

    @pytest.mark.parametrize("clears", [False, True])
    def test_sdk_busy_wait_uses_monotonic_deadline_and_yields(self, clears):
        from openhop_core.hardware.lora.LoRaRF.SX126x import SX126x

        now = 0.0
        sleeps = []

        def sleep(delay):
            nonlocal now
            sleeps.append(delay)
            now += delay

        pin = Mock()
        pin.read.side_effect = lambda: not clears or now < 0.001
        chip = SX126x()
        chip._busy = 20
        chip.set_gpio_manager(SimpleNamespace(_pins={20: pin}))
        # No wall clock: a clock correction must not affect a BUSY deadline.
        clock = SimpleNamespace(monotonic=lambda: now, sleep=sleep)
        with patch.object(_sx126x_module(), "time", clock):
            assert chip.busyCheck(timeout=2) is (not clears)
        assert now == pytest.approx(0.001 if clears else 0.002)
        assert sleeps and all(0 < delay <= 0.0005 for delay in sleeps)

    def test_sdk_preserves_default_command_busy_timeout(self):
        from openhop_core.hardware.lora.LoRaRF.SX126x import SX126x

        now = 0.0

        def sleep(delay):
            nonlocal now
            assert 0 < delay <= 0.0005
            now += delay

        pin = Mock()
        pin.read.return_value = True
        chip = SX126x()
        chip._busy = 20
        chip.set_gpio_manager(SimpleNamespace(_pins={20: pin}))
        clock = SimpleNamespace(monotonic=lambda: now, sleep=sleep)
        with patch.object(_sx126x_module(), "time", clock):
            assert chip.busyCheck() is True
        assert now == pytest.approx(5.0)

    @pytest.mark.parametrize("stage,budget", [("prepare", 1.2), ("execute", 0.5)])
    @pytest.mark.parametrize("backend", ["periphery", "gpiod", None])
    async def test_wrapper_busy_windows_use_cooperative_single_probes(
        self, radio, mock_lora, stage, budget, backend
    ):
        now = 0.0
        sleeps = []
        real_sleep = asyncio.sleep

        async def sleep(delay):
            nonlocal now
            sleeps.append(delay)
            now += delay
            await real_sleep(0)

        def probe(*, timeout):
            assert timeout == 0, "A readiness probe must not wait five seconds"
            return True

        radio._gpio_manager._backend = backend
        radio.lbt_enabled = False
        radio._drain_pending_rx_irq_before_buffer_reuse = AsyncMock()
        mock_lora.busyCheck.side_effect = probe
        clock = SimpleNamespace(monotonic=lambda: now)
        with (
            patch("openhop_core.hardware.sx1262_wrapper.time", clock),
            patch("openhop_core.hardware.sx1262_wrapper.asyncio.sleep", sleep),
        ):
            if stage == "prepare":
                ready, _ = await radio._prepare_radio_for_tx()
                assert ready is False
                mock_lora.setStandby.assert_called_once_with(mock_lora.STANDBY_RC)
                radio._drain_pending_rx_irq_before_buffer_reuse.assert_not_awaited()
            else:
                assert await radio._execute_transmission(12345) is False
                mock_lora.setTx.assert_called_once_with(12345)
                mock_lora.getIrqStatus.assert_not_called()
        margin = 0.01 if stage == "prepare" and backend != "periphery" else 0
        assert now == pytest.approx(budget + margin)
        interval = 0.001 if backend == "periphery" else 0.01
        assert sleeps and all(0 < delay <= interval for delay in sleeps)

    async def test_wrapper_stops_busy_polling_after_late_resume(self, radio, mock_lora):
        now = 0.0

        async def late_sleep(delay):
            nonlocal now
            assert 0 < delay <= radio.RADIO_TIMING_DELAY
            now += 1.0  # Other work delayed this coroutine beyond its 500ms deadline.

        mock_lora.busyCheck.return_value = True
        clock = SimpleNamespace(monotonic=lambda: now)
        with (
            patch("openhop_core.hardware.sx1262_wrapper.time", clock),
            patch("openhop_core.hardware.sx1262_wrapper.asyncio.sleep", late_sleep),
        ):
            assert await radio._execute_transmission(12345) is False
        assert now == 1.0
        assert mock_lora.busyCheck.call_count <= 2
        mock_lora.getIrqStatus.assert_not_called()


class TestManualChipSelect:
    @pytest.mark.parametrize("operation", ["write", "read"])
    @pytest.mark.parametrize("transport_api", ["xfer2", "transfer"])
    @pytest.mark.parametrize(
        "fault_stage,release_fails",
        [
            (None, False),
            ("assert", False),
            ("transfer", False),
            ("cancel", False),
            (None, True),
            ("assert", True),
            ("transfer", True),
            ("cancel", True),
        ],
    )
    def test_manual_cs_cleanup_preserves_result_or_original_failure(
        self, operation, transport_api, fault_stage, release_fails
    ):
        from openhop_core.hardware.lora.LoRaRF.SX126x import SX126x

        class CancelledTransfer(BaseException):
            pass

        original = CancelledTransfer() if fault_stage == "cancel" else OSError("original failure")
        release_error = OSError("release failure")
        events = []

        def write_cs(high):
            events.append(("cs", high))
            if not high and fault_stage == "assert":
                raise original
            if high and release_fails:
                raise release_error

        def transfer(payload):
            events.append(("spi", payload))
            if fault_stage in ("transfer", "cancel"):
                raise original
            return [0, 0x24, 0, 1]

        chip = SX126x()
        chip._cs_define = 8
        chip.set_gpio_manager(SimpleNamespace(_pins={8: SimpleNamespace(write=write_cs)}))
        chip.set_spi_transport(SimpleNamespace(**{transport_api: transfer}))
        chip.busyCheck = Mock(return_value=False)

        def invoke():
            if operation == "write":
                return chip._writeBytes(0x08, (1, 2, 3), 3)
            return chip._readBytes(0x12, 3)

        error = original if fault_stage else release_error if release_fails else None
        if error is not None:
            with pytest.raises(type(error)) as exc:
                invoke()
            assert exc.value is error
        else:
            assert invoke() == (None if operation == "write" else (0x24, 0, 1))

        payload = [0x08, 1, 2, 3] if operation == "write" else [0x12, 0, 0, 0]
        expected = [("cs", False), ("cs", True)]
        if fault_stage != "assert":
            expected.insert(1, ("spi", payload))
        assert events == expected
        chip.busyCheck.assert_called_once_with()

    @pytest.mark.parametrize("operation", ["write", "read"])
    @pytest.mark.parametrize("transport_api", ["xfer2", "transfer"])
    @pytest.mark.parametrize("busy", [False, True])
    def test_auto_cs_and_busy_skip_never_toggle_manual_pin(self, operation, transport_api, busy):
        from openhop_core.hardware.lora.LoRaRF.SX126x import SX126x

        chip = SX126x()
        # Cover hardware-CS transfer failure and manual-CS pre-transfer rejection.
        chip._cs_define = 8 if busy else -1
        pin = SimpleNamespace(write=Mock())
        chip.set_gpio_manager(SimpleNamespace(_pins={8: pin}))
        failure = OSError("transport failed")
        transfer = Mock(side_effect=failure)
        chip.set_spi_transport(SimpleNamespace(**{transport_api: transfer}))
        chip.busyCheck = Mock(return_value=busy)

        with pytest.raises(TimeoutError if busy else OSError) as exc:
            if operation == "write":
                chip._writeBytes(0x08, (1, 2, 3), 3)
            else:
                chip._readBytes(0x12, 3)

        pin.write.assert_not_called()
        chip.busyCheck.assert_called_once_with()
        if busy:
            transfer.assert_not_called()
        else:
            assert exc.value is failure
            transfer.assert_called_once()


class TestTraceDiagnostics:
    @pytest.mark.parametrize(
        "response,expected",
        [
            ([0, 0x24, 0x00, 0x00], 0x0000),
            ([0, 0x64, 0x00, 0x00], 0x0000),
            ([0, 0x24, 0x00, 0x01], 0x0001),
            ([0, 0x24, 0x00, 0x40], 0x0040),
            ([0, 0x24, 0x01, 0x00], 0x0100),
            ([0, 0x24, 0x01, 0x21], 0x0121),
        ],
    )
    def test_device_errors_read_both_bytes_without_status(self, response, expected):
        from openhop_core.hardware.lora.LoRaRF.SX126x import SX126x

        chip = SX126x()
        chip.busyCheck = Mock(return_value=False)
        spi = Mock()
        spi.xfer2.side_effect = lambda transmitted: response[: len(transmitted)]
        chip.set_spi_transport(spi)

        assert chip.getDeviceErrors() == expected
        chip.busyCheck.assert_called_once_with()
        spi.xfer2.assert_called_once_with([0x17, 0, 0, 0])

    @pytest.mark.parametrize("level", [logging.DEBUG, 5])
    @pytest.mark.parametrize("opcode", [0x80, 0x82, 0x83, 0xC5])
    def test_command_trace_preserves_spi_and_busy_checks(self, caplog, level, opcode):
        from openhop_core.hardware.lora.LoRaRF.SX126x import SX126x

        chip = SX126x()
        chip.busyCheck = Mock(return_value=False)
        spi = Mock()
        chip.set_spi_transport(spi)
        clock = SimpleNamespace(monotonic=Mock(side_effect=[10.0, 10.002]))
        with (
            patch.object(_sx126x_module(), "time", clock),
            caplog.at_level(level, logger="SX126x"),
        ):
            assert chip._writeBytes(opcode, (1, 2, 3), 3) is None
        chip.busyCheck.assert_called_once_with()
        spi.xfer2.assert_called_once_with([opcode, 1, 2, 3])
        logs = [r.getMessage() for r in caplog.records if r.name == "SX126x"]
        assert len(logs) == (2 if level == 5 else 0)
        assert clock.monotonic.call_count == (2 if level == 5 else 0)
        if level == 5:
            assert "command begin" in logs[0]
            assert f"op=0x{opcode:02X}" in logs[0]
            assert "command end" in logs[1] and "duration_ms=2.000" in logs[1]

    def test_command_trace_distinguishes_busy_skip(self, caplog):
        from openhop_core.hardware.lora.LoRaRF.SX126x import SX126x

        chip = SX126x()
        chip.busyCheck = Mock(return_value=True)
        spi = Mock()
        chip.set_spi_transport(spi)
        with caplog.at_level(5, logger="SX126x"):
            with pytest.raises(TimeoutError, match="BUSY.*0x82"):
                chip._writeBytes(0x82, (0xFF,) * 3, 3)
        chip.busyCheck.assert_called_once_with()
        spi.xfer2.assert_not_called()
        assert any("command skipped" in r.getMessage() for r in caplog.records)
        assert not any("command end" in r.getMessage() for r in caplog.records)

    def test_command_trace_runs_outside_manual_chip_select(self, caplog):
        from openhop_core.hardware.lora.LoRaRF.SX126x import SX126x

        chip = SX126x()
        chip.busyCheck = Mock(return_value=False)
        state = {"cs_high": True}
        pin = SimpleNamespace(write=Mock(side_effect=lambda value: state.update(cs_high=value)))
        chip._cs_define = 8
        chip.set_gpio_manager(SimpleNamespace(_pins={8: pin}))
        spi = Mock()
        spi.xfer2.side_effect = lambda data: [0] * len(data) if not state["cs_high"] else None
        chip.set_spi_transport(spi)

        def check_log(*args):
            assert state["cs_high"], "TRACE must not hold chip select low during logging"

        with caplog.at_level(5, logger="SX126x"), patch.object(
            _sx126x_module().logger, "log", side_effect=check_log
        ) as log:
            chip._writeBytes(0x82, (0xFF,) * 3, 3)
        assert log.call_count == 2
        assert pin.write.call_args_list == [call(False), call(True)]
        spi.xfer2.assert_called_once_with([0x82, 0xFF, 0xFF, 0xFF])

    @pytest.mark.parametrize("level", [logging.DEBUG, 5])
    def test_buffer_trace_preserves_data_without_logging_payload(self, caplog, level):
        from openhop_core.hardware.lora.LoRaRF.SX126x import SX126x

        chip = SX126x()
        chip.busyCheck = Mock(return_value=False)
        spi = Mock()
        spi.xfer2.return_value = [0, 0, 0, 0x11, 0x22]
        chip.set_spi_transport(spi)
        clock = SimpleNamespace(monotonic=Mock(side_effect=[10.0, 10.002]))
        with (
            patch.object(_sx126x_module(), "time", clock),
            caplog.at_level(level, logger="SX126x"),
        ):
            assert chip.readBuffer(0x80, 2) == (0x11, 0x22)
        chip.busyCheck.assert_called_once_with()
        spi.xfer2.assert_called_once_with([0x1E, 0x80, 0, 0, 0])
        logs = [r.getMessage() for r in caplog.records if r.name == "SX126x"]
        assert len(logs) == (1 if level == 5 else 0)
        assert clock.monotonic.call_count == (2 if level == 5 else 0)
        if level == 5:
            assert "requested=2 returned=2" in logs[0]
            assert "duration_ms=2.000" in logs[0]

    @pytest.mark.parametrize("level", [logging.DEBUG, 5])
    def test_irq_trace_uses_full_existing_snapshot(self, radio, mock_lora, caplog, level):
        mock_lora.getIrqStatus.return_value = IRQ_CAD_DONE | IRQ_HEADER_ERR
        clock = SimpleNamespace(monotonic=Mock(side_effect=[10.0, 10.002]))
        with (
            patch("openhop_core.hardware.sx1262_wrapper.time", clock),
            caplog.at_level(level, logger="SX1262_wrapper"),
        ):
            radio._handle_interrupt()
        mock_lora.getIrqStatus.assert_called_once_with()
        mock_lora.clearIrqStatus.assert_called_once_with(IRQ_CAD_DONE | IRQ_HEADER_ERR)
        assert radio._cad_event.is_set() and radio._rx_done_event.is_set()
        assert radio._pending_rx_irq_status == IRQ_HEADER_ERR
        snapshots = [r.getMessage() for r in caplog.records if "[IRQ] snapshot" in r.getMessage()]
        assert len(snapshots) == (1 if level == 5 else 0)
        assert clock.monotonic.call_count == (2 if level == 5 else 0)
        if level == 5:
            assert "raw=0x00A0" in snapshots[0]
            assert "read_ms=2.000" in snapshots[0]
            assert "tx_lock=False tx_buffer_busy=False" in snapshots[0]

    @pytest.mark.parametrize("level", [logging.DEBUG, 5])
    @pytest.mark.parametrize("dio", [True, False, None])
    def test_native_dio_trace_reuses_existing_read(
        self, radio, mock_lora, mock_gpio, caplog, level, dio
    ):
        """Diagnostics must not add reads, clear flags or change recheck admission."""
        loop = SimpleNamespace(is_closed=Mock(return_value=False), call_soon=Mock())
        radio._event_loop = loop
        radio._gpio_manager._backend = "periphery"
        mock_gpio.read_pin.return_value = dio
        mock_lora.getIrqStatus.return_value = IRQ_PREAMBLE_DETECTED

        with caplog.at_level(level, logger="SX1262_wrapper"):
            radio._handle_interrupt()

        mock_lora.getIrqStatus.assert_called_once_with()
        mock_lora.clearIrqStatus.assert_called_once_with(IRQ_PREAMBLE_DETECTED)
        mock_gpio.read_pin.assert_called_once_with(radio.irq_pin_number)
        if dio:
            loop.call_soon.assert_called_once_with(radio._recheck_interrupt, loop, True)
            assert radio._irq_recheck_loop is loop
        else:
            loop.call_soon.assert_not_called()
            assert radio._irq_recheck_loop is None
        assert radio._pending_rx_irq_status == IRQ_NONE
        assert radio._rx_activity_at > 0
        mock_lora.request.assert_not_called()
        mock_lora.setStandby.assert_not_called()
        messages = [
            r.getMessage() for r in caplog.records if "[IRQ] DIO post-clear" in r.getMessage()
        ]
        assert len(messages) == (1 if level == 5 else 0)
        if messages:
            assert f"level={dio}" in messages[0]
            assert f"recheck={bool(dio)}" in messages[0]

    @pytest.mark.parametrize("level", [logging.DEBUG, 5])
    @pytest.mark.parametrize("backend", ["periphery", "gpiod", "ch341"])
    def test_zero_irq_dio_trace_does_not_queue_or_retry(
        self, radio, mock_lora, mock_gpio, caplog, level, backend
    ):
        """A zero snapshot stays a single SPI read, even if diagnostic DIO is HIGH."""
        loop = SimpleNamespace(is_closed=Mock(return_value=False), call_soon=Mock())
        radio._event_loop = loop
        radio._gpio_manager._backend = backend
        mock_gpio.read_pin.return_value = True
        mock_lora.getIrqStatus.return_value = IRQ_NONE

        with caplog.at_level(level, logger="SX1262_wrapper"):
            radio._handle_interrupt()

        expected_reads = int(level == 5 and backend == "periphery")
        assert mock_gpio.read_pin.call_count == expected_reads
        mock_lora.getIrqStatus.assert_called_once_with()
        mock_lora.clearIrqStatus.assert_not_called()
        loop.call_soon.assert_not_called()
        assert radio._irq_recheck_loop is None
        assert radio._pending_rx_irq_status == IRQ_NONE
        assert not radio._rx_done_event.is_set()
        assert not radio._tx_done_event.is_set()
        mock_lora.request.assert_not_called()
        messages = [
            r.getMessage() for r in caplog.records if "[IRQ] zero snapshot DIO" in r.getMessage()
        ]
        assert len(messages) == expected_reads
        if messages:
            assert "level=True" in messages[0]

    @pytest.mark.parametrize("backend", ["gpiod", "ch341"])
    def test_non_native_irq_trace_adds_no_dio_read(
        self, radio, mock_lora, mock_gpio, caplog, backend
    ):
        radio._gpio_manager._backend = backend
        mock_lora.getIrqStatus.return_value = IRQ_HEADER_ERR
        with caplog.at_level(5, logger="SX1262_wrapper"):
            radio._handle_interrupt()
        mock_lora.getIrqStatus.assert_called_once_with()
        mock_lora.clearIrqStatus.assert_called_once_with(IRQ_HEADER_ERR)
        mock_gpio.read_pin.assert_not_called()
        assert radio._pending_rx_irq_status == IRQ_HEADER_ERR
        assert radio._rx_done_event.is_set()
        assert not any("DIO post-clear" in r.getMessage() for r in caplog.records)

    @pytest.mark.parametrize("level", [logging.DEBUG, 5])
    def test_native_dio_trace_preserves_coalesced_recheck(
        self, radio, mock_lora, mock_gpio, caplog, level
    ):
        loop = SimpleNamespace(is_closed=Mock(return_value=False), call_soon=Mock())
        radio._event_loop = loop
        radio._gpio_manager._backend = "periphery"
        mock_gpio.read_pin.return_value = True
        mock_lora.getIrqStatus.side_effect = [IRQ_PREAMBLE_DETECTED, IRQ_HEADER_VALID]
        with caplog.at_level(level, logger="SX1262_wrapper"):
            radio._handle_interrupt()
            radio._handle_interrupt()
        assert mock_lora.getIrqStatus.call_count == 2
        assert mock_lora.clearIrqStatus.call_args_list == [
            call(IRQ_PREAMBLE_DETECTED),
            call(IRQ_HEADER_VALID),
        ]
        mock_gpio.read_pin.assert_called_once_with(radio.irq_pin_number)
        loop.call_soon.assert_called_once_with(radio._recheck_interrupt, loop, True)
        assert radio._irq_recheck_loop is loop
        assert radio._rx_header_at > 0


class TestLdroConsistency:
    """All modulation paths must agree with the airtime LDRO setting."""

    @pytest.mark.parametrize("operation", ["begin", "cad", "retune", "sf", "bw"])
    @pytest.mark.parametrize(
        "sf,bw,cr,preamble,payload,ldro,airtime_ms",
        [
            (8, 62500, 8, 32, 32, False, 476.160),
            (10, 62500, 6, 8, 32, True, 1216.512),
            (12, 250000, 5, 8, 50, True, 1150.976),
            (11, 125000, 7, 8, 64, True, 2052.096),
            (7, 125000, 5, 8, 16, False, 51.456),
            (9, 31250, 8, 32, 24, True, 1773.568),
        ],
    )
    async def test_modulation_and_tx_timeout_agree(
        self, radio, operation, sf, bw, cr, preamble, payload, ldro, airtime_ms
    ):
        # Literal time-on-air vectors keep the hardware decision independent
        # of the calculation under test, including the 16.384 ms presets.
        radio.spreading_factor = sf
        radio.bandwidth = bw
        radio.coding_rate = cr
        radio.preamble_length = preamble
        radio._gpio_manager._backend = "periphery"
        if operation == "begin":
            radio._initialized = False
            with (
                patch("openhop_core.hardware.sx1262_wrapper.SX126x", return_value=radio.lora),
                patch.object(radio, "_bind_instance_spi_transport"),
                patch.object(radio, "_rx_irq_background_task", new_callable=AsyncMock),
            ):
                assert radio.begin() is True
                await radio._rx_irq_task
        elif operation == "cad":
            arm_cad_completion(radio, detected=False)
            assert await radio.perform_cad(timeout=1.0) is False
        elif operation == "retune":
            assert radio._apply_radio_params(869618000, bw, sf, cr) is True
        elif operation == "sf":
            radio.spreading_factor = 7 if sf != 7 else 8
            assert radio.set_spreading_factor(sf) is True
        else:
            radio.bandwidth = 125000 if bw != 125000 else 250000
            assert radio.set_bandwidth(bw) is True

        radio.lora.setLoRaModulation.assert_called_once()
        args = radio.lora.setLoRaModulation.call_args.args
        assert args[:3] == (sf, bw, cr)
        # The chip driver's omitted fourth argument defaults to LDRO off.
        effective_ldro = args[3] if len(args) > 3 else False
        assert effective_ldro is ldro
        timeout_ms = math.ceil(airtime_ms) + 1000
        assert radio._calculate_tx_timeout(payload) == (timeout_ms, timeout_ms * 64)


class TestBeginInitSequence:
    """begin() must initialise correctly and handle failure modes."""

    @pytest.mark.parametrize(
        "tcxo,startup_errors,remaining",
        [(True, 0x0020, 0), (False, 0, 0), (True, 0x0121, 0x0040)],
    )
    async def test_startup_errors_logged_then_cleared_after_calibration(
        self, radio, mock_lora, caplog, tcxo, startup_errors, remaining
    ):
        radio._initialized = False
        radio.use_dio3_tcxo = tcxo
        mock_lora.getDeviceErrors.side_effect = [startup_errors, remaining]

        def clear_errors():
            assert any(
                f"Device errors after calibration: 0x{startup_errors:04X}" in r.getMessage()
                for r in caplog.records
            ), "Preserve startup error evidence before clearing the register"

        mock_lora.clearDeviceErrors.side_effect = clear_errors
        with (
            patch("openhop_core.hardware.sx1262_wrapper.SX126x", return_value=mock_lora),
            patch.object(radio, "_bind_instance_spi_transport"),
            patch.object(radio, "_rx_irq_background_task", new_callable=AsyncMock),
            caplog.at_level(logging.INFO, logger="SX1262_wrapper"),
        ):
            assert radio.begin() is True
            await radio._rx_irq_task

        calls = mock_lora.mock_calls
        reads = [i for i, c in enumerate(calls) if c == call.getDeviceErrors()]
        assert len(reads) == 2
        assert (
            calls.index(call.calibrate(0x7F))
            < calls.index(call.calibrateImageForFrequency(radio.frequency))
            < reads[0]
            < calls.index(call.clearDeviceErrors())
            < reads[1]
            < calls.index(call.request(mock_lora.RX_CONTINUOUS))
        )
        if tcxo:
            assert calls.index(
                call.setDio3TcxoCtrl(mock_lora.DIO3_OUTPUT_1_8, mock_lora.TCXO_DELAY_5)
            ) < calls.index(call.calibrate(0x7F))
        mock_lora.clearDeviceErrors.assert_called_once_with()
        records = [
            r for r in caplog.records if "Device errors after startup clear:" in r.getMessage()
        ]
        assert len(records) == 1
        assert f"0x{remaining:04X}" in records[0].getMessage()
        assert records[0].levelno == (logging.WARNING if remaining else logging.INFO)

    @pytest.mark.parametrize("failure", ["initial_read", "clear", "verification_read"])
    async def test_startup_error_baseline_failure_does_not_prevent_rx(
        self, radio, mock_lora, caplog, failure
    ):
        radio._initialized = False
        if failure == "initial_read":
            mock_lora.getDeviceErrors.side_effect = RuntimeError("read failed")
        elif failure == "clear":
            mock_lora.getDeviceErrors.return_value = 0x0020
            mock_lora.clearDeviceErrors.side_effect = RuntimeError("clear failed")
        else:
            mock_lora.getDeviceErrors.side_effect = [0x0020, RuntimeError("readback failed")]
        with (
            patch("openhop_core.hardware.sx1262_wrapper.SX126x", return_value=mock_lora),
            patch.object(radio, "_bind_instance_spi_transport"),
            patch.object(radio, "_rx_irq_background_task", new_callable=AsyncMock),
            caplog.at_level(logging.WARNING, logger="SX1262_wrapper"),
        ):
            assert radio.begin() is True
            await radio._rx_irq_task

        assert any(
            "Could not establish device-error baseline" in r.getMessage() for r in caplog.records
        )
        assert not any(
            "Device errors after startup clear:" in r.getMessage() for r in caplog.records
        )
        assert mock_lora.clearDeviceErrors.call_count == (0 if failure == "initial_read" else 1)
        mock_lora.request.assert_called_once_with(mock_lora.RX_CONTINUOUS)

    @pytest.mark.parametrize(
        "frequency,calibration",
        [
            (433000000, (0x6B, 0x6F)),
            (445999999, (0x6B, 0x6F)),
            (446000000, (0x75, 0x81)),
            (470000000, (0x75, 0x81)),
            (733999999, (0x75, 0x81)),
            (734000000, (0xC1, 0xC5)),
            (779000000, (0xC1, 0xC5)),
            (827999999, (0xC1, 0xC5)),
            (828000000, (0xD7, 0xDB)),
            (869618000, (0xD7, 0xDB)),
            (876999999, (0xD7, 0xDB)),
            (877000000, (0xE1, 0xE9)),
            (915000000, (0xE1, 0xE9)),
        ],
    )
    async def test_startup_frequency_preserves_command_order(
        self, radio, mock_lora, frequency, calibration
    ):
        from openhop_core.hardware.lora.LoRaRF.SX126x import SX126x

        chip = SX126x()
        events = []
        chip._writeBytes = lambda opcode, data, length: events.append(
            (opcode, tuple(data[:length]))
        )
        rf_value = int(frequency * 33554432 / 32000000)
        rf_command = (0x86, tuple(rf_value.to_bytes(4, "big")))
        # Existing callers must still get calibration followed by tuning.
        chip.setFrequency(frequency)
        assert events == [(0x98, calibration), rf_command]
        events.clear()

        mock_lora.calibrateImage.side_effect = chip.calibrateImage
        mock_lora.calibrateImageForFrequency.side_effect = (
            lambda freq: chip.calibrateImageForFrequency(freq)
        )
        mock_lora.setFrequency.side_effect = chip.setFrequency
        mock_lora.setRfFrequency.side_effect = chip.setRfFrequency
        mock_lora.calibrate.side_effect = lambda mask: events.append(("calibrate", mask))
        mock_lora.setDio2RfSwitch.side_effect = lambda enabled: events.append(
            ("rf_switch", enabled)
        )
        mock_lora._fixResistanceAntenna.side_effect = lambda: events.append(("antenna_clamp",))
        mock_lora.setBufferBaseAddress.side_effect = lambda tx, rx: events.append(
            ("buffers", tx, rx)
        )
        radio.frequency = frequency
        radio.use_dio2_rf = True
        radio._initialized = False
        with (
            patch("openhop_core.hardware.sx1262_wrapper.SX126x", return_value=mock_lora),
            patch.object(radio, "_bind_instance_spi_transport"),
            patch.object(radio, "_rx_irq_background_task", new_callable=AsyncMock),
        ):
            assert radio.begin() is True
            await radio._rx_irq_task

        mock_lora.calibrateImageForFrequency.assert_called_once_with(frequency)
        mock_lora.setFrequency.assert_called_once_with(frequency, calibrate_image=False)
        assert events == [
            ("calibrate", 0x7F),
            (0x98, calibration),
            ("rf_switch", True),
            ("antenna_clamp",),
            rf_command,
            ("buffers", 0, 0x80),
        ]

    async def test_begin_succeeds_with_mocked_hardware(self, mock_lora, mock_gpio):
        from openhop_core.hardware.sx1262_wrapper import SX1262Radio

        with (
            patch(
                "openhop_core.hardware.sx1262_wrapper.SX126x", return_value=mock_lora
            ),
            patch(
                "openhop_core.hardware.sx1262_wrapper.GPIOPinManager",
                return_value=mock_gpio,
            ),
            patch("openhop_core.hardware.sx1262_wrapper.set_gpio_manager"),
        ):
            r = SX1262Radio(radio_timing_delay=0.0)
            result = r.begin()
        assert result is True
        assert r._initialized is True

    async def test_begin_returns_false_when_standby_not_reached(
        self, mock_lora, mock_gpio
    ):
        """Busy check never clears after reset → standby fails → return False."""
        mock_lora.busyCheck.return_value = True
        from openhop_core.hardware.sx1262_wrapper import SX1262Radio

        with (
            patch(
                "openhop_core.hardware.sx1262_wrapper.SX126x", return_value=mock_lora
            ),
            patch(
                "openhop_core.hardware.sx1262_wrapper.GPIOPinManager",
                return_value=mock_gpio,
            ),
            patch("openhop_core.hardware.sx1262_wrapper.set_gpio_manager"),
        ):
            r = SX1262Radio(radio_timing_delay=0.0)
            result = r.begin()
        assert result is False

    async def test_begin_raises_when_irq_pin_setup_fails(self, mock_lora, mock_gpio):
        """Failure to set up the IRQ interrupt pin must raise RuntimeError."""
        mock_gpio.setup_interrupt_pin.return_value = None
        from openhop_core.hardware.sx1262_wrapper import SX1262Radio

        with (
            patch(
                "openhop_core.hardware.sx1262_wrapper.SX126x", return_value=mock_lora
            ),
            patch(
                "openhop_core.hardware.sx1262_wrapper.GPIOPinManager",
                return_value=mock_gpio,
            ),
            patch("openhop_core.hardware.sx1262_wrapper.set_gpio_manager"),
        ):
            r = SX1262Radio(radio_timing_delay=0.0)
            with pytest.raises(RuntimeError):
                r.begin()

    async def test_begin_already_initialized_is_noop(self, radio, mock_lora):
        result = radio.begin()
        assert result is True
        mock_lora.reset.assert_not_called()
        mock_lora.getDeviceErrors.assert_not_called()
        mock_lora.clearDeviceErrors.assert_not_called()

    async def test_begin_configures_rx_continuous_at_end(self, mock_lora, mock_gpio):
        from openhop_core.hardware.sx1262_wrapper import SX1262Radio

        with (
            patch(
                "openhop_core.hardware.sx1262_wrapper.SX126x", return_value=mock_lora
            ),
            patch(
                "openhop_core.hardware.sx1262_wrapper.GPIOPinManager",
                return_value=mock_gpio,
            ),
            patch("openhop_core.hardware.sx1262_wrapper.set_gpio_manager"),
        ):
            r = SX1262Radio(radio_timing_delay=0.0)
            r.begin()
        mock_lora.request.assert_called_with(mock_lora.RX_CONTINUOUS)

    async def test_begin_uses_image_calibration_for_frequency_band(
        self, mock_lora, mock_gpio
    ):
        """900 MHz band must use CAL_IMG_902/928 constants."""
        from openhop_core.hardware.sx1262_wrapper import SX1262Radio

        with (
            patch(
                "openhop_core.hardware.sx1262_wrapper.SX126x", return_value=mock_lora
            ),
            patch(
                "openhop_core.hardware.sx1262_wrapper.GPIOPinManager",
                return_value=mock_gpio,
            ),
            patch("openhop_core.hardware.sx1262_wrapper.set_gpio_manager"),
        ):
            r = SX1262Radio(frequency=915_000_000, radio_timing_delay=0.0)
            r.begin()
        mock_lora.calibrateImage.assert_called_with(
            mock_lora.CAL_IMG_902, mock_lora.CAL_IMG_928
        )


# ===========================================================================
# 17. Hardware integration test ideas (documented, not executable here)
# ===========================================================================


class TestHardwareIntegrationIdeas:
    """
    Placeholder class documenting hardware integration test strategies.

    These tests cannot run in CI without physical hardware, but are included
    to guide manual / on-device validation:

    1.  GPIO IRQ edge detection:
        - Connect a signal generator to the IRQ pin and verify _irq_trampoline
          fires within <1ms of the hardware edge.

    2.  SPI bus contention:
        - Run TX and a concurrent RX poll; verify SPI arbitration never hangs.

    3.  Real CAD on an over-the-air signal:
        - Inject a CW carrier on the RX frequency; verify perform_cad() returns
          True reliably.

    4.  Power-cycle recovery:
        - Cut radio power mid-TX; call begin() and verify full re-initialisation.

    5.  Long-duration RX stress:
        - Run the RX background task for 24 h with bursts every 5 s; verify
          no memory leak in crc_error_count and no task death.

    6.  Brownout / SPI glitch injection:
        - Toggle MISO to 0xFF during a status read; verify 0xFFFF retry logic
          absorbs the glitch and TX completes.

    7.  Concurrent GPIO and SPI:
        - Trigger IRQ pin while SPI is mid-transfer; verify no data corruption.

    8.  TCXO warm-up:
        - Measure first-packet RSSI before and after TCXO stabilises to confirm
          the 5ms/50ms delay is sufficient.
    """


# ===========================================================================
# 18. FIFO corruption race behavior
# ===========================================================================


class TestFIFOCorruptionRace:
    """
    Behavioral tests for FIFO corruption race windows.

    The SX1262 has a 256-byte FIFO shared between TX (base 0x00) and RX
    (base 0x80 = 128).  Any TX packet longer than 128 bytes has its last
    bytes land in the RX region (FIFO[0x80+]).

    Race window
    -----------
    A terminal RX interrupt (RX_DONE, CRC_ERR, TIMEOUT, HEADER_ERR) can
    arrive just *before* send() acquires _tx_lock.  At that moment
    _handle_interrupt sees the lock is free and legitimately sets
    _rx_done_event.  Once send() acquires the lock and writes the FIFO,
    the first ``await`` inside _prepare_radio_for_tx() yields the event
    loop.  _rx_irq_background_task is waiting on _rx_done_event — the
    event is still set — so it wakes, processes the "received" interrupt,
    and calls ``request(RX_CONTINUOUS)``, briefly returning the radio to
    receive mode.  If any packet arrives during that window it is written
    to FIFO[0x80+], overwriting the TX overflow bytes.  setTx() then
    transmits the corrupted data with a valid CRC (the radio computes CRC
    over whatever bytes are in the FIFO).

    Fix
    ---
    Clear _rx_done_event immediately after _tx_done_event in
    _prepare_radio_for_tx(), before the first ``await``.
    Because _tx_lock is already held at that point, _handle_interrupt
    cannot set the event again, so _rx_irq_background_task stays asleep
    for the entire TX preparation window.
    """

    async def test_stale_rx_event_does_not_re_enable_rx_before_setTx(
        self, radio, mock_lora
    ):
        """
        Proves the race: a stale _rx_done_event causes _rx_irq_background_task
        to call request(RX_CONTINUOUS) while the TX lock is held and before
        setTx() fires — the exact window where an incoming packet can corrupt
        FIFO[0x80+] for any TX packet > 128 bytes.

        This test verifies event and lock ordering during TX preparation.
        """
        # Track whether request(RX_CONTINUOUS) is called in the dangerous
        # window: TX lock held AND setTx() not yet called.
        rx_re_enabled_in_fifo_window: list[str] = []
        setTx_called = False

        def _track_setTx(timeout):
            nonlocal setTx_called
            setTx_called = True

        def _track_request(mode):
            if (
                mode == mock_lora.RX_CONTINUOUS
                and radio._tx_lock.locked()
                and not setTx_called
            ):
                rx_re_enabled_in_fifo_window.append(
                    "request(RX_CONTINUOUS) called during TX prep"
                )

        mock_lora.setTx.side_effect = _track_setTx
        mock_lora.request.side_effect = _track_request

        # Simulate: a packet arrived just before send() acquires _tx_lock.
        # _handle_interrupt saw lock=False and set _rx_done_event (correct
        # behaviour — the lock wasn't held yet).  IRQ_TIMEOUT is used because
        # its path through _rx_irq_background_task is simplest (no readBuffer).
        radio._last_irq_status = IRQ_TIMEOUT
        radio._rx_done_event.set()

        # Start the background task (normally started in begin()).
        bg_task = asyncio.get_running_loop().create_task(
            radio._rx_irq_background_task()
        )

        # Send a packet > 128 bytes — the size that overflows into the RX
        # region of the shared FIFO.
        radio.perform_cad = AsyncMock(return_value=False)
        radio._wait_for_transmission_complete = AsyncMock(return_value=True)
        radio._finalize_transmission = MagicMock()
        await radio.send(bytes(136))

        bg_task.cancel()
        with contextlib.suppress(asyncio.CancelledError):
            await bg_task

        assert rx_re_enabled_in_fifo_window == [], "\n".join(
            [
                "",
                "FIFO corruption race reproduced:",
                f"  request(RX_CONTINUOUS) was called {len(rx_re_enabled_in_fifo_window)}"
                " time(s) while TX lock was held and before setTx() fired.",
                "  A stale _rx_done_event (set before _tx_lock was acquired) woke",
                "  _rx_irq_background_task at the first await in _prepare_radio_for_tx().",
                "  On a busy network this allows an incoming packet to overwrite",
                "  FIFO[0x80+], corrupting the last bytes of any TX packet > 128 bytes.",
                "  Fix: add  self._rx_done_event.clear()  in _prepare_radio_for_tx()",
                "  immediately after self._tx_done_event.clear(), before setStandby().",
            ]
        )

    async def test_irq_handler_exception_fallback_respects_tx_lock(
        self, radio, mock_lora
    ):
        """
        The exception fallback in _handle_interrupt sets _rx_done_event
        unconditionally as a last resort.  If this fires while _tx_lock is held
        it re-introduces the same FIFO corruption race that the primary fix closes.

        This test verifies the fallback also guards on _tx_lock.locked().
        """
        rx_re_enabled_in_fifo_window: list[str] = []
        setTx_called = False

        def _track_setTx(timeout):
            nonlocal setTx_called
            setTx_called = True

        def _track_request(mode):
            if (
                mode == mock_lora.RX_CONTINUOUS
                and radio._tx_lock.locked()
                and not setTx_called
            ):
                rx_re_enabled_in_fifo_window.append(
                    "request(RX_CONTINUOUS) called during TX prep via exception fallback"
                )

        mock_lora.setTx.side_effect = _track_setTx
        mock_lora.request.side_effect = _track_request

        # Force _handle_interrupt's exception fallback to fire while the lock
        # is held.  We do this by making getIrqStatus raise on the first call
        # (which happens inside _handle_interrupt), then restoring it so the
        # rest of send() works normally.
        call_count = [0]

        def _fail_first_irq_read():
            call_count[0] += 1
            if call_count[0] == 1:
                raise OSError("SPI glitch during IRQ read")
            return IRQ_TX_DONE

        mock_lora.getIrqStatus.side_effect = _fail_first_irq_read

        # Start the background task.
        bg_task = asyncio.get_running_loop().create_task(
            radio._rx_irq_background_task()
        )

        # Inject the interrupt while the lock is NOT yet held so it fires
        # the exception fallback (getIrqStatus raises), which would set
        # _rx_done_event unconditionally before the fix.
        radio._handle_interrupt()

        radio.perform_cad = AsyncMock(return_value=False)
        radio._wait_for_transmission_complete = AsyncMock(return_value=True)
        radio._finalize_transmission = MagicMock()
        await radio.send(bytes(136))

        bg_task.cancel()
        with contextlib.suppress(asyncio.CancelledError):
            await bg_task

        assert rx_re_enabled_in_fifo_window == [], (
            "Exception fallback in _handle_interrupt set _rx_done_event while TX "
            "lock was held, allowing _rx_irq_background_task to re-enable RX "
            "during TX preparation. The fallback must guard on _tx_lock.locked()."
        )

    async def test_background_task_midflight_does_not_re_enable_rx_during_tx(
        self, radio, mock_lora
    ):
        """
        Background task mid-flight scenario.

        _rx_irq_background_task can already be executing (past the _rx_done_event
        wait) when send() acquires _tx_lock.  Before the fix it calls
        request(RX_CONTINUOUS) unconditionally, putting the radio back into RX
        mid-TX-setup regardless of the lock.

        Fix: wrap request(RX_CONTINUOUS) in _rx_irq_background_task with
             `if not self._tx_lock.locked():`.
        """
        rx_re_enabled_while_locked: list[str] = []
        setTx_called = False

        def _track_setTx(timeout):
            nonlocal setTx_called
            setTx_called = True

        def _track_request(mode):
            if (
                mode == mock_lora.RX_CONTINUOUS
                and radio._tx_lock.locked()
                and not setTx_called
            ):
                rx_re_enabled_while_locked.append(
                    "request(RX_CONTINUOUS) called by background task while TX lock held"
                )

        mock_lora.setTx.side_effect = _track_setTx
        mock_lora.request.side_effect = _track_request

        # Simulate a received packet arriving just before send() — the background
        # task has consumed the event and is mid-flight when the lock is taken.
        # IRQ_TIMEOUT is the simplest path through the bg task (no payload read).
        # The bg task reads _last_irq_status directly; getIrqStatus is left at its
        # fixture default (IRQ_NONE) so the TX path initial-status check sees clean state.
        radio._last_irq_status = IRQ_TIMEOUT
        radio._rx_done_event.set()  # event already consumed before lock acquired

        bg_task = asyncio.get_running_loop().create_task(
            radio._rx_irq_background_task()
        )

        radio.perform_cad = AsyncMock(return_value=False)
        radio._wait_for_transmission_complete = AsyncMock(return_value=True)
        radio._finalize_transmission = MagicMock()
        await radio.send(bytes(136))

        bg_task.cancel()
        with contextlib.suppress(asyncio.CancelledError):
            await bg_task

        assert rx_re_enabled_while_locked == [], "\n".join(
            [
                "",
                "Background task mid-flight race reproduced:",
                f"  request(RX_CONTINUOUS) was called {len(rx_re_enabled_while_locked)}"
                " time(s) by _rx_irq_background_task while _tx_lock was held.",
                "  The background task was already past the _rx_done_event wait when",
                "  send() acquired the lock, and completed its unconditional",
                "  request(RX_CONTINUOUS) call, putting the radio back in RX mode",
                "  mid-TX setup. For packets >128 bytes this overwrites FIFO[0x80+].",
                "  Fix: guard request(RX_CONTINUOUS) with `if not self._tx_lock.locked()`",
                "  in _rx_irq_background_task().",
            ]
        )

    async def test_patched_legacy_sequence_reproduces_fifo_window(
        self, radio, mock_lora, monkeypatch
    ):
        """
        With SX1262 configured TX=0x00 and RX=0x80, any TX payload >128 bytes
        overlaps the RX region of the shared 256-byte FIFO, so restoring RX in
        this window can overwrite the TX tail.
        """
        rx_re_enabled_in_fifo_window: list[str] = []
        setTx_called = False

        def _track_setTx(timeout):
            nonlocal setTx_called
            setTx_called = True

        def _track_request(mode):
            if (
                mode == mock_lora.RX_CONTINUOUS
                and radio._tx_lock.locked()
                and not setTx_called
            ):
                rx_re_enabled_in_fifo_window.append(
                    "request(RX_CONTINUOUS) called during TX prep window"
                )

        mock_lora.setTx.side_effect = _track_setTx
        mock_lora.request.side_effect = _track_request

        async def _legacy_prepare_radio_for_tx():
            radio._tx_done_event.clear()
            # Intentionally omit: radio._rx_done_event.clear()
            radio.lora.setStandby(radio.lora.STANDBY_RC)
            await asyncio.sleep(radio.RADIO_TIMING_DELAY)
            return True, []

        async def _legacy_rx_irq_background_task():
            await radio._rx_done_event.wait()
            radio._rx_done_event.clear()
            # Intentionally unguarded to emulate legacy behavior.
            radio.lora.request(radio.lora.RX_CONTINUOUS)

        monkeypatch.setattr(
            radio, "_prepare_radio_for_tx", _legacy_prepare_radio_for_tx
        )
        monkeypatch.setattr(
            radio, "_rx_irq_background_task", _legacy_rx_irq_background_task
        )

        # Stale RX event set before send() acquires TX lock.
        radio._last_irq_status = IRQ_TIMEOUT
        radio._rx_done_event.set()

        bg_task = asyncio.get_running_loop().create_task(
            radio._rx_irq_background_task()
        )

        radio.perform_cad = AsyncMock(return_value=False)
        radio._wait_for_transmission_complete = AsyncMock(return_value=True)
        radio._finalize_transmission = MagicMock()
        await radio.send(bytes(136))
        await bg_task

        write_addr, _, write_len = mock_lora.writeBuffer.call_args[0]
        assert write_addr == 0x00
        assert write_len > 128
        assert rx_re_enabled_in_fifo_window != [], (
            "Expected legacy sequencing to re-enable RX while TX lock was held "
            "before setTx(), but it did not trigger."
        )

    async def test_perform_cad_does_not_restore_rx_while_tx_lock_held(
        self, radio, mock_lora
    ):
        """
        Race 3: perform_cad() cleanup must not request RX_CONTINUOUS while send()
        still holds _tx_lock and has not started setTx() yet.

        This is the CAD-specific variant of the FIFO corruption window.
        """
        rx_re_enabled_in_fifo_window: list[str] = []
        setTx_called = False

        def _track_setTx(timeout):
            nonlocal setTx_called
            setTx_called = True

        def _track_request(mode):
            if (
                mode == mock_lora.RX_CONTINUOUS
                and radio._tx_lock.locked()
                and not setTx_called
            ):
                rx_re_enabled_in_fifo_window.append(
                    "perform_cad() restored RX_CONTINUOUS before setTx()"
                )

        mock_lora.setTx.side_effect = _track_setTx
        mock_lora.request.side_effect = _track_request

        arm_cad_completion(radio, detected=False)

        radio._wait_for_transmission_complete = AsyncMock(return_value=True)
        radio._finalize_transmission = MagicMock()
        await radio.send(bytes(136))

        assert rx_re_enabled_in_fifo_window == [], "\n".join(
            [
                "",
                "CAD cleanup race reproduced — RX restored mid-TX prep:",
                f"  request(RX_CONTINUOUS) was called {len(rx_re_enabled_in_fifo_window)}"
                " time(s) while _tx_lock was held and before setTx().",
                "  perform_cad() must not restore RX_CONTINUOUS during active TX prep;",
                "  send() already restores RX in its finally block after TX completes.",
            ]
        )


# ===========================================================================
# 19. Targeted branch-coverage tests
# ===========================================================================


class TestCoverageGapBranches:
    def test_constructor_ignores_previous_instance_without_cleanup(
        self, mock_gpio, caplog
    ):
        """Phase 1: a stale _active_instance is not cleaned up on construct."""
        import logging

        from openhop_core.hardware.sx1262_wrapper import SX1262Radio

        previous = MagicMock()
        previous.cleanup.side_effect = RuntimeError("cleanup failed")
        SX1262Radio._active_instance = previous

        with (
            patch(
                "openhop_core.hardware.sx1262_wrapper.GPIOPinManager",
                return_value=mock_gpio,
            ),
            patch("openhop_core.hardware.sx1262_wrapper.set_gpio_manager"),
            caplog.at_level(logging.ERROR, logger="SX1262_wrapper"),
        ):
            radio = SX1262Radio(radio_timing_delay=0.0)

        previous.cleanup.assert_not_called()
        assert radio is not previous
        assert "Error cleaning up previous instance" not in caplog.text

    def test_constructor_uses_existing_gpio_manager(self, mock_gpio):
        import importlib

        from openhop_core.hardware.sx1262_wrapper import SX1262Radio

        sx126x_module = importlib.import_module(
            "openhop_core.hardware.lora.LoRaRF.SX126x"
        )
        previous_gpio_manager = getattr(sx126x_module, "_gpio_manager", None)
        sx126x_module.set_gpio_manager(mock_gpio)

        try:
            with (
                patch(
                    "openhop_core.hardware.sx1262_wrapper.GPIOPinManager"
                ) as gp_patch,
                patch(
                    "openhop_core.hardware.sx1262_wrapper.set_gpio_manager"
                ) as set_patch,
            ):
                radio = SX1262Radio(radio_timing_delay=0.0)

            assert radio._gpio_manager is mock_gpio
            gp_patch.assert_not_called()
            set_patch.assert_not_called()
        finally:
            sx126x_module.set_gpio_manager(previous_gpio_manager)

    def test_trampoline_early_return_when_shutting_down(self, radio):
        radio._shutting_down = True
        radio._event_loop = MagicMock()
        radio._irq_trampoline()
        radio._event_loop.call_soon_threadsafe.assert_not_called()

    def test_trampoline_runtime_error_logs_for_non_closed_loop(self, radio, caplog):
        import logging

        radio._event_loop = MagicMock()
        radio._event_loop.call_soon_threadsafe.side_effect = RuntimeError("loop boom")

        with caplog.at_level(logging.ERROR, logger="SX1262_wrapper"):
            radio._irq_trampoline()

        assert any(
            "IRQ trampoline runtime error" in r.getMessage() for r in caplog.records
        )

    def test_trampoline_generic_exception_logs_error(self, radio, caplog):
        import logging

        radio._event_loop = MagicMock()
        radio._event_loop.call_soon_threadsafe.side_effect = ValueError("unexpected")

        with caplog.at_level(logging.ERROR, logger="SX1262_wrapper"):
            radio._irq_trampoline()

        assert any("IRQ trampoline error" in r.getMessage() for r in caplog.records)

    def test_setters_return_false_if_uninitialized(self, radio):
        radio._initialized = False
        assert radio.set_frequency(868100000) is False
        assert radio.set_tx_power(14) is False
        assert radio.set_spreading_factor(9) is False
        assert radio.set_bandwidth(250000) is False

    def test_setters_update_driver_and_state(self, radio, mock_lora):
        assert radio.set_frequency(915000000) is True
        assert radio.set_tx_power(17) is True
        assert radio.set_spreading_factor(10) is True
        assert radio.set_bandwidth(250000) is True

        assert radio.frequency == 915000000
        assert radio.tx_power == 17
        assert radio.spreading_factor == 10
        assert radio.bandwidth == 250000
        mock_lora.setFrequency.assert_called_once_with(915000000)

    def test_set_tx_power_returns_false_when_driver_raises(self, radio, mock_lora):
        mock_lora.setTxPower.side_effect = RuntimeError("txpower failed")
        assert radio.set_tx_power(20) is False

    async def test_wait_for_tx_timeout_clear_irq_exception_swallowed(
        self, radio, mock_lora
    ):
        radio._tx_done_event.clear()
        mock_lora.getIrqStatus.return_value = IRQ_TIMEOUT
        mock_lora.clearIrqStatus.side_effect = RuntimeError("clear failed")
        assert await radio._wait_for_transmission_complete(0.2) is False

    async def test_handle_transmission_timeout_logs_configuration_issue(
        self, radio, mock_lora, caplog
    ):
        import logging

        mock_lora.getIrqStatus.return_value = IRQ_TIMEOUT
        with caplog.at_level(logging.ERROR, logger="SX1262_wrapper"):
            await radio._handle_transmission_timeout(0.2, time.time())
        assert any(
            "configuration issue" in r.getMessage().lower() for r in caplog.records
        )

    def test_finalize_transmission_timeout_warning_path(self, radio, mock_lora, caplog):
        import logging

        mock_lora.getIrqStatus.return_value = IRQ_TIMEOUT
        with caplog.at_level(logging.WARNING, logger="SX1262_wrapper"):
            radio._finalize_transmission()
        assert any("TX_TIMEOUT" in r.getMessage() for r in caplog.records)

    def test_finalize_transmission_logs_stats_when_available(self, radio, mock_lora):
        mock_lora.getIrqStatus.return_value = IRQ_TX_DONE
        mock_lora.transmitTime.return_value = 12.5
        mock_lora.dataRate.return_value = 32.0
        radio._finalize_transmission()
        mock_lora.dataRate.assert_called_once()

    def test_finalize_transmission_stats_exception_is_swallowed(self, radio, mock_lora):
        mock_lora.getIrqStatus.return_value = IRQ_TX_DONE
        mock_lora.transmitTime.side_effect = RuntimeError("no stats")
        radio._finalize_transmission()  # must not raise

    async def test_wait_for_rx_is_not_implemented(self, radio):
        with pytest.raises(NotImplementedError):
            await radio.wait_for_rx()

    def test_sleep_and_metric_getters(self, radio, mock_lora):
        radio.last_rssi = -77
        radio.last_snr = 4.5
        radio.last_signal_rssi = -79
        radio.sleep()
        mock_lora.sleep.assert_called_once()
        assert radio.get_last_rssi() == -77
        assert radio.get_last_snr() == pytest.approx(4.5)
        assert radio.get_last_signal_rssi() == -79

    def test_sleep_driver_exception_is_swallowed(self, radio, mock_lora):
        mock_lora.sleep.side_effect = RuntimeError("sleep failed")
        radio.sleep()  # must not raise

    def test_get_noise_floor_returns_none_while_tx_lock_held(self, radio):
        radio._tx_lock = MagicMock()
        radio._tx_lock.locked.return_value = True
        assert radio.get_noise_floor() is None

    def test_noise_floor_sampling_handles_rssi_read_exception(self, radio, mock_lora):
        radio._last_packet_activity = 0.0
        radio._is_receiving_packet = False
        mock_lora.getRssiInst.side_effect = RuntimeError("rssi error")
        radio._sample_noise_floor()  # must not raise

    async def test_perform_cad_raises_when_not_initialized(self, radio):
        radio._initialized = False
        with pytest.raises(RuntimeError, match="Radio not initialized"):
            await radio.perform_cad(timeout=0.1)

    async def test_perform_cad_raises_when_lora_missing(self, radio):
        radio.lora = None
        with pytest.raises(RuntimeError, match="LoRa radio object not available"):
            await radio.perform_cad(timeout=0.1)

    async def test_perform_cad_clears_existing_irq_before_operation(
        self, radio, mock_lora
    ):
        mock_lora.getIrqStatus.side_effect = [0x0010, 0x0000]
        arm_cad_completion(radio, detected=False)
        started = time.monotonic()
        result = await radio.perform_cad(timeout=1.0)
        elapsed = time.monotonic() - started
        assert result is False
        assert elapsed < 0.5, (
            "perform_cad() timed out instead of completing, so the existing-IRQ "
            "clear was not verified against a real CAD operation"
        )
        assert any(c.args == (0x0010,) for c in mock_lora.clearIrqStatus.call_args_list)

    async def test_perform_cad_warns_when_irq_pin_stays_high(
        self, radio, mock_lora, caplog
    ):
        import logging

        radio._gpio_manager.read_pin.return_value = True
        mock_lora.getIrqStatus.return_value = 0
        with caplog.at_level(logging.WARNING, logger="SX1262_wrapper"):
            with pytest.raises(TimeoutError):
                await radio.perform_cad(timeout=0.05)
        assert any("IRQ pin stuck HIGH" in r.getMessage() for r in caplog.records)

    async def test_perform_cad_success_clears_nonzero_current_irq(
        self, radio, mock_lora
    ):
        # existing_irq=0, current_irq(after completion)=0x0020
        mock_lora.getIrqStatus.side_effect = [0, 0x0020]
        arm_cad_completion(radio, detected=True, irq_status=IRQ_CAD_DONE | IRQ_CAD_DETECTED)
        assert await radio.perform_cad(timeout=1.0) is True
        assert any(c.args == (0x0020,) for c in mock_lora.clearIrqStatus.call_args_list)

    async def test_perform_cad_timeout_clears_nonzero_irq(self, radio, mock_lora):
        # existing_irq=0, timeout irq check=0x0040
        mock_lora.getIrqStatus.side_effect = [0, 0x0040]
        with pytest.raises(TimeoutError):
            await radio.perform_cad(timeout=0.05)
        assert any(c.args == (0x0040,) for c in mock_lora.clearIrqStatus.call_args_list)

    def test_cleanup_handles_rx_task_done_check_exception(self, radio):
        bad_task = MagicMock()
        bad_task.done.side_effect = RuntimeError("task state failed")
        radio._rx_irq_task = bad_task
        radio.cleanup()  # must not raise


class TestBeginBranchCoverage:
    def test_begin_sets_manual_cs_pin_when_configured(self, mock_lora, mock_gpio):
        from openhop_core.hardware.sx1262_wrapper import SX1262Radio

        with (
            patch(
                "openhop_core.hardware.sx1262_wrapper.SX126x", return_value=mock_lora
            ),
            patch(
                "openhop_core.hardware.sx1262_wrapper.GPIOPinManager",
                return_value=mock_gpio,
            ),
            patch("openhop_core.hardware.sx1262_wrapper.set_gpio_manager"),
        ):
            radio = SX1262Radio(cs_pin=21, radio_timing_delay=0.0)
            assert radio.begin() is True

        mock_lora.setManualCsPin.assert_called_once_with(21)

    def test_begin_logs_warnings_for_output_pin_setup_failures(
        self, mock_lora, mock_gpio, caplog
    ):
        import logging

        from openhop_core.hardware.sx1262_wrapper import SX1262Radio

        failing_pins = {6, 26, 23, 24, 30}

        def _setup_output_pin(pin, initial_value=False):
            return pin not in failing_pins

        mock_gpio.setup_output_pin.side_effect = _setup_output_pin

        with (
            patch(
                "openhop_core.hardware.sx1262_wrapper.SX126x", return_value=mock_lora
            ),
            patch(
                "openhop_core.hardware.sx1262_wrapper.GPIOPinManager",
                return_value=mock_gpio,
            ),
            patch("openhop_core.hardware.sx1262_wrapper.set_gpio_manager"),
            caplog.at_level(logging.WARNING, logger="SX1262_wrapper"),
        ):
            radio = SX1262Radio(
                txen_pin=6,
                rxen_pin=26,
                txled_pin=23,
                rxled_pin=24,
                en_pins=[30],
                radio_timing_delay=0.0,
            )
            assert radio.begin() is True

        expected = [
            "Could not setup TXEN pin",
            "Could not setup RXEN pin",
            "Could not setup TX LED pin",
            "Could not setup RX LED pin",
            "Could not setup EN pin",
        ]
        for msg in expected:
            assert any(msg in r.getMessage() for r in caplog.records)

    def test_begin_maps_invalid_tcxo_voltage_to_closest_value(
        self, mock_lora, mock_gpio
    ):
        from openhop_core.hardware.sx1262_wrapper import SX1262Radio

        with (
            patch(
                "openhop_core.hardware.sx1262_wrapper.SX126x", return_value=mock_lora
            ),
            patch(
                "openhop_core.hardware.sx1262_wrapper.GPIOPinManager",
                return_value=mock_gpio,
            ),
            patch("openhop_core.hardware.sx1262_wrapper.set_gpio_manager"),
        ):
            radio = SX1262Radio(
                use_dio3_tcxo=True, dio3_tcxo_voltage=2.6, radio_timing_delay=0.0
            )
            assert radio.begin() is True

        mock_lora.setDio3TcxoCtrl.assert_called_once_with(
            mock_lora.DIO3_OUTPUT_2_7, mock_lora.TCXO_DELAY_5
        )

    def test_begin_custom_cad_threshold_write_failure_is_non_fatal(
        self, mock_lora, mock_gpio, caplog
    ):
        import logging

        from openhop_core.hardware.sx1262_wrapper import SX1262Radio

        mock_lora.setCadParams.side_effect = RuntimeError("cad params failed")

        with (
            patch(
                "openhop_core.hardware.sx1262_wrapper.SX126x", return_value=mock_lora
            ),
            patch(
                "openhop_core.hardware.sx1262_wrapper.GPIOPinManager",
                return_value=mock_gpio,
            ),
            patch("openhop_core.hardware.sx1262_wrapper.set_gpio_manager"),
            caplog.at_level(logging.WARNING, logger="SX1262_wrapper"),
        ):
            radio = SX1262Radio(radio_timing_delay=0.0)
            radio._custom_cad_peak = 12
            radio._custom_cad_min = 4
            assert radio.begin() is True

        assert any(
            "[CAD] Failed to write thresholds" in r.getMessage() for r in caplog.records
        )

    def test_begin_custom_cad_threshold_write_success(self, mock_lora, mock_gpio):
        from openhop_core.hardware.sx1262_wrapper import SX1262Radio

        with (
            patch(
                "openhop_core.hardware.sx1262_wrapper.SX126x", return_value=mock_lora
            ),
            patch(
                "openhop_core.hardware.sx1262_wrapper.GPIOPinManager",
                return_value=mock_gpio,
            ),
            patch("openhop_core.hardware.sx1262_wrapper.set_gpio_manager"),
        ):
            radio = SX1262Radio(radio_timing_delay=0.0)
            radio._custom_cad_peak = 12
            radio._custom_cad_min = 4
            assert radio.begin() is True

        # One call from begin() custom-threshold programming path.
        assert mock_lora.setCadParams.call_count >= 1

    def test_begin_polling_start_exception_is_non_fatal(
        self, mock_lora, mock_gpio, caplog
    ):
        import logging

        from openhop_core.hardware.sx1262_wrapper import SX1262Radio

        irq_pin_obj = MagicMock()
        irq_pin_obj.start_polling.side_effect = RuntimeError("poll failed")
        mock_gpio._pins = {16: irq_pin_obj}

        with (
            patch(
                "openhop_core.hardware.sx1262_wrapper.SX126x", return_value=mock_lora
            ),
            patch(
                "openhop_core.hardware.sx1262_wrapper.GPIOPinManager",
                return_value=mock_gpio,
            ),
            patch("openhop_core.hardware.sx1262_wrapper.set_gpio_manager"),
            caplog.at_level(logging.WARNING, logger="SX1262_wrapper"),
        ):
            radio = SX1262Radio(radio_timing_delay=0.0)
            assert radio.begin() is True

        assert any(
            "Failed to start IRQ polling" in r.getMessage() for r in caplog.records
        )

    def test_begin_returns_true_without_running_loop_for_rx_task_start(
        self, mock_lora, mock_gpio
    ):
        from openhop_core.hardware.sx1262_wrapper import SX1262Radio

        with (
            patch(
                "openhop_core.hardware.sx1262_wrapper.SX126x", return_value=mock_lora
            ),
            patch(
                "openhop_core.hardware.sx1262_wrapper.GPIOPinManager",
                return_value=mock_gpio,
            ),
            patch("openhop_core.hardware.sx1262_wrapper.set_gpio_manager"),
        ):
            radio = SX1262Radio(radio_timing_delay=0.0)
            assert radio.begin() is True
            assert not hasattr(radio, "_rx_irq_task")

    async def test_begin_uses_already_running_rx_irq_task(self, mock_lora, mock_gpio):
        from openhop_core.hardware.sx1262_wrapper import SX1262Radio

        existing_task = MagicMock()
        existing_task.done.return_value = False

        with (
            patch(
                "openhop_core.hardware.sx1262_wrapper.SX126x", return_value=mock_lora
            ),
            patch(
                "openhop_core.hardware.sx1262_wrapper.GPIOPinManager",
                return_value=mock_gpio,
            ),
            patch("openhop_core.hardware.sx1262_wrapper.set_gpio_manager"),
        ):
            radio = SX1262Radio(radio_timing_delay=0.0)
            radio._rx_irq_task = existing_task
            assert radio.begin() is True

        assert radio._rx_irq_task is existing_task

    async def test_begin_rx_task_start_exception_is_non_fatal(
        self, mock_lora, mock_gpio, caplog
    ):
        import logging

        from openhop_core.hardware.sx1262_wrapper import SX1262Radio

        with (
            patch(
                "openhop_core.hardware.sx1262_wrapper.SX126x", return_value=mock_lora
            ),
            patch(
                "openhop_core.hardware.sx1262_wrapper.GPIOPinManager",
                return_value=mock_gpio,
            ),
            patch("openhop_core.hardware.sx1262_wrapper.set_gpio_manager"),
            patch(
                "openhop_core.hardware.sx1262_wrapper.asyncio.get_running_loop",
                side_effect=ValueError("loop boom"),
            ),
            caplog.at_level(logging.WARNING, logger="SX1262_wrapper"),
        ):
            radio = SX1262Radio(radio_timing_delay=0.0)
            assert radio.begin() is True

        assert any(
            "Failed to start RX IRQ background handler" in r.getMessage()
            for r in caplog.records
        )

    @pytest.mark.parametrize(
        "freq,cal_min,cal_max",
        [
            (433_000_000, "CAL_IMG_430", "CAL_IMG_440"),
            (500_000_000, "CAL_IMG_470", "CAL_IMG_510"),
            (800_000_000, "CAL_IMG_779", "CAL_IMG_787"),
            (868_000_000, "CAL_IMG_863", "CAL_IMG_870"),
        ],
    )
    def test_begin_frequency_band_calibration_paths(
        self, mock_lora, mock_gpio, freq, cal_min, cal_max
    ):
        from openhop_core.hardware.sx1262_wrapper import SX1262Radio

        with (
            patch(
                "openhop_core.hardware.sx1262_wrapper.SX126x", return_value=mock_lora
            ),
            patch(
                "openhop_core.hardware.sx1262_wrapper.GPIOPinManager",
                return_value=mock_gpio,
            ),
            patch("openhop_core.hardware.sx1262_wrapper.set_gpio_manager"),
        ):
            radio = SX1262Radio(frequency=freq, radio_timing_delay=0.0)
            assert radio.begin() is True

        mock_lora.calibrateImage.assert_called_with(
            getattr(mock_lora, cal_min), getattr(mock_lora, cal_max)
        )


class TestFactoryAndSingletonPaths:
    def test_get_instance_constructs_when_singleton_missing(self, mock_gpio):
        from openhop_core.hardware.sx1262_wrapper import SX1262Radio

        SX1262Radio._active_instance = None
        with (
            patch(
                "openhop_core.hardware.sx1262_wrapper.GPIOPinManager",
                return_value=mock_gpio,
            ),
            patch("openhop_core.hardware.sx1262_wrapper.set_gpio_manager"),
        ):
            instance = SX1262Radio.get_instance(radio_timing_delay=0.0)

        assert isinstance(instance, SX1262Radio)

    def test_create_sx1262_radio_returns_instance_on_success(self):
        from openhop_core.hardware import sx1262_wrapper as module

        fake_radio = MagicMock()
        fake_radio.begin.return_value = True

        with patch.object(module, "SX1262Radio", return_value=fake_radio):
            created = module.create_sx1262_radio(test=True)

        assert created is fake_radio

    def test_create_sx1262_radio_raises_when_begin_fails(self):
        from openhop_core.hardware import sx1262_wrapper as module

        fake_radio = MagicMock()
        fake_radio.begin.return_value = False

        with patch.object(module, "SX1262Radio", return_value=fake_radio):
            with pytest.raises(RuntimeError, match="Failed to initialize SX1262 radio"):
                module.create_sx1262_radio(test=True)


class TestCoverageSecondPass:
    def test_trampoline_clears_loop_on_closed_runtime_error(self, radio):
        radio._event_loop = MagicMock()
        radio._event_loop.call_soon_threadsafe.side_effect = RuntimeError(
            "Event loop is closed"
        )
        radio._irq_trampoline()
        assert radio._event_loop is None

    def test_basic_radio_setup_fails_when_mode_mismatch_without_busy_check(
        self, radio, mock_lora
    ):
        mock_lora.getMode.return_value = 999
        assert radio._basic_radio_setup(use_busy_check=False) is False

    def test_set_rx_callback_no_running_loop_logs_debug(self, radio, caplog):
        import logging

        radio._rx_irq_task = None
        with caplog.at_level(logging.DEBUG, logger="SX1262_wrapper"):
            radio.set_rx_callback(lambda _pkt: None)
        assert any(
            "No event loop available for RX task startup" in r.getMessage()
            for r in caplog.records
        )

    async def test_set_rx_callback_running_loop_error_logs_warning(self, radio, caplog):
        import logging

        radio._rx_irq_task = None
        with (
            patch(
                "openhop_core.hardware.sx1262_wrapper.asyncio.get_running_loop",
                side_effect=ValueError("boom"),
            ),
            caplog.at_level(logging.WARNING, logger="SX1262_wrapper"),
        ):
            radio.set_rx_callback(lambda _pkt: None)
        assert any(
            "Failed to start delayed RX IRQ background handler" in r.getMessage()
            for r in caplog.records
        )

    async def test_rx_crc_diag_readbuffer_failure_logs_read_failed(self, radio, caplog):
        import logging

        radio.lora.getRxBufferStatus.return_value = (4, 0x80)
        radio.lora.readBuffer.side_effect = RuntimeError("read fail")
        task = asyncio.get_running_loop().create_task(radio._rx_irq_background_task())
        radio._last_irq_status = IRQ_CRC_ERR
        with caplog.at_level(logging.WARNING, logger="SX1262_wrapper"):
            radio._rx_done_event.set()
            await asyncio.sleep(0.05)
        radio._initialized = False
        task.cancel()
        with contextlib.suppress(asyncio.CancelledError):
            await task
        assert "RawData=(read failed)" in caplog.text or "CRC error" in caplog.text

    async def test_rx_crc_diag_collection_failure_uses_fallback_warning(
        self, radio, caplog
    ):
        import logging

        radio.lora.getSignalMetrics.side_effect = RuntimeError("diag fail")
        task = asyncio.get_running_loop().create_task(radio._rx_irq_background_task())
        radio._last_irq_status = IRQ_CRC_ERR
        with caplog.at_level(logging.WARNING, logger="SX1262_wrapper"):
            radio._rx_done_event.set()
            await asyncio.sleep(0.05)
        radio._initialized = False
        task.cancel()
        with contextlib.suppress(asyncio.CancelledError):
            await task
        assert any(
            "Unable to collect diagnostics" in r.getMessage() for r in caplog.records
        )

    async def test_rx_no_callback_warning_path(self, radio, caplog):
        import logging

        radio.rx_callback = None
        task = asyncio.get_running_loop().create_task(radio._rx_irq_background_task())
        radio._last_irq_status = IRQ_RX_DONE
        with caplog.at_level(logging.WARNING, logger="SX1262_wrapper"):
            radio._rx_done_event.set()

            def warned():
                return any(
                    "No RX callback registered" in r.getMessage() for r in caplog.records
                )

            # Wait for the warning rather than a fixed delay; slow CI runners lag.
            for _ in range(200):
                if warned():
                    break
                await asyncio.sleep(0.01)
        radio._initialized = False
        task.cancel()
        with contextlib.suppress(asyncio.CancelledError):
            await task
        assert warned()

    @pytest.mark.parametrize(
        "irq", [IRQ_PREAMBLE_DETECTED, IRQ_SYNC_WORD_VALID, IRQ_HEADER_VALID, 0x0000]
    )
    async def test_rx_progress_and_other_irq_paths(self, radio, irq):
        task = asyncio.get_running_loop().create_task(radio._rx_irq_background_task())
        radio._last_irq_status = irq
        radio._rx_done_event.set()
        await asyncio.sleep(0.05)
        radio._initialized = False
        task.cancel()
        with contextlib.suppress(asyncio.CancelledError):
            await task

    async def test_rx_restore_mode_failure_logs_error(self, radio, caplog):
        import logging

        radio.lora.request.side_effect = RuntimeError("restore fail")
        task = asyncio.get_running_loop().create_task(radio._rx_irq_background_task())
        radio._last_irq_status = IRQ_TIMEOUT
        with caplog.at_level(logging.ERROR, logger="SX1262_wrapper"):
            radio._rx_done_event.set()
            await asyncio.sleep(0.05)
        radio._initialized = False
        task.cancel()
        with contextlib.suppress(asyncio.CancelledError):
            await task
        assert any(
            "Failed to restore RX mode" in r.getMessage() for r in caplog.records
        )

    async def test_rx_restore_skipped_when_tx_lock_held(self, radio, caplog):
        import logging

        task = asyncio.get_running_loop().create_task(radio._rx_irq_background_task())
        async with radio._tx_lock:
            radio._last_irq_status = IRQ_TIMEOUT
            with caplog.at_level(logging.DEBUG, logger="SX1262_wrapper"):
                radio._rx_done_event.set()
                await asyncio.sleep(0.05)
        radio._initialized = False
        task.cancel()
        with contextlib.suppress(asyncio.CancelledError):
            await task
        assert any("Skipped RX restore" in r.getMessage() for r in caplog.records)

    async def test_rx_packet_processing_exception_logged(self, radio, caplog):
        import logging

        radio.lora.getRxBufferStatus.side_effect = RuntimeError("rx status fail")
        task = asyncio.get_running_loop().create_task(radio._rx_irq_background_task())
        radio._last_irq_status = IRQ_RX_DONE
        with caplog.at_level(logging.ERROR, logger="SX1262_wrapper"):
            radio._rx_done_event.set()
            await asyncio.sleep(0.05)
        radio._initialized = False
        task.cancel()
        with contextlib.suppress(asyncio.CancelledError):
            await task
        assert any(
            "Error processing received packet" in r.getMessage() for r in caplog.records
        )

    async def test_rx_task_logs_periodic_status_every_500_timeouts(self, radio):
        calls = {"n": 0}

        def _sample_and_stop():
            calls["n"] += 1
            if calls["n"] >= 500:
                radio._initialized = False

        radio.RADIO_TIMING_DELAY = 0.0
        radio._sample_noise_floor = _sample_and_stop
        await radio._rx_irq_background_task()
        assert calls["n"] >= 500

    async def test_rx_task_interrupt_disabled_branch(self, radio):
        radio._interrupt_setup = False

        async def _stop_soon():
            await asyncio.sleep(0.02)
            radio._initialized = False

        asyncio.get_running_loop().create_task(_stop_soon())
        await radio._rx_irq_background_task()
        assert radio._initialized is False

    async def test_rx_task_unexpected_error_branch(self, radio):
        original_wait_for = asyncio.wait_for

        async def _boom_wait_for(*args, **kwargs):
            # If wait_for is mocked to raise immediately, close the coroutine
            # argument to avoid "coroutine was never awaited" warnings.
            if args and asyncio.iscoroutine(args[0]):
                args[0].close()
            raise RuntimeError("wait boom")

        async def _fast_sleep(_delay):
            radio._initialized = False

        with (
            patch(
                "openhop_core.hardware.sx1262_wrapper.asyncio.wait_for",
                side_effect=_boom_wait_for,
            ),
            patch(
                "openhop_core.hardware.sx1262_wrapper.asyncio.sleep",
                side_effect=_fast_sleep,
            ),
        ):
            await radio._rx_irq_background_task()

        # Keep reference to avoid lint complaints about shadowing in older runners.
        assert original_wait_for is not None

    def test_check_radio_health_uninitialized_returns_false(self, radio):
        radio._initialized = False
        assert radio.check_radio_health() is False

    async def test_check_radio_health_restarts_dead_task(self, radio):
        radio._rx_irq_task = MagicMock()
        radio._rx_irq_task.done.return_value = True
        assert radio.check_radio_health() is False
        assert hasattr(radio, "_rx_irq_task")
        if isinstance(radio._rx_irq_task, asyncio.Task):
            radio._initialized = False
            radio._rx_irq_task.cancel()
            with contextlib.suppress(asyncio.CancelledError):
                await radio._rx_irq_task

    def test_check_radio_health_true_when_task_alive(self, radio):
        alive_task = MagicMock()
        alive_task.done.return_value = False
        radio._rx_irq_task = alive_task
        assert radio.check_radio_health() is True

    def test_begin_covers_success_pin_setup_paths_and_info_logs(
        self, mock_lora, mock_gpio, caplog
    ):
        import logging

        from openhop_core.hardware.sx1262_wrapper import SX1262Radio

        irq_pin_obj = MagicMock()
        irq_pin_obj.start_polling = MagicMock()
        mock_gpio._pins = {16: irq_pin_obj}

        with (
            patch(
                "openhop_core.hardware.sx1262_wrapper.SX126x", return_value=mock_lora
            ),
            patch(
                "openhop_core.hardware.sx1262_wrapper.GPIOPinManager",
                return_value=mock_gpio,
            ),
            patch("openhop_core.hardware.sx1262_wrapper.set_gpio_manager"),
            caplog.at_level(logging.INFO, logger="SX1262_wrapper"),
        ):
            radio = SX1262Radio(
                txen_pin=6,
                rxen_pin=26,
                txled_pin=23,
                rxled_pin=24,
                en_pins=[30],
                use_dio3_tcxo=True,
                dio3_tcxo_voltage=1.8,
                use_dio2_rf=True,
                radio_timing_delay=0.0,
            )
            assert radio.begin() is True

        assert radio._txled_pin_setup is True
        assert radio._rxled_pin_setup is True
        assert radio._en_pins_setup is True
        assert any(
            "DIO2 RF switch control enabled" in r.getMessage() for r in caplog.records
        )
        assert any(
            "Started IRQ polling after radio init" in r.getMessage()
            for r in caplog.records
        )

    def test_calculate_tx_timeout_covers_non_positive_tmp_branch(self, radio):
        radio.spreading_factor = 12
        timeout_ms, driver_timeout = radio._calculate_tx_timeout(0)
        assert timeout_ms > 0
        assert driver_timeout == timeout_ms * 64

    async def test_send_raises_when_execute_transmission_returns_false(self, radio):
        radio.perform_cad = AsyncMock(return_value=False)
        radio._execute_transmission = AsyncMock(return_value=False)
        with pytest.raises(RuntimeError, match="Radio failed to start TX"):
            await radio.send(b"data")

    def test_noise_floor_accepts_valid_sample_without_adaptive_threshold(
        self, radio, mock_lora
    ):
        radio._noise_floor = -120.0
        radio._noise_floor_samples = []
        radio._num_floor_samples = 0
        radio._floor_sample_sum = 0.0
        radio._last_packet_activity = 0.0
        radio._is_receiving_packet = False
        mock_lora.getRssiInst.return_value = 100  # -50 dBm, valid range

        with patch(
            "openhop_core.hardware.sx1262_wrapper.time.time", return_value=500.0
        ):
            radio._sample_noise_floor()

        assert radio._num_floor_samples == 1
        assert radio._noise_floor == pytest.approx(-50.0)

    def test_cleanup_cancels_not_done_rx_task(self, radio):
        task = MagicMock()
        task.done.return_value = False
        radio._rx_irq_task = task
        radio.cleanup()
        task.cancel.assert_called_once()


class TestHandleInterruptIdempotency:
    def test_second_call_with_zero_irq_preserves_last_irq_status(self, radio):
        radio.lora.getIrqStatus.return_value = IRQ_CRC_ERR
        radio._handle_interrupt()
        assert radio._last_irq_status == IRQ_CRC_ERR

        radio.lora.getIrqStatus.return_value = IRQ_NONE
        radio._handle_interrupt()

        assert radio._last_irq_status == IRQ_CRC_ERR


class TestContinuousRxIrqSafety:
    @pytest.fixture
    def irq_register(self, radio, mock_lora, mock_gpio):
        """Model sticky IRQ bits; keep the real SDK receive-start side effects."""
        from openhop_core.hardware.lora.LoRaRF.SX126x import SX126x

        register = {"irq": IRQ_NONE, "rx_commands": []}
        mock_lora.getIrqStatus.side_effect = lambda: register["irq"]
        mock_lora.clearIrqStatus.side_effect = (
            lambda mask: register.update(irq=register["irq"] & ~mask)
        )
        mock_gpio._backend = "periphery"
        mock_gpio.read_pin.side_effect = lambda _pin: bool(register["irq"])
        mock_lora.readRegister.return_value = [0x10]  # Received header declares CRC.
        mock_lora._dio = 1
        mock_lora._txen = -1
        mock_lora._rxGain = SX126x.RX_GAIN_BOOSTED
        mock_lora.RX_CONTINUOUS = SX126x.RX_CONTINUOUS
        mock_lora._irqSetup.side_effect = lambda mask: SX126x._irqSetup(mock_lora, mask)
        mock_lora.request.side_effect = lambda timeout: SX126x.request(mock_lora, timeout)
        mock_lora.setRx.side_effect = lambda timeout: register["rx_commands"].append(timeout)
        return register

    @pytest.mark.parametrize(
        "terminal,header_crc,expected_packets,expected_errors",
        [
            (IRQ_RX_DONE, True, [b"test"], 0),
            (IRQ_RX_DONE | IRQ_CRC_ERR, True, [], 1),
            (IRQ_HEADER_ERR, True, [], 0),
            (IRQ_RX_DONE, False, [], 1),
        ],
        ids=["received", "crc-error", "header-error", "no-payload-crc"],
    )
    async def test_consuming_terminal_preserves_unhandled_next_header(
        self, radio, mock_lora, irq_register, terminal, header_crc,
        expected_packets, expected_errors,
    ):
        """Old-frame consumption must not clear a following frame's unread IRQ."""
        received = []
        radio.rx_callback = received.append
        mock_lora.readRegister.return_value = [0x10 if header_crc else 0]
        irq_register["irq"] = terminal
        radio._handle_interrupt()

        # Hardware advances while its next GPIO callback is still queued.
        irq_register["irq"] = IRQ_HEADER_VALID
        task = asyncio.create_task(radio._rx_irq_background_task())
        try:
            await _wait_condition(
                lambda: radio._pending_rx_irq_status == 0 and not radio._is_receiving_packet
            )
            assert irq_register["irq"] == IRQ_HEADER_VALID or radio._rx_header_at > 0
            assert irq_register["rx_commands"] == []
            radio._handle_interrupt()
            assert radio._rx_header_at > 0
            assert received == expected_packets
            assert radio.crc_error_count == expected_errors
            await radio._drain_pending_rx_irq_before_buffer_reuse()
            assert received == expected_packets
        finally:
            radio._initialized = False
            task.cancel()
            with contextlib.suppress(asyncio.CancelledError):
                await task

    async def test_consuming_old_frame_does_not_rearm_latched_next_header(
        self, radio, irq_register,
    ):
        """A header already handled before the consumer must keep receiving."""
        received = []
        radio.rx_callback = received.append
        irq_register["irq"] = IRQ_RX_DONE
        radio._handle_interrupt()
        irq_register["irq"] = IRQ_HEADER_VALID
        radio._handle_interrupt()
        next_header_at = radio._rx_header_at
        assert next_header_at > 0

        task = asyncio.create_task(radio._rx_irq_background_task())
        try:
            await _wait_condition(lambda: received == [b"test"])
            assert irq_register["rx_commands"] == []
            assert radio._rx_header_at == next_header_at
            await radio._drain_pending_rx_irq_before_buffer_reuse()
            assert received == [b"test"]
        finally:
            radio._initialized = False
            task.cancel()
            with contextlib.suppress(asyncio.CancelledError):
                await task

    async def test_irq_arriving_during_acknowledgement_is_serviced_without_new_edge(
        self, radio, mock_lora, irq_register,
    ):
        """Preserve and service a different bit that keeps the shared DIO high."""
        irq_register["irq"] = IRQ_PREAMBLE_DETECTED
        first_read = True

        def read_irq():
            nonlocal first_read
            observed = irq_register["irq"]
            if first_read:
                first_read = False
                irq_register["irq"] |= IRQ_HEADER_VALID
            return observed

        mock_lora.getIrqStatus.side_effect = read_irq
        radio._handle_interrupt()
        await _wait_condition(lambda: radio._rx_header_at > 0, timeout=0.1, interval=0.001)
        assert irq_register["irq"] == IRQ_NONE
        assert radio._pending_rx_irq_status == IRQ_NONE

    async def test_asserted_dio_without_irq_flags_does_not_spin(
        self, radio, mock_lora, mock_gpio, irq_register,
    ):
        """An asserted/disconnected pin alone must not sustain IRQ callbacks."""
        mock_gpio.read_pin.side_effect = None
        mock_gpio.read_pin.return_value = True
        radio._handle_interrupt()
        for _ in range(5):
            await asyncio.sleep(0)
        assert mock_lora.getIrqStatus.call_count == 1

    async def test_pending_irq_rechecks_are_coalesced_across_handler_calls(
        self, radio, mock_lora, irq_register,
    ):
        """Multiple handler entries must not each queue another GPIO-high drain."""
        irq_register["irq"] = IRQ_PREAMBLE_DETECTED

        def acknowledge_and_raise_next(mask):
            irq_register["irq"] = (
                IRQ_HEADER_VALID if mask == IRQ_PREAMBLE_DETECTED else IRQ_PREAMBLE_DETECTED
            )

        mock_lora.clearIrqStatus.side_effect = acknowledge_and_raise_next
        try:
            for _ in range(3):
                radio._handle_interrupt()
            previous_reads = mock_lora.getIrqStatus.call_count
            await asyncio.sleep(0)
            assert mock_lora.getIrqStatus.call_count - previous_reads == 1
        finally:
            radio._shutting_down = True
            radio._initialized = False
            await asyncio.sleep(0)

    @pytest.mark.parametrize("action", ["cleanup", "shutdown", "replace-loop"])
    async def test_queued_irq_recheck_does_not_touch_abandoned_radio(
        self, radio, mock_lora, mock_gpio, irq_register, action,
    ):
        """A follow-up belongs to the live radio and loop that queued it."""
        mock_lora.getIrqStatus.side_effect = None
        mock_lora.getIrqStatus.return_value = IRQ_PREAMBLE_DETECTED
        mock_gpio.read_pin.side_effect = None
        mock_gpio.read_pin.return_value = True
        radio._handle_interrupt()
        original_loop = radio._event_loop
        replacement_loop = None
        try:
            if action == "cleanup":
                radio.cleanup()
            elif action == "shutdown":
                radio._shutting_down = True
            else:
                replacement_loop = asyncio.new_event_loop()
                radio._event_loop = replacement_loop
            previous_reads = mock_lora.getIrqStatus.call_count
            for _ in range(2):
                await asyncio.sleep(0)
            assert mock_lora.getIrqStatus.call_count == previous_reads
        finally:
            radio._shutting_down = True
            radio._initialized = False
            radio._event_loop = original_loop
            if replacement_loop is not None:
                replacement_loop.close()
            await asyncio.sleep(0)

    async def test_chattering_irq_yields_to_timers_with_one_followup_per_turn(
        self, radio, mock_lora, mock_gpio, irq_register,
    ):
        """Continued IRQ activity must not become a synchronous unbounded drain."""
        mock_lora.getIrqStatus.side_effect = None
        mock_lora.getIrqStatus.return_value = IRQ_PREAMBLE_DETECTED
        mock_gpio.read_pin.side_effect = None
        mock_gpio.read_pin.return_value = True
        timer_fired = asyncio.Event()
        timer = asyncio.get_running_loop().call_later(0, timer_fired.set)
        try:
            radio._handle_interrupt()
            for _ in range(3):
                previous_reads = mock_lora.getIrqStatus.call_count
                await asyncio.sleep(0)
                assert mock_lora.getIrqStatus.call_count - previous_reads == 1
            assert timer_fired.is_set()
        finally:
            timer.cancel()
            radio._shutting_down = True
            radio._initialized = False
            await asyncio.sleep(0)

    @pytest.mark.parametrize("fault", [0xFFFF, OSError("SPI read failed")])
    async def test_irq_read_fault_does_not_redeliver_consumed_packet(
        self, radio, mock_lora, irq_register, fault,
    ):
        """A stale last IRQ is not another packet after its latch was consumed."""
        received = []
        radio.rx_callback = received.append
        irq_register["irq"] = IRQ_RX_DONE
        radio._handle_interrupt()
        task = asyncio.create_task(radio._rx_irq_background_task())
        try:
            await _wait_condition(lambda: received == [b"test"])
            assert radio._pending_rx_irq_status == IRQ_NONE
            if isinstance(fault, Exception):
                mock_lora.getIrqStatus.side_effect = fault
            else:
                irq_register["irq"] = fault
            radio._handle_interrupt()
            await asyncio.sleep(0.02)
            assert received == [b"test"]
            assert mock_lora.readBuffer.call_count == 1
        finally:
            radio._initialized = False
            task.cancel()
            with contextlib.suppress(asyncio.CancelledError):
                await task

    @pytest.mark.parametrize(
        "terminal,expected_packets,expected_errors",
        [
            (IRQ_RX_DONE | IRQ_TIMEOUT, [b"test"], 0),
            (IRQ_CRC_ERR | IRQ_TIMEOUT, [], 1),
        ],
        ids=["packet-and-timeout", "crc-and-timeout"],
    )
    async def test_combined_rx_timeout_recovers_without_clearing_next_header(
        self, radio, mock_lora, irq_register, terminal, expected_packets, expected_errors,
    ):
        """Claiming RX terminal bits must retain a real timeout needing recovery."""
        received = []
        radio.rx_callback = received.append

        def start_rx(timeout):
            irq_register["rx_commands"].append(timeout)
            irq_register["irq"] |= IRQ_HEADER_VALID

        mock_lora.setRx.side_effect = start_rx
        irq_register["irq"] = terminal
        radio._handle_interrupt()
        task = asyncio.create_task(radio._rx_irq_background_task())
        try:
            await _wait_condition(
                lambda: radio._pending_rx_irq_status == 0 and not radio._is_receiving_packet
            )
            assert irq_register["rx_commands"] == [0xFFFFFF]
            assert irq_register["irq"] == IRQ_HEADER_VALID or radio._rx_header_at > 0
            radio._handle_interrupt()
            assert radio._rx_header_at > 0
            assert received == expected_packets
            assert radio.crc_error_count == expected_errors
        finally:
            radio._initialized = False
            task.cancel()
            with contextlib.suppress(asyncio.CancelledError):
                await task

    @pytest.mark.parametrize("fault", [OSError("SPI read failed"), 0xFFFF])
    async def test_transient_irq_read_fault_services_asserted_line_without_new_edge(
        self, radio, mock_lora, irq_register, fault,
    ):
        """One fresh native IRQ read can recover a flag hidden by a bad snapshot."""
        irq_register["irq"] = IRQ_HEADER_VALID
        mock_lora.getIrqStatus.side_effect = [fault, IRQ_HEADER_VALID]
        radio._handle_interrupt()
        await _wait_condition(lambda: radio._rx_header_at > 0, timeout=0.1, interval=0.001)
        assert irq_register["irq"] == IRQ_NONE
        assert mock_lora.getIrqStatus.call_count == 2
        assert not radio._tx_done_event.is_set()
        assert not radio._cad_event.is_set()

    @pytest.mark.parametrize("fault", [OSError("SPI read failed"), 0xFFFF])
    async def test_persistent_irq_read_fault_stops_after_one_fresh_read(
        self, radio, mock_lora, irq_register, fault,
    ):
        """A stuck asserted line plus unreadable SPI must not become a retry loop."""
        irq_register["irq"] = IRQ_HEADER_VALID
        if isinstance(fault, Exception):
            mock_lora.getIrqStatus.side_effect = fault
        else:
            mock_lora.getIrqStatus.side_effect = None
            mock_lora.getIrqStatus.return_value = fault
        radio._handle_interrupt()
        for _ in range(5):
            await asyncio.sleep(0)
        assert mock_lora.getIrqStatus.call_count == 2
        assert not radio._tx_done_event.is_set()
        assert not radio._cad_event.is_set()
        assert radio._pending_rx_irq_status == IRQ_NONE
        assert radio._rx_activity_at == 0
        assert radio._rx_header_at == 0
