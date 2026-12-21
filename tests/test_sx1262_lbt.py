"""Tests for the SX1262 Listen-Before-Talk path.

Two properties are under test:

* LBT is bounded in TIME, not in attempts: short jittered retries run for the
  whole budget, so an occupation longer than it cannot leave two co-located
  repeaters forcing their TX together (MeshCore parity: 200 ms retry, time
  cap);
* a reception in progress defers TX without being aborted. Each check
  consults a passive software latch (is_receiving_packet, fed by the
  preamble / sync word / header IRQs) BEFORE any standby/CAD, and the radio
  is staged for TX only once the channel is deemed clear.
"""

import asyncio
import time
from types import SimpleNamespace
from unittest.mock import AsyncMock, patch

import pytest

from openhop_core.hardware.sx1262_wrapper import SX1262Radio

from .test_sx1262_wrapper_concurrency import (
    IRQ_CAD_DETECTED,
    IRQ_CAD_DONE,
    IRQ_CRC_ERR,
    IRQ_HEADER_ERR,
    IRQ_HEADER_VALID,
    IRQ_PREAMBLE_DETECTED,
    IRQ_RX_DONE,
    IRQ_TIMEOUT,
    _make_mock_gpio,
    _make_mock_lora,
)


@pytest.fixture(autouse=True)
def _reset_singleton():
    SX1262Radio._active_instance = None
    SX1262Radio._active_instances = set()
    yield
    SX1262Radio._active_instance = None
    SX1262Radio._active_instances = set()


@pytest.fixture
async def radio():
    """SX1262Radio with all hardware mocked, fast LBT timings for tests."""
    mock_gpio = _make_mock_gpio()
    with (
        patch(
            "openhop_core.hardware.sx1262_wrapper.GPIOPinManager",
            return_value=mock_gpio,
        ),
        patch("openhop_core.hardware.sx1262_wrapper.set_gpio_manager"),
    ):
        r = SX1262Radio(
            radio_timing_delay=0.0,
            lbt_max_wait_seconds=0.5,
            lbt_retry_interval_ms=20,
        )

    r.lora = _make_mock_lora()
    r._initialized = True
    r._interrupt_setup = True
    r._gpio_manager = mock_gpio
    r._event_loop = asyncio.get_running_loop()
    yield r


def _inject_irq(radio, irq_flags: int) -> None:
    radio.lora.getIrqStatus.return_value = irq_flags
    radio._last_irq_status = irq_flags
    radio._handle_interrupt()


# ─── is_receiving_packet: software latch lifecycle ───────────────────


@pytest.mark.parametrize("persistent", [False, True])
async def test_cad_errors_consume_existing_lbt_budget(radio, caplog, persistent):
    """Unknown scans retry; only a real clear result or the existing deadline allows TX."""
    now = 0.0

    async def sleep(delay):
        nonlocal now
        now += delay

    radio._gpio_manager._backend = "periphery"
    radio.lbt_max_wait_seconds = 0.05
    radio._restore_rx_mode = AsyncMock()
    error = RuntimeError("CAD failed")
    radio.perform_cad = AsyncMock(side_effect=error if persistent else [error, False])
    clock = SimpleNamespace(monotonic=lambda: now)
    with (
        patch("openhop_core.hardware.sx1262_wrapper.time", clock),
        patch("openhop_core.hardware.sx1262_wrapper.asyncio.sleep", sleep),
        patch("openhop_core.hardware.sx1262_wrapper.random.uniform", return_value=1.0),
        caplog.at_level(5, logger="SX1262_wrapper"),
    ):
        success, delays = await radio._prepare_radio_for_tx()
    assert success is True
    assert delays
    assert radio._restore_rx_mode.await_count == len(delays)
    if persistent:
        assert now == pytest.approx(0.05)
        assert sum(delays) == 50
        assert any("outcome=forced" in r.message for r in caplog.records)
        assert not any("outcome=clear" in r.message for r in caplog.records)
    else:
        assert radio.perform_cad.await_count == 2
        assert delays == [20]
        assert any("outcome=clear" in r.message for r in caplog.records)


async def test_preamble_irq_latches_reception_in_progress(radio):
    assert radio.is_receiving_packet() is False

    _inject_irq(radio, IRQ_PREAMBLE_DETECTED)

    assert radio.is_receiving_packet() is True


async def test_header_valid_irq_latches_too(radio):
    _inject_irq(radio, IRQ_HEADER_VALID)

    assert radio.is_receiving_packet() is True
    assert radio._rx_header_at > 0


async def test_terminal_irq_clears_the_latch(radio):
    _inject_irq(radio, IRQ_PREAMBLE_DETECTED)
    assert radio.is_receiving_packet() is True

    _inject_irq(radio, IRQ_RX_DONE)

    assert radio.is_receiving_packet() is False
    assert radio._rx_activity_at == 0.0


async def test_stale_latch_expires_instead_of_wedging_tx(radio):
    """A lost terminal IRQ must not report "receiving" forever: the latch
    expires after a worst-case packet airtime (MeshCore bounds its equivalent
    the same way)."""
    radio._rx_activity_at = time.monotonic() - (radio._max_reception_seconds() + 1.0)

    assert radio.is_receiving_packet() is False
    assert radio._rx_activity_at == 0.0  # expired latch is cleared


async def test_max_reception_seconds_tracks_radio_params(radio):
    """Slower params → longer worst-case packet → longer expiry bound."""
    fast = radio._max_reception_seconds()
    radio.spreading_factor = 11
    radio.bandwidth = 62500
    slow = radio._max_reception_seconds()

    assert slow > fast


# ─── two-stage expiry: preamble-only vs header-seen ───────────────────


async def test_max_preamble_seconds_is_much_shorter_than_max_reception(radio):
    """A preamble that never reaches a header should time out fast, not wait
    out a full packet's worth of airtime."""
    assert radio._max_preamble_seconds() < radio._max_reception_seconds() / 4


async def test_preamble_only_latch_expires_on_the_short_bound(radio):
    """No header ever arrived: expiry uses _max_preamble_seconds(), not the
    much longer _max_reception_seconds() — a false preamble trigger (noise)
    must not defer TX for a full packet's worth of time."""
    _inject_irq(radio, IRQ_PREAMBLE_DETECTED)
    radio._rx_activity_at = time.monotonic() - (radio._max_preamble_seconds() + 0.01)

    assert radio.is_receiving_packet() is False
    assert radio._rx_activity_at == 0.0


async def test_header_valid_restarts_the_clock(radio):
    """A preamble latch about to expire must not expire once a header
    arrives: the clock restarts and the longer bound applies from here."""
    _inject_irq(radio, IRQ_PREAMBLE_DETECTED)
    radio._rx_activity_at = time.monotonic() - (radio._max_preamble_seconds() - 0.005)

    _inject_irq(radio, IRQ_HEADER_VALID)

    assert radio.is_receiving_packet() is True
    assert time.monotonic() - radio._rx_activity_at < 0.005


# ─── LBT: passive check first, no standby/CAD during a reception ─────


async def test_lbt_defers_to_in_progress_reception_without_cad(radio):
    """While a reception is latched, the LBT loop must wait on the passive
    check alone: running CAD would drop to standby and abort the reception it
    is probing for. The CAD scan happens only once the latch clears."""
    radio._max_preamble_seconds = lambda: 10.0  # keep expiry out of the picture
    _inject_irq(radio, IRQ_PREAMBLE_DETECTED)
    radio.perform_cad = AsyncMock(return_value=False)
    radio._restore_rx_for_cad_backoff = AsyncMock()

    async def _finish_reception():
        await asyncio.sleep(0.05)
        _inject_irq(radio, IRQ_RX_DONE)

    finisher = asyncio.create_task(_finish_reception())
    success, delays = await radio._prepare_radio_for_tx()
    await finisher

    assert success is True
    assert len(delays) >= 1  # waited at least one retry interval
    # No CAD (hence no standby) while the reception was in progress: the
    # single scan ran after the terminal IRQ cleared the latch.
    assert radio.perform_cad.await_count == 1


async def test_lbt_does_not_touch_the_radio_while_a_reception_is_latched(radio):
    """Deferring on the passive latch must leave the radio alone.

    Re-arming RX between retries clears the IRQ flags and drops to standby,
    which aborts the reception the latch is protecting — and with no terminal
    IRQ left to clear it, the latch would then block TX until it goes stale.
    Only a CAD scan leaves standby behind, so only a scan needs the re-arm.
    """
    radio._max_preamble_seconds = lambda: 10.0  # keep expiry out of the picture
    _inject_irq(radio, IRQ_PREAMBLE_DETECTED)
    radio.perform_cad = AsyncMock(return_value=False)
    radio._restore_rx_for_cad_backoff = AsyncMock()

    async def _finish_reception():
        await asyncio.sleep(0.05)
        _inject_irq(radio, IRQ_RX_DONE)

    finisher = asyncio.create_task(_finish_reception())
    success, delays = await radio._prepare_radio_for_tx()
    await finisher

    assert success is True
    assert delays  # at least one deferral happened on the latch alone
    radio._restore_rx_for_cad_backoff.assert_not_awaited()
    # The only standby is the post-LBT TX staging: none during the deferral.
    assert radio.lora.setStandby.call_count == 1


@pytest.mark.parametrize(
    "backend,guard_ms",
    [("periphery", 20), ("periphery", 60), ("ch341", 20), ("gpiod", 20), (None, 20)],
)
@pytest.mark.parametrize(
    "terminal_irq", [IRQ_RX_DONE, IRQ_RX_DONE | IRQ_CRC_ERR, IRQ_HEADER_ERR, IRQ_TIMEOUT]
)
async def test_passive_rx_completion_shortens_only_native_retry(
    radio, backend, guard_ms, terminal_irq
):
    """A terminal IRQ permits an earlier jittered CAD check without losing RX data."""
    radio._gpio_manager._backend = backend
    radio.lbt_retry_interval_ms = 200
    radio.lora.getRxBufferStatus.return_value = (4, 0)
    radio.lora.readBuffer.return_value = list(b"keep")
    radio.lora.readRegister.return_value = (radio.RX_HEADER_CRC_ON,)
    received, terminal_at, cad_at = [], [], []
    radio.rx_callback = received.append

    def finish():
        _inject_irq(radio, terminal_irq)
        terminal_at.append(time.monotonic())

    async def cad(**_kwargs):
        assert terminal_at and not radio.is_receiving_packet()
        cad_at.append(time.monotonic())
        return False

    radio.perform_cad = cad
    _inject_irq(radio, IRQ_HEADER_VALID)
    await radio._tx_lock.acquire()
    started = time.monotonic()
    timer = asyncio.get_running_loop().call_later(0.02, finish)
    try:
        # Nominal 200ms retry, followed by independently selected completion jitter.
        with patch(
            "openhop_core.hardware.sx1262_wrapper.random.uniform",
            side_effect=[1.0, guard_ms / 1000],
        ):
            success, delays = await radio._prepare_radio_for_tx()
    finally:
        timer.cancel()
        radio._tx_lock.release()

    assert success and len(cad_at) == 1
    assert received == ([b"keep"] if terminal_irq == IRQ_RX_DONE else [])
    assert radio._pending_rx_irq_status == 0
    if backend == "periphery":
        assert cad_at[0] - started < 0.12
        assert cad_at[0] - terminal_at[0] >= (guard_ms - 5) / 1000
        assert len(delays) == 1 and guard_ms - 5 <= delays[0] < 120
        assert abs(delays[0] - (cad_at[0] - started) * 1000) < 15
    else:
        assert cad_at[0] - started >= 0.18
        assert delays == [200]


async def test_passive_rx_completion_before_wait_is_not_missed(radio):
    """An IRQ between the passive check and waiter registration must not cost a full retry."""
    radio._gpio_manager._backend = "periphery"
    radio.lbt_retry_interval_ms = 200
    radio.perform_cad = AsyncMock(return_value=False)
    radio.rx_callback = lambda _packet: None
    _inject_irq(radio, IRQ_HEADER_VALID)
    draws = 0

    def jitter(_low, _high):
        nonlocal draws
        draws += 1
        if draws == 1:
            _inject_irq(radio, IRQ_RX_DONE)
            return 1.0
        return 0.02

    started = time.monotonic()
    with patch("openhop_core.hardware.sx1262_wrapper.random.uniform", side_effect=jitter):
        success, delays = await radio._prepare_radio_for_tx()

    assert success and time.monotonic() - started < 0.12
    assert len(delays) == 1 and 15 <= delays[0] < 120


async def test_native_retry_preserves_worker_and_new_reception(radio):
    """The new waiter must neither steal RX delivery nor run CAD during the next packet."""
    radio._gpio_manager._backend = "periphery"
    radio.lbt_retry_interval_ms = 200
    radio.lora.getRxBufferStatus.return_value = (3, 0)
    radio.lora.readBuffer.side_effect = [list(b"one"), list(b"two")]
    radio.lora.readRegister.return_value = (radio.RX_HEADER_CRC_ON,)
    received, cad_at, last_terminal = [], [], []
    first_processed = asyncio.Event()

    def receive(packet):
        received.append(packet)
        first_processed.set()

    async def finish_packets():
        await asyncio.sleep(0.02)
        _inject_irq(radio, IRQ_RX_DONE)
        await first_processed.wait()
        _inject_irq(radio, IRQ_HEADER_VALID)
        await asyncio.sleep(0.03)
        _inject_irq(radio, IRQ_RX_DONE)
        last_terminal.append(time.monotonic())

    async def cad(**_kwargs):
        cad_at.append(time.monotonic())
        return False

    radio.rx_callback = receive
    radio.perform_cad = cad
    _inject_irq(radio, IRQ_HEADER_VALID)
    await radio._tx_lock.acquire()
    worker = asyncio.create_task(radio._rx_irq_background_task())
    finisher = asyncio.create_task(finish_packets())
    try:
        with patch(
            "openhop_core.hardware.sx1262_wrapper.random.uniform",
            side_effect=[1.0, 0.02, 1.0, 0.02],
        ):
            success, _delays = await asyncio.wait_for(radio._prepare_radio_for_tx(), 0.4)
        await asyncio.wait_for(finisher, 0.2)
    finally:
        worker.cancel()
        finisher.cancel()
        await asyncio.gather(worker, finisher, return_exceptions=True)
        radio._tx_lock.release()

    assert success and received == [b"one", b"two"]
    assert len(cad_at) == 1 and cad_at[0] >= last_terminal[0]
    assert radio._lbt_rx_waiter is None


async def test_cancelled_native_retry_does_not_leave_rx_waiter(radio):
    """Cancelling a send releases its waiter without consuming the worker's event."""
    radio._gpio_manager._backend = "periphery"
    radio.lbt_retry_interval_ms = 200
    radio._rx_done_event.set()  # Stale worker notification cannot end a new RX wait.
    _inject_irq(radio, IRQ_HEADER_VALID)
    radio.perform_cad = AsyncMock(return_value=False)
    task = asyncio.create_task(radio._prepare_radio_for_tx())
    await asyncio.sleep(0)
    waiter = radio._lbt_rx_waiter
    try:
        assert waiter is not None and not waiter.done()
    finally:
        task.cancel()
        await asyncio.gather(task, return_exceptions=True)

    assert waiter.cancelled() and radio._lbt_rx_waiter is None
    assert radio._rx_done_event.is_set() and radio.is_receiving_packet()
    radio.lora.setStandby.assert_not_called()


@pytest.mark.parametrize("cad_error", [False, True])
async def test_rx_completion_does_not_shorten_cad_backoff(radio, cad_error):
    """Busy/unknown CAD keeps its original jittered retry even when an RX IRQ follows."""
    radio._gpio_manager._backend = "periphery"
    radio.lbt_retry_interval_ms = 200
    radio._restore_rx_mode = AsyncMock()
    checks = []
    timers = []

    async def cad(**_kwargs):
        checks.append(time.monotonic())
        if len(checks) == 1:
            timers.append(
                asyncio.get_running_loop().call_later(0.02, _inject_irq, radio, IRQ_RX_DONE)
            )
            if cad_error:
                raise RuntimeError("scan failed")
            return True
        return False

    radio.perform_cad = cad
    try:
        with patch(
            "openhop_core.hardware.sx1262_wrapper.random.uniform",
            side_effect=lambda lo, hi: (lo + hi) / 2,
        ):
            success, delays = await radio._prepare_radio_for_tx()
    finally:
        for timer in timers:
            timer.cancel()

    assert success and len(checks) == 2
    assert checks[1] - checks[0] >= 0.18
    assert delays == [200]


async def test_lbt_standby_only_after_channel_clear(radio):
    """The staging standby must happen only once the channel is deemed
    clear, never before the first channel check."""
    radio.perform_cad = AsyncMock(return_value=False)

    await radio._prepare_radio_for_tx()

    # perform_cad is mocked (no internal standby) and no busy wait occurred,
    # so every setStandby call is the post-LBT TX staging.
    assert radio.lora.setStandby.called
    assert radio.perform_cad.await_count == 1


# ─── LBT: time budget, not attempt count ─────────────────────────────


async def test_lbt_budget_is_time_bounded_with_short_retries(radio):
    """A busy channel is re-checked on short jittered intervals for the
    whole TIME budget, however long the occupation lasts."""
    radio.perform_cad = AsyncMock(return_value=True)
    radio._restore_rx_for_cad_backoff = AsyncMock()

    started = time.monotonic()
    success, delays = await radio._prepare_radio_for_tx()
    elapsed = time.monotonic() - started

    assert success is True  # forced TX at budget exhaustion, loudly logged
    # Many checks across the window; the exact count is timing-dependent.
    assert radio.perform_cad.await_count > 5
    # The loop honored the budget: it neither gave up early nor overshot much.
    assert 0.4 <= elapsed <= 2.0
    assert sum(delays) <= radio.lbt_max_wait_seconds * 1000.0 + 100.0
    # Every retry is short and jittered around lbt_retry_interval_ms.
    assert all(10.0 <= d <= radio.lbt_retry_interval_ms * 1.5 for d in delays)


async def test_lbt_clear_channel_transmits_without_waiting(radio):
    radio.perform_cad = AsyncMock(return_value=False)

    success, delays = await radio._prepare_radio_for_tx()

    assert success is True
    assert delays == []


@pytest.mark.parametrize(
    "sf,bw,symbols,tcxo,expected",
    [
        (8, 62500, None, False, 0.5),
        (12, 62500, 8, False, 0.885584),
        (12, 62500, 16, True, 1.682016),
        (11, 62500, 16, False, 0.861008),
        (12, 125000, 16, False, 0.861008),
        (12, 31250, 16, True, 3.304032),
    ],
)
async def test_lbt_cad_timeout_tracks_active_scan_settings(radio, sf, bw, symbols, tcxo, expected):
    """Slow CAD needs its symbol time, TCXO startup and bounded host margin."""
    radio.spreading_factor = sf
    radio.bandwidth = bw
    radio._custom_cad_symbol_num = symbols
    radio.use_dio3_tcxo = tcxo
    radio.lora.TCXO_DELAY_5 = 0x0280  # 640 * 15.625us = 10ms
    radio.perform_cad = AsyncMock(return_value=False)

    success, _ = await radio._prepare_radio_for_tx()

    assert success
    assert radio.perform_cad.call_args.kwargs["timeout"] == pytest.approx(expected)
    assert radio.perform_cad.call_args.kwargs["respect_tx_lock"] is False


async def test_lbt_cad_timeout_recomputed_after_symbol_change(radio):
    radio.spreading_factor = 12
    radio.bandwidth = 62500
    radio.set_custom_cad_symbol_num(16)
    radio.perform_cad = AsyncMock(return_value=False)
    await radio._prepare_radio_for_tx()
    radio.set_custom_cad_symbol_num(2)
    await radio._prepare_radio_for_tx()

    timeouts = [call.kwargs["timeout"] for call in radio.perform_cad.await_args_list]
    assert timeouts == pytest.approx([1.672016, 0.5])


@pytest.mark.parametrize("deliver_irq", [True, False])
async def test_lbt_slow_cad_completes_or_times_out_without_stalling(radio, deliver_irq):
    """A >500ms CAD must finish; a missing completion must still release TX."""
    radio.spreading_factor = 12
    radio.bandwidth = 62500
    radio.set_custom_cad_symbol_num(16)
    radio.use_dio3_tcxo = True
    radio.lora.TCXO_DELAY_5 = 0x0280
    radio._gpio_manager._backend = "periphery"
    radio.lbt_max_wait_seconds = 0.01
    delivered = asyncio.Event()
    timers = []

    def complete():
        _inject_irq(radio, IRQ_CAD_DONE | IRQ_CAD_DETECTED)
        delivered.set()

    def start_cad():
        if deliver_irq:
            timers.append(asyncio.get_running_loop().call_later(1.10, complete))

    radio.lora.setCad.side_effect = start_cad
    started = time.monotonic()
    try:
        success, _ = await asyncio.wait_for(radio._prepare_radio_for_tx(), 2.5)
    finally:
        for timer in timers:
            timer.cancel()

    assert success
    assert delivered.is_set() is deliver_irq
    assert time.monotonic() - started >= (1.10 if deliver_irq else 1.68)
    radio.lora.setCad.assert_called_once()


@pytest.mark.parametrize(
    "terminal_irq", [IRQ_RX_DONE, IRQ_RX_DONE | IRQ_CRC_ERR, IRQ_HEADER_ERR, IRQ_TIMEOUT]
)
@pytest.mark.parametrize("backend", ["periphery", "ch341"])
async def test_lbt_deadline_allows_current_valid_header_to_end(radio, terminal_irq, backend):
    """Do not abort a valid-header reception when the ordinary LBT budget ends."""
    radio.lbt_max_wait_seconds = 0.04
    radio._gpio_manager._backend = backend
    radio._max_reception_seconds = lambda: 0.4
    radio.perform_cad = AsyncMock(return_value=True)
    radio.lora.getRxBufferStatus.return_value = (4, 0)
    radio.lora.readBuffer.return_value = list(b"test")
    radio.lora.readRegister.return_value = (radio.RX_HEADER_CRC_ON,)
    received = []
    radio.rx_callback = received.append
    ended = asyncio.Event()
    premature_standby = []
    radio.lora.setStandby.side_effect = lambda *_: premature_standby.append(not ended.is_set())
    _inject_irq(radio, IRQ_HEADER_VALID)

    async def finish():
        await asyncio.sleep(0.08)
        _inject_irq(radio, terminal_irq)
        ended.set()

    finisher = asyncio.create_task(finish())
    try:
        success, _ = await asyncio.wait_for(radio._prepare_radio_for_tx(), 1.0)
        await finisher
    finally:
        finisher.cancel()
        await asyncio.gather(finisher, return_exceptions=True)

    assert success
    assert premature_standby and not any(premature_standby)
    assert received == ([b"test"] if terminal_irq == IRQ_RX_DONE else [])


@pytest.mark.parametrize("backend", ["periphery", "ch341"])
async def test_lbt_stuck_valid_header_still_reaches_tx(radio, backend):
    """A lost RX terminal interrupt gets one finite airtime allowance."""
    radio.lbt_max_wait_seconds = 0.04
    radio._gpio_manager._backend = backend
    radio._max_reception_seconds = lambda: 0.12
    radio.perform_cad = AsyncMock(return_value=True)
    radio._wait_for_transmission_complete = AsyncMock(return_value=True)
    radio._finalize_transmission = lambda: None
    _inject_irq(radio, IRQ_HEADER_VALID)
    started = time.monotonic()

    await asyncio.wait_for(radio.send(b"outgoing"), 0.6)

    assert 0.11 <= time.monotonic() - started < 0.6
    radio.lora.setTx.assert_called_once()


@pytest.mark.parametrize("backend", ["periphery", "ch341"])
async def test_lbt_new_header_cannot_renew_completion_grace(radio, backend):
    """Back-to-back traffic cannot turn a one-packet grace into endless RX."""
    radio.lbt_max_wait_seconds = 0.04
    radio._gpio_manager._backend = backend
    radio._max_reception_seconds = lambda: 0.4
    radio.perform_cad = AsyncMock(return_value=True)
    changed = asyncio.Event()
    _inject_irq(radio, IRQ_HEADER_VALID)

    async def replace_reception():
        await asyncio.sleep(0.08)
        _inject_irq(radio, IRQ_RX_DONE | IRQ_CRC_ERR)
        _inject_irq(radio, IRQ_HEADER_VALID)
        changed.set()

    replacement = asyncio.create_task(replace_reception())
    try:
        success, _ = await asyncio.wait_for(radio._prepare_radio_for_tx(), 0.25)
        assert changed.is_set()
        assert success
        assert radio._rx_header_at == 0.0
    finally:
        replacement.cancel()
        await asyncio.gather(replacement, return_exceptions=True)


# ─── TX commit clears the reception latch ────────────────────────────


async def test_forced_tx_clears_the_reception_latch(radio):
    """Transmitting kills the reception the latch is tracking, so its
    terminal IRQ never arrives. The TX commit must clear the markers itself:
    left armed, they would make the next send defer on a reception that no
    longer exists — without a single CAD — until the staleness bound expired.
    """
    radio._max_reception_seconds = lambda: 10.0  # keep expiry out of the picture
    _inject_irq(radio, IRQ_PREAMBLE_DETECTED)  # a reception that never finishes
    radio.perform_cad = AsyncMock(return_value=False)

    success, delays = await radio._prepare_radio_for_tx()  # deadline -> forced TX

    assert success is True
    assert delays  # it did defer on the latch until the budget ran out
    assert radio._rx_activity_at == 0.0 and radio._rx_header_at == 0.0
    assert radio.is_receiving_packet() is False


async def test_send_after_forced_tx_probes_the_channel_again(radio):
    """The send following a forced TX must sense the channel, not sit out a
    ghost of the reception that TX destroyed."""
    radio._max_reception_seconds = lambda: 10.0
    _inject_irq(radio, IRQ_PREAMBLE_DETECTED)
    radio.perform_cad = AsyncMock(return_value=False)
    await radio._prepare_radio_for_tx()  # forced TX; must clear the latch

    radio.perform_cad.reset_mock()
    success, delays = await radio._prepare_radio_for_tx()

    assert success is True
    assert delays == []  # no ghost deferral
    assert radio.perform_cad.await_count == 1  # the channel was actually probed


# ─── LBT/CAD decision logging ─────────────────────────────────────────


async def test_lbt_summary_reports_cad_clear(radio, caplog):
    radio.perform_cad = AsyncMock(return_value=False)

    with caplog.at_level("DEBUG", logger="SX1262_wrapper"):
        await radio._prepare_radio_for_tx()

    (summary,) = [r.message for r in caplog.records if "[LBT] Summary:" in r.message]
    assert "outcome=clear" in summary
    assert "latch_defers=0" in summary
    assert "cad_checks=1" in summary


async def test_lbt_summary_counts_latch_defers_separately_from_cad(radio, caplog):
    radio._max_preamble_seconds = lambda: 10.0  # keep expiry out of the picture
    _inject_irq(radio, IRQ_PREAMBLE_DETECTED)
    radio.perform_cad = AsyncMock(return_value=False)
    radio._restore_rx_for_cad_backoff = AsyncMock()

    async def _finish_reception():
        await asyncio.sleep(0.05)
        _inject_irq(radio, IRQ_RX_DONE)

    finisher = asyncio.create_task(_finish_reception())
    with caplog.at_level("DEBUG", logger="SX1262_wrapper"):
        await radio._prepare_radio_for_tx()
    await finisher

    (summary,) = [r.message for r in caplog.records if "[LBT] Summary:" in r.message]
    assert "latch_defers=0" not in summary  # the reception was polled at least once
    assert "cad_checks=1" in summary  # the single scan after the latch cleared


# ─── Constructor knobs ───────────────────────────────────────────────


async def test_lbt_knob_clamps():
    mock_gpio = _make_mock_gpio()
    with (
        patch(
            "openhop_core.hardware.sx1262_wrapper.GPIOPinManager",
            return_value=mock_gpio,
        ),
        patch("openhop_core.hardware.sx1262_wrapper.set_gpio_manager"),
    ):
        r = SX1262Radio(
            radio_timing_delay=0.0,
            lbt_max_wait_seconds=0.0,
            lbt_retry_interval_ms=5,
        )

    assert r.lbt_max_wait_seconds == 0.5
    assert r.lbt_retry_interval_ms == 20


async def test_lbt_defaults():
    mock_gpio = _make_mock_gpio()
    with (
        patch(
            "openhop_core.hardware.sx1262_wrapper.GPIOPinManager",
            return_value=mock_gpio,
        ),
        patch("openhop_core.hardware.sx1262_wrapper.set_gpio_manager"),
    ):
        r = SX1262Radio(radio_timing_delay=0.0)

    # Matches MeshCore: getCADFailMaxDuration() 4 s, 200 ms retry.
    assert r.lbt_max_wait_seconds == 4.0
    assert r.lbt_retry_interval_ms == 200


# ─── lbt_enabled: the on/off switch (MeshCore getCADEnabled) ─────────


async def test_disabled_lbt_transmits_without_any_channel_check(radio):
    """With LBT off there is no CAD scan and no deferral, even on a busy channel
    or a latched reception: firmware skips the check when getCADEnabled() is
    false."""
    radio.lbt_enabled = False
    radio.perform_cad = AsyncMock(return_value=True)
    _inject_irq(radio, IRQ_PREAMBLE_DETECTED)

    success, delays = await radio._prepare_radio_for_tx()

    assert success is True
    assert delays == []
    radio.perform_cad.assert_not_awaited()
    assert radio.is_receiving_packet() is False  # TX commits; markers cleared
