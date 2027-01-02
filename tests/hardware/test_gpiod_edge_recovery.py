import logging
import threading
from types import SimpleNamespace
from unittest.mock import MagicMock, Mock, call, patch

import pytest


def _make_polling_manager():
    from openhop_core.hardware.gpio_manager import GPIOPinManager

    gm = object.__new__(GPIOPinManager)
    gm._pins = {}
    gm._input_callbacks = {}
    return gm


def _run_polling(gm, pin, reads, interval=0.001):
    stop_event = threading.Event()
    read_idx = [0]

    def read_pin():
        i = read_idx[0]
        read_idx[0] += 1
        if i >= len(reads):
            stop_event.set()
            return False
        return reads[i]

    mock_pin = MagicMock()
    mock_pin.read.side_effect = read_pin
    gm._pins[pin] = mock_pin

    callbacks = []
    gm._input_callbacks[pin] = lambda: callbacks.append(1)

    thread = threading.Thread(
        target=gm._monitor_polling,
        args=(pin, stop_event, interval),
        daemon=True,
    )
    thread.start()
    thread.join(timeout=2.0)
    assert not thread.is_alive(), "Polling thread did not terminate within 2s"
    return callbacks


def test_stuck_high_recovers_with_second_callback():
    """LOW -> HIGH -> HIGH -> HIGH should fire twice with stuck-HIGH recovery."""
    gm = _make_polling_manager()
    callbacks = _run_polling(gm, pin=16, reads=[False, True, True, True])

    assert len(callbacks) == 2, (
        f"Expected 2 callbacks (initial edge + recovery), got {len(callbacks)}."
    )


def test_idle_edge_worker_stops_before_cleanup_returns():
    gm = _make_polling_manager()
    gm._edge_threads = {}
    gm._edge_stop_events = {}
    gm._led_threads = {}
    gm._led_stop_events = {}
    entered = threading.Event()
    interrupt = threading.Event()

    def poll(timeout):
        entered.set()
        return interrupt.wait(timeout)

    gm._pins[26] = MagicMock()
    gm._pins[26].poll.side_effect = poll
    gm._start_edge_detection(26)
    worker = gm._edge_threads[26]
    try:
        assert entered.wait(2)
        gm.cleanup_all()
        assert not worker.is_alive()
    finally:
        interrupt.set()
        worker.join(timeout=2)


@pytest.mark.parametrize("level", [logging.DEBUG, 5])
@pytest.mark.parametrize("has_callback", [True, False])
def test_native_edge_trace_runs_after_callback_without_extra_reads(caplog, level, has_callback):
    from openhop_core.hardware import gpio_manager

    gm = _make_polling_manager()
    stop = threading.Event()
    gpio = MagicMock()
    gpio.read_event.return_value = SimpleNamespace(edge="rising", timestamp=123456789)
    gm._pins[26] = gpio
    order = []
    callback = Mock(side_effect=lambda: order.append("callback"))
    if has_callback:
        gm._input_callbacks[26] = callback

    def poll(timeout):
        if gpio.poll.call_count == 2:
            stop.set()
            return False
        return True

    gpio.poll.side_effect = poll
    clock = SimpleNamespace(monotonic=Mock(return_value=10.25), sleep=Mock())
    original_log = gpio_manager.logger.log

    def log(*args, **kwargs):
        order.append("log")
        return original_log(*args, **kwargs)

    with (
        caplog.at_level(level, logger="GPIOPinManager"),
        patch.object(gpio_manager, "time", clock),
        patch.object(gpio_manager.logger, "log", side_effect=log),
    ):
        gm._monitor_edge_events(26, stop)

    assert order == (["callback"] if has_callback else []) + (["log"] if level == 5 else [])
    assert callback.call_count == int(has_callback)
    assert gpio.poll.call_args_list == [call(0.5), call(0.5)]
    gpio.read_event.assert_called_once_with()
    gpio.read.assert_not_called()
    clock.sleep.assert_not_called()
    assert clock.monotonic.call_count == int(level == 5)
    messages = [r.getMessage() for r in caplog.records if "[GPIO] edge pin=" in r.getMessage()]
    assert len(messages) == int(level == 5)
    if messages:
        assert "pin=26 edge=rising kernel_timestamp=123456789" in messages[0]
        assert "read_mono=10.250000000" in messages[0]
        assert f"callback={has_callback}" in messages[0]


@pytest.mark.parametrize("level", [logging.DEBUG, 5])
@pytest.mark.parametrize("fault_stage", ["poll", "read"])
def test_native_edge_trace_preserves_error_backoff_and_next_callback(caplog, level, fault_stage):
    from openhop_core.hardware import gpio_manager

    gm = _make_polling_manager()
    stop = threading.Event()
    gpio = MagicMock()
    gm._pins[26] = gpio
    order = []
    callback = Mock(side_effect=lambda: order.append("callback"))
    gm._input_callbacks[26] = callback
    event = SimpleNamespace(edge="rising", timestamp=987654321)
    fault = OSError("edge test fault")
    gpio.read_event.side_effect = [fault, event] if fault_stage == "read" else [event]

    def poll(timeout):
        if fault_stage == "poll" and gpio.poll.call_count == 1:
            raise fault
        if gpio.poll.call_count == 3:
            stop.set()
            return False
        return True

    gpio.poll.side_effect = poll
    clock = SimpleNamespace(
        monotonic=Mock(return_value=10.25),
        sleep=Mock(side_effect=lambda delay: order.append("sleep")),
    )
    original_log = gpio_manager.logger.log

    def log(*args, **kwargs):
        if gpio_manager.logger.isEnabledFor(args[0]):
            order.append("error" if "edge dispatch failed" in args[1] else "edge")
        return original_log(*args, **kwargs)

    with (
        caplog.at_level(level, logger="GPIOPinManager"),
        patch.object(gpio_manager, "time", clock),
        patch.object(gpio_manager.logger, "log", side_effect=log),
    ):
        gm._monitor_edge_events(26, stop)

    assert order == (
        ["error", "sleep", "callback", "edge"] if level == 5 else ["sleep", "callback"]
    )
    callback.assert_called_once_with()
    clock.sleep.assert_called_once_with(0.1)
    assert gpio.poll.call_args_list == [call(0.5)] * 3
    assert gpio.read_event.call_count == (2 if fault_stage == "read" else 1)
    gpio.read.assert_not_called()
    messages = [r.getMessage() for r in caplog.records if "edge dispatch failed" in r.getMessage()]
    assert len(messages) == int(level == 5)
    if messages:
        assert "pin=26" in messages[0] and "edge test fault" in messages[0]
