"""CH341 multi-adapter USB selection tests."""

from __future__ import annotations

import sys
import threading
from types import ModuleType, SimpleNamespace
from unittest.mock import MagicMock, patch

import pytest

# Provide a minimal fake pyusb so this module imports without hardware deps.
if "usb" not in sys.modules:
    usb_mod = ModuleType("usb")
    usb_core = ModuleType("usb.core")
    usb_util = ModuleType("usb.util")

    class _USBError(Exception):
        def __init__(self, *args, errno=None, **kwargs):
            super().__init__(*args)
            self.errno = errno

    usb_core.USBError = _USBError
    usb_core.find = MagicMock(return_value=[])
    usb_util.get_string = MagicMock(return_value=None)
    usb_util.claim_interface = MagicMock()
    usb_util.release_interface = MagicMock()
    usb_util.dispose_resources = MagicMock()
    usb_util.find_descriptor = MagicMock(return_value=None)
    usb_mod.core = usb_core
    usb_mod.util = usb_util
    sys.modules["usb"] = usb_mod
    sys.modules["usb.core"] = usb_core
    sys.modules["usb.util"] = usb_util

from openhop_core.hardware.ch341.ch341_async import CH341Async, CH341Error


def _fake_dev(bus, address, serial=None, vid=0x1A86, pid=0x5512):
    return SimpleNamespace(
        idVendor=vid,
        idProduct=pid,
        bus=bus,
        address=address,
        iSerialNumber=1 if serial else 0,
    )


@pytest.fixture(autouse=True)
def _reset_ch341():
    CH341Async._instances = {}
    CH341Async._instance = None
    yield
    CH341Async._instances = {}
    CH341Async._instance = None


def test_find_device_by_bus_address():
    d1 = _fake_dev(1, 5, "AAA")
    d2 = _fake_dev(1, 8, "BBB")
    with patch("openhop_core.hardware.ch341.ch341_async.usb.core.find", return_value=[d1, d2]):
        with patch.object(
            CH341Async, "_device_serial", side_effect=lambda d: {d1: "AAA", d2: "BBB"}[d]
        ):
            got = CH341Async._find_device(0x1A86, 0x5512, bus=1, address=8)
    assert got is d2


def test_find_device_by_serial():
    d1 = _fake_dev(1, 5)
    d2 = _fake_dev(2, 3)
    with patch("openhop_core.hardware.ch341.ch341_async.usb.core.find", return_value=[d1, d2]):
        with patch.object(
            CH341Async,
            "_device_serial",
            side_effect=lambda d: "SER-B" if d is d2 else "SER-A",
        ):
            got = CH341Async._find_device(0x1A86, 0x5512, serial_number="SER-B")
    assert got is d2


def test_find_device_ambiguous_without_filter_raises():
    d1 = _fake_dev(1, 5)
    d2 = _fake_dev(1, 8)
    with patch("openhop_core.hardware.ch341.ch341_async.usb.core.find", return_value=[d1, d2]):
        with patch.object(CH341Async, "_device_serial", return_value=None):
            with pytest.raises(CH341Error, match="Multiple CH341 devices"):
                CH341Async._find_device(0x1A86, 0x5512)


def test_find_device_single_unfiltered_ok():
    d1 = _fake_dev(1, 5)
    with patch("openhop_core.hardware.ch341.ch341_async.usb.core.find", return_value=[d1]):
        with patch.object(CH341Async, "_device_serial", return_value=None):
            got = CH341Async._find_device(0x1A86, 0x5512)
    assert got is d1


def test_get_instance_reuses_same_bus_address():
    d1 = _fake_dev(1, 5, "AAA")

    def fake_open(self):
        self.dev = d1
        self.bus = 1
        self.address = 5
        self.serial_number = "AAA"

    with patch.object(CH341Async, "_open_device", fake_open):
        a = CH341Async.get_instance(bus=1, address=5)
        b = CH341Async.get_instance(bus=1, address=5)
    assert a is b


def test_get_instance_two_locations_are_distinct():
    d1 = _fake_dev(1, 5)
    d2 = _fake_dev(1, 8)

    def fake_open(self):
        self.dev = d1 if self.address == 5 else d2
        self.bus = 1
        self.serial_number = None

    with patch.object(CH341Async, "_open_device", fake_open):
        a = CH341Async.get_instance(bus=1, address=5)
        b = CH341Async.get_instance(bus=1, address=8)
    assert a is not b
    assert a.address == 5
    assert b.address == 8


def test_spi_transfer_reverses_every_byte_value_both_ways():
    """The CH341 clocks SPI LSB first: each byte goes out and comes back bit-reversed."""
    sent = []

    class _Loopback:
        def write(self, data, timeout=None):
            sent.append(bytes(data))
            return len(data)

        def read(self, length, timeout=None):
            return sent[-1][1 : 1 + length]  # MISO tied to MOSI

    ch = CH341Async.__new__(CH341Async)
    ch.dev, ch._ep_out, ch._ep_in = object(), _Loopback(), _Loopback()
    every_byte = bytes(range(256))

    assert ch._spi_transfer_impl_core(every_byte) == every_byte
    on_the_wire = b"".join(packet[1:] for packet in sent)
    assert on_the_wire == bytes(CH341Async.reverse_byte(b) for b in every_byte)
    assert {packet[0] for packet in sent} == {CH341Async.CMD_SPI_STREAM}
    assert max(map(len, sent)) == CH341Async.CH341_PACKET_LENGTH


def test_list_devices_returns_locations():
    d1 = _fake_dev(1, 5)
    d2 = _fake_dev(2, 9)
    with patch("openhop_core.hardware.ch341.ch341_async.usb.core.find", return_value=[d1, d2]):
        with patch.object(
            CH341Async, "_device_serial", side_effect=lambda d: "A" if d is d1 else "B"
        ):
            listed = CH341Async.list_devices()
    assert listed == [
        {"vid": 0x1A86, "pid": 0x5512, "bus": 1, "address": 5, "serial_number": "A"},
        {"vid": 0x1A86, "pid": 0x5512, "bus": 2, "address": 9, "serial_number": "B"},
    ]


@pytest.mark.parametrize("initially_high", [False, True])
def test_irq_delivers_packet_when_low_between_header_and_rx_done_is_missed(initially_high):
    """A latched RX_DONE must be serviced even when USB never samples IRQ LOW."""
    from openhop_core.hardware.ch341.ch341_gpio_manager import CH341GPIOManager

    chip = SimpleNamespace(flags=0x10 if initially_high else 0, reads=0)
    delivered = []

    def read_pin(_pin):
        chip.reads += 1
        if chip.reads > 5:
            pin._stop_polling = True
            return False
        return bool(chip.flags)

    def service_irq():
        flags = chip.flags
        chip.flags &= ~flags
        if flags & 0x10:
            # The radio completes the packet before the next USB GPIO sample:
            # IRQ briefly went LOW, but every sampled value is still HIGH.
            chip.flags |= 0x02
        if flags & 0x02:
            delivered.append(b"received packet")

    chip.gpio_get = read_pin
    chip.gpio_set_direction = lambda _pin, _output: None
    manager = CH341GPIOManager(ch341_device=chip)
    pin = manager.setup_interrupt_pin(6, callback=service_irq)
    if not initially_high:
        chip.flags = 0x10

    with patch("openhop_core.hardware.ch341.ch341_gpio_manager.time.sleep"):
        pin._poll_for_interrupt()

    assert delivered == [b"received packet"]
    assert chip.flags == 0


@pytest.mark.parametrize("operation", ["write", "read"])
@pytest.mark.parametrize("fail_second_chunk", [False, True])
def test_sdk_manual_cs_spans_ch341_chunks_and_releases_after_usb_failure(
    operation, fail_second_chunk
):
    from openhop_core.hardware.ch341.ch341_async import CH341SPIError
    from openhop_core.hardware.ch341.ch341_gpio_manager import CH341GPIOManager
    from openhop_core.hardware.lora.LoRaRF.SX126x import SX126x
    from openhop_core.hardware.transports.ch341_spi_transport import CH341SPITransport
    from openhop_core.hardware.transports.spi_transport import SPITransportError

    # Use the real bridge/pin/transport implementations; replace only USB I/O.
    bridge = object.__new__(CH341Async)
    bridge._operation_lock = threading.Lock()
    bridge._transfer_lock = threading.Lock()
    bridge.gpio_state = bridge.gpio_dir = 0x3F
    events = []
    chunk_reads = 0

    def usb_write(packet, *, timeout_ms):
        if packet[0] == 0xA8:
            assert manager.is_spi_active()
            assert not bridge.gpio_state & 1
            events.append(("chunk", len(packet) - 1))
        elif packet[0] == 0xAB:
            events.append(("cs", bool(bridge.gpio_state & 1)))
        else:
            pytest.fail("Unexpected USB command")

    def usb_read(length, *, timeout_ms):
        nonlocal chunk_reads
        chunk_reads += 1
        assert manager.is_spi_active()
        assert not bridge.gpio_state & 1
        if fail_second_chunk and chunk_reads == 2:
            raise CH341SPIError("simulated second-chunk read failure")
        return bytes([0x80] * length)

    bridge._bulk_write_all = usb_write
    bridge._bulk_read_exact = usb_read
    manager = CH341GPIOManager(ch341_device=bridge)
    assert manager.setup_output_pin(0, initial_value=True)
    events.clear()  # Exclude one-time direction/idle setup from the transaction.

    transport = CH341SPITransport(auto_setup_gpio=False, set_as_global_gpio=False)
    transport._ch341 = bridge
    transport._is_open = True
    chip = SX126x()
    chip._busy = -1
    chip._cs_define = 0
    chip.set_gpio_manager(manager)
    chip.set_spi_transport(transport)

    def invoke():
        if operation == "write":
            return chip._writeBytes(0x0E, tuple(range(70)), 70)
        return chip._readBytes(0x1E, 68, address=(0, 0), nAddress=2)

    if fail_second_chunk:
        with pytest.raises(SPITransportError, match="simulated second-chunk read failure"):
            invoke()
        assert events == [("cs", False), ("chunk", 31), ("chunk", 31), ("cs", True)]
    else:
        assert invoke() == (None if operation == "write" else (1,) * 68)
        assert events == [("cs", False), ("chunk", 31), ("chunk", 31), ("chunk", 9), ("cs", True)]

    # Both the software SPI-active guard and bridge GPIO shadow must become idle.
    assert manager._pins[0].read_cached() is True
    assert not manager.is_spi_active()
    assert bridge.gpio_state & 1
    assert not bridge._operation_lock.locked()
    assert not bridge._transfer_lock.locked()
