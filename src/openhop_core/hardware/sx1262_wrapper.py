"""
SX1262 LoRa Radio Driver for Raspberry Pi
Implements the LoRaRadio interface using the SX126x library
"""

import asyncio
import concurrent.futures
import logging
import math
import random
import time
import weakref
from typing import Optional, Union

from ..protocol.packet_utils import (
    calculate_lora_airtime_ms,
    coding_rate_denominator,
    lora_ldro_enabled,
)
from .base import LoRaRadio
from .gpio_manager import GPIOPinManager
from .lora.LoRaRF.SX126x import SX126x, set_gpio_manager

logger = logging.getLogger("SX1262_wrapper")
TRACE_LEVEL = 5
logging.addLevelName(TRACE_LEVEL, "TRACE")
setattr(logging, "TRACE", TRACE_LEVEL)


def _logger_trace(self, message, *args, **kwargs):
    if self.isEnabledFor(TRACE_LEVEL):
        self._log(TRACE_LEVEL, message, args, **kwargs)


if not hasattr(logging.Logger, "trace"):
    logging.Logger.trace = _logger_trace


def _trace(message: str) -> None:
    logger.trace(message)


class SX1262Radio(LoRaRadio):
    """SX1262 LoRa Radio implementation for Raspberry Pi.

    Multiple instances may coexist in one process; each owns its GPIO manager
    (or shares an externally provided one) and its own ``SX126x`` handle.
    ``cleanup()`` releases only this instance's resources.
    """

    # Registry used for diagnostics and get_instance() compat helper only.
    _active_instances: set = set()
    # Last registered instance; kept for get_instance() callers.
    _active_instance = None

    # SX1262 PA hard limit in dBm; set_tx_power clamps any higher request down
    # to this value (via SX126x.setTxPower) before writing it to the chip.
    max_tx_power_dbm = 22

    # Common timing constants to avoid magic numbers
    RADIO_TIMING_DELAY = 0.01  # 10ms delay for standard radio operations
    CAD_BURST_TIMEOUT_S = 1.0  # per CAD inside measure_rssi_dwell; perform_cad's default
    FRONTEND_SETTLE_DELAY_S = 0.100

    # Undocumented SX1262 registers that stop the AGC lockup after a strong
    # nearby signal; the driver patches one of them, or neither.
    # 0x08B5: set bit 0, preserving all other bits (MeshCore's default).
    REG_RX_SENSITIVITY = 0x08B5
    # 0x08A3: keep only bit 0, as ST's LoRa driver does for the STM32WL (same radio).
    REG_AGC_CFG = 0x08A3
    AGC_CFG_MASK = 0x01
    # Received LoRa header info; bit 4 is set when the explicit header said the
    # payload carries a CRC (RadioLib RADIOLIB_SX126X_REG_FREQ_ERROR_RX_CRC).
    REG_RX_HEADER_CRC = 0x076B
    RX_HEADER_CRC_ON = 0x10
    REG_RX_SENSITIVITY_BIT0 = 0x01

    def __init__(
        self,
        bus_id: int = 0,
        cs_id: int = 0,
        cs_pin: int = -1,
        gpio_chip: int = 0,
        use_gpiod_backend: bool = False,
        reset_pin: int = 18,
        busy_pin: int = 20,
        irq_pin: int = 16,
        txen_pin: int = 6,
        rxen_pin: int = -1,
        txled_pin: int = -1,
        rxled_pin: int = -1,
        en_pin: int = -1,
        en_pins: Optional[list[int]] = None,
        frequency: int = 868000000,
        tx_power: int = 22,
        spreading_factor: int = 7,
        bandwidth: int = 125000,
        coding_rate: int = 5,
        preamble_length: int = 12,
        sync_word: int = 0x3444,
        is_waveshare: bool = False,
        use_dio3_tcxo: bool = False,
        dio3_tcxo_voltage: float = 1.8,
        use_dio2_rf: bool = False,
        lbt_max_wait_seconds: float = 4.0,
        lbt_retry_interval_ms: int = 200,
        radio_timing_delay: float = RADIO_TIMING_DELAY,
        lbt_enabled: bool = True,
        spi_transport=None,
        gpio_manager=None,
        register_patch: Optional[int] = REG_RX_SENSITIVITY,
    ):
        """
        Initialize SX1262 radio

        Args:
            bus_id: SPI bus ID (default: 0)
            cs_id: SPI chip select ID (default: 0)
            cs_pin: Manual CS GPIO pin (-1 = use hardware CS, e.g. 21 for Waveshare HAT)
            gpio_chip: GPIO chip select ID (default: 0)
            use_gpiod_backend: Use alternative backend for GPIO support (default: False)
            reset_pin: GPIO pin for reset (default: 18)
            busy_pin: GPIO pin for busy signal (default: 20)
            irq_pin: GPIO pin for interrupt (default: 16)
            txen_pin: GPIO pin for TX enable (default: 6)
            rxen_pin: GPIO pin for RX enable (default: -1 if not used)
            txled_pin: GPIO pin for TX LED (default: -1 if not used)
            rxled_pin: GPIO pin for RX LED (default: -1 if not used)
            en_pin: GPIO pin for powering up the radio goes high on init
            en_pins: GPIO pins for powering up the radio that go high on init
            frequency: Operating frequency in Hz (default: 868MHz)
            tx_power: TX power in dBm (default: 22)
            spreading_factor: LoRa spreading factor (default: 7)
            bandwidth: Bandwidth in Hz (default: 125kHz)
            coding_rate: Coding rate (default: 5 for 4/5)
            preamble_length: Preamble length (default: 12)
            sync_word: Sync word (default: 0x3444 for public network)
            is_waveshare: Use alternate initialization needed for Waveshare HAT
            use_dio3_tcxo: Enable DIO3 TCXO control (default: False)
            dio3_tcxo_voltage: TCXO reference voltage in volts (default: 1.8)
            use_dio2_rf: Enable DIO2 as RF switch control (default: False)
            radio_timing_delay: Delay used for radio state transitions (default: 10ms)
            spi_transport: Optional per-instance SPI transport (e.g. CH341SPITransport)
            gpio_manager: Optional per-instance GPIO manager (e.g. CH341GPIOManager)
            register_patch: Register patched against the RX AGC lockup: 0x08B5
                (default), 0x08A3, or None to leave both at the chip's defaults
        """
        if register_patch is not None and (
            type(register_patch) is not int
            or register_patch not in (self.REG_RX_SENSITIVITY, self.REG_AGC_CFG)
        ):
            raise ValueError(
                f"Unsupported SX1262 register_patch {register_patch!r}: "
                "use 0x08B5, 0x08A3 or None"
            )
        self.register_patch = register_patch
        self._owns_gpio_manager = False
        self._spi_transport = spi_transport
        self._external_gpio_manager = gpio_manager

        self.en_pins = self._normalize_en_pins(en_pin=en_pin, en_pins=en_pins)

        self.bus_id = bus_id
        self.cs_id = cs_id
        self.cs_pin = cs_pin
        self.gpio_chip = gpio_chip
        self.use_gpiod_backend = use_gpiod_backend
        self.reset_pin = reset_pin
        self.busy_pin = busy_pin
        self.irq_pin_number = irq_pin  # Store pin number
        self.txen_pin = txen_pin
        self.rxen_pin = rxen_pin
        self.txled_pin = txled_pin
        self.rxled_pin = rxled_pin
        self.en_pin = self.en_pins[0] if self.en_pins else -1
        self._RADIO_TIMING_DELAY = radio_timing_delay

        # Radio configuration
        self.frequency = frequency
        self.tx_power = tx_power
        self.spreading_factor = spreading_factor
        self.bandwidth = bandwidth
        self.coding_rate = coding_rate
        self.preamble_length = preamble_length
        self.sync_word = sync_word
        self.is_waveshare = is_waveshare
        self.use_dio3_tcxo = use_dio3_tcxo
        self.dio3_tcxo_voltage = dio3_tcxo_voltage
        self.use_dio2_rf = use_dio2_rf

        # State variables
        self.lora: Optional[SX126x] = None
        self.last_rssi: int = -99
        self.last_snr: float = 0.0
        self.last_signal_rssi: int = -99
        self._initialized = False
        self._rx_lock = asyncio.Lock()
        self._tx_lock = asyncio.Lock()
        # A reconfigure scheduled to run once the in-flight TX ends.
        self._pending_configure: Optional[asyncio.Task] = None
        # Set from writeBuffer until TX completes.
        self._tx_buffer_busy = False

        # GPIO management: prefer an explicitly provided manager (multi-CH341),
        # else a process-default external adapter manager, else a private
        # GPIOPinManager so cleanup cannot clobber peers.
        from .lora.LoRaRF.SX126x import _gpio_manager as existing_gpio_manager

        if self._external_gpio_manager is not None:
            self._gpio_manager = self._external_gpio_manager
            self._owns_gpio_manager = False
            logger.info(
                "Using caller-provided GPIO manager (%s)",
                type(self._gpio_manager).__name__,
            )
        else:
            external = existing_gpio_manager
            external_name = type(external).__name__ if external is not None else ""
            use_external = external is not None and (
                "CH341" in external_name or external_name not in ("GPIOPinManager",)
            )

            if use_external:
                self._gpio_manager = external
                self._owns_gpio_manager = False
                logger.info("Using externally configured GPIO manager (%s)", external_name)
            else:
                backend = "gpiod" if self.use_gpiod_backend else "auto"
                self._gpio_manager = GPIOPinManager(
                    backend=backend, gpio_chip=f"/dev/gpiochip{self.gpio_chip}"
                )
                self._owns_gpio_manager = True
                # Only set the module default when unset; never overwrite a peer radio's manager.
                if existing_gpio_manager is None:
                    set_gpio_manager(self._gpio_manager)
        self._interrupt_setup = False
        self._txen_pin_setup = False
        self._txled_pin_setup = False
        self._rxled_pin_setup = False
        self._en_pins_setup = False

        self._tx_done_event = asyncio.Event()
        self._rx_done_event = asyncio.Event()
        self._lbt_rx_waiter: Optional[asyncio.Future] = None
        self._cad_event = asyncio.Event()
        self._pending_rx_irq_status = 0

        # Store last IRQ status for background task
        self._last_irq_status = 0

        # Track event loop for thread-safe interrupt handling
        self._event_loop = None
        self._irq_recheck_loop = None
        self._shutting_down = False

        # Store CAD results from interrupt handler
        self._last_cad_detected = False

        # Listen-Before-Talk budget, bounded in TIME rather than attempts, so
        # an occupation longer than the budget cannot leave two neighbours
        # forcing their TX in lockstep. Defaults match MeshCore (4 s cap,
        # 200 ms retry); the jitter keeps two nodes' checks decorrelated.
        self.lbt_max_wait_seconds = max(0.5, float(lbt_max_wait_seconds))
        self.lbt_retry_interval_ms = max(20, int(lbt_retry_interval_ms))
        # Off skips the channel check entirely (MeshCore getCADEnabled() false),
        # as usb_radio / tcp_radio / kiss_modem_wrapper already allow.
        self.lbt_enabled = bool(lbt_enabled)

        # Reception-in-progress markers (parity with MeshCore
        # CustomSX1262::isReceiving()). The interrupt handler clears the
        # chip-side PREAMBLE/SYNC/HEADER flags, so these timestamps are the
        # only place "a reception has started" survives. Terminal RX IRQs
        # clear them; is_receiving_packet() expires them after a worst-case
        # airtime so a lost terminal IRQ cannot wedge TX.
        self._rx_activity_at: float = 0.0
        self._rx_header_at: float = 0.0
        self._last_cad_irq_status = 0

        # Custom CAD thresholds (None means use defaults)
        self._custom_cad_peak = None
        self._custom_cad_min = None
        self._custom_cad_symbol_num = None

        # Noise floor sampling
        self._noise_floor = -120.0
        self._num_floor_samples = 0
        self._floor_sample_sum = 0.0
        self._noise_floor_samples: list[float] = []
        self._last_packet_activity = 0.0
        self._is_receiving_packet = False
        self._last_sample_check = 0.0
        self.NUM_NOISE_FLOOR_SAMPLES = 20
        self.NOISE_FLOOR_UPDATE_INTERVAL = 5.0

        # Radio metrics
        self.crc_error_count = 0

        logger.info(
            f"SX1262Radio configured: freq={frequency / 1e6:.1f}MHz, "
            f"power={tx_power}dBm, sf={spreading_factor}, "
            f"bw={bandwidth / 1000:.1f}kHz, pre={preamble_length}"
        )
        # Track live instances for diagnostics only (not exclusive ownership).
        SX1262Radio._active_instances.add(self)
        SX1262Radio._active_instance = self

        # RX callback for received packets
        self.rx_callback = None

    @staticmethod
    def _normalize_en_pins(en_pin: int = -1, en_pins: Optional[list[int]] = None) -> list[int]:
        normalized_pins = []

        if en_pins:
            normalized_pins.extend(en_pins)
        elif en_pin != -1:
            normalized_pins.append(en_pin)

        deduped_pins = []
        for pin in normalized_pins:
            if pin == -1 or pin in deduped_pins:
                continue
            deduped_pins.append(pin)

        return deduped_pins

    def _get_rx_irq_mask(self) -> int:
        """Get the standard RX interrupt mask"""
        return (
            self.lora.IRQ_RX_DONE
            | self.lora.IRQ_CRC_ERR
            | self.lora.IRQ_TIMEOUT
            | self.lora.IRQ_PREAMBLE_DETECTED
            | self.lora.IRQ_SYNC_WORD_VALID
            | self.lora.IRQ_HEADER_VALID
            | self.lora.IRQ_HEADER_ERR
        )

    def _get_tx_irq_mask(self) -> int:
        """Get the standard TX interrupt mask"""
        return self.lora.IRQ_TX_DONE | self.lora.IRQ_TIMEOUT

    def _irq_trampoline(self):
        """Lightweight trampoline called by GPIO thread - schedules real handler on event loop."""
        if self._shutting_down:
            return

        loop = self._event_loop
        if loop is None:
            return

        begin_dispatch = getattr(getattr(self, "irq_pin", None), "begin_irq_dispatch", None)
        on_complete = None
        if callable(begin_dispatch):
            on_complete = begin_dispatch(loop)
            if on_complete is None:
                return

        try:
            if on_complete is not None:
                loop.call_soon_threadsafe(self._dispatch_interrupt, loop, on_complete)
            else:
                loop.call_soon_threadsafe(self._handle_interrupt)
        except RuntimeError as e:
            if on_complete is not None:
                on_complete()
            if "Event loop is closed" in str(e):
                self._event_loop = None
                return
            logger.error(f"IRQ trampoline runtime error: {e}", exc_info=True)
        except Exception as e:
            if on_complete is not None:
                on_complete()
            logger.error(f"IRQ trampoline error: {e}", exc_info=True)

    def _dispatch_interrupt(self, loop, on_complete):
        """Service an IRQ and notify its backend when dispatch has finished."""
        try:
            if self._event_loop is loop:
                self._handle_interrupt()
        finally:
            on_complete()

    def _recheck_interrupt(self, loop, retry_on_error):
        """Service an asserted native DIO once, yielding between IRQ snapshots."""
        if self._irq_recheck_loop is not loop:
            return
        self._irq_recheck_loop = None
        if self._event_loop is loop:
            self._handle_interrupt(retry_on_error=retry_on_error)

    def _queue_irq_recheck(self, retry_on_error=True):
        """Coalesce native DIO checks; polling backends already repeat HIGH."""
        loop = self._event_loop
        if (
            not self._shutting_down
            and getattr(self._gpio_manager, "_backend", None) == "periphery"
            and loop is not None
            and not loop.is_closed()
            and self._irq_recheck_loop is not loop
        ):
            dio_level = self._gpio_manager.read_pin(self.irq_pin_number)
            if dio_level:
                loop.call_soon(self._recheck_interrupt, loop, retry_on_error)
                self._irq_recheck_loop = loop
            logger.log(
                TRACE_LEVEL,
                "[IRQ] DIO post-clear pin=%d level=%s recheck=%s",
                self.irq_pin_number,
                dio_level,
                bool(dio_level),
            )

    def _safe_radio_operation(
        self, operation_name: str, operation_func, success_msg: str = None
    ) -> bool:
        """Helper method for safe radio operations with consistent error handling (DRY)"""
        if not self._initialized or self.lora is None:
            return False

        try:
            operation_func()
            if success_msg:
                logger.debug(success_msg)
            return True
        except Exception as e:
            logger.error(f"Failed to {operation_name}: {e}")
            return False

    def _basic_radio_setup(self, use_busy_check: bool = False) -> bool:
        """Common radio setup: reset, standby, and LoRa packet type"""
        self.lora.reset()
        time.sleep(self._RADIO_TIMING_DELAY)  # Give hardware time to complete reset
        self.lora.setStandby(self.lora.STANDBY_RC)
        time.sleep(self._RADIO_TIMING_DELAY)  # Give hardware time to enter standby mode

        # Check if standby mode was set correctly (different methods for different boards)
        if use_busy_check:
            if self.lora.busyCheck():
                logger.error("Something wrong, can't set to standby mode")
                return False
        else:
            if self.lora.getMode() != self.lora.STATUS_MODE_STDBY_RC:
                logger.error("Something wrong, can't set to standby mode")
                return False

        self.lora.setPacketType(self.lora.LORA_MODEM)
        return True

    def _apply_rx_sensitivity_fix(self) -> None:
        """Apply the selected SX1262 RX register patch (0x08B5, 0x08A3 or none).

        The registers survive standby, TX and RX, but reset and sleep restore
        their defaults, so this must run again after either.
        """
        register = self.register_patch
        if register is None:
            logger.info("SX1262 RX register patch disabled")
            return

        reg_value = self.lora.readRegister(register, 1)
        if not reg_value:
            logger.warning("Failed to read RX patch register 0x%04X", register)
            return

        current_value = int(reg_value[0])
        if register == self.REG_AGC_CFG:
            updated_value = current_value & self.AGC_CFG_MASK
        else:
            updated_value = current_value | self.REG_RX_SENSITIVITY_BIT0
        self.lora.writeRegister(register, (updated_value,), 1)
        logger.info(
            "Applied SX1262 RX register patch at 0x%04X: 0x%02X -> 0x%02X",
            register,
            current_value,
            updated_value,
        )

    def _handle_interrupt(self, retry_on_error=True):
        """instance method interrupt handler"""

        irqStat = None
        try:
            if self._shutting_down:
                return
            if not self._initialized or not self.lora:
                logger.warning("Interrupt called but radio not initialized")
                return

            trace_irq = logger.isEnabledFor(TRACE_LEVEL)
            irq_read_started = time.monotonic() if trace_irq else 0.0
            irqStat = self.lora.getIrqStatus()
            irq_read_finished = time.monotonic() if trace_irq else 0.0
            if irqStat == 0xFFFF:
                raise RuntimeError("Invalid IRQ status 0xFFFF")
            # Snapshot before this IRQ's own bits are latched below, or a single
            # read carrying both a terminal and a marker flags itself.
            unread = self._pending_rx_irq_status & self.lora.IRQ_RX_DONE

            # Preserve RX terminal IRQs before clearing hardware status. A
            # timeout belongs to RX only before the TX buffer is committed.
            rx_terminal_irq_mask = (
                self.lora.IRQ_RX_DONE | self.lora.IRQ_CRC_ERR | self.lora.IRQ_HEADER_ERR
            )
            if not self._tx_buffer_busy:
                rx_terminal_irq_mask |= self.lora.IRQ_TIMEOUT
            if irqStat & rx_terminal_irq_mask:
                if unread:
                    logger.warning(
                        f"[RX] Packet lost: unread RX_DONE overwritten by " f"IRQ 0x{irqStat:04X}"
                    )
                self._pending_rx_irq_status |= irqStat & rx_terminal_irq_mask

            if irqStat != 0:
                # A different IRQ can arrive after the snapshot while RX continues.
                self.lora.clearIrqStatus(irqStat)
                self._last_irq_status = irqStat
            if irqStat & self.lora.IRQ_TX_DONE:
                _trace("[TX] TX_DONE interrupt (0x{:04X})".format(self.lora.IRQ_TX_DONE))
                self._tx_done_event.set()

            if irqStat & (self.lora.IRQ_CAD_DETECTED | self.lora.IRQ_CAD_DONE):
                cad_detected = bool(irqStat & self.lora.IRQ_CAD_DETECTED)
                if cad_detected:
                    _trace(f"[CAD] Channel activity detected (0x{irqStat:04X})")
                else:
                    _trace(f"[CAD] Channel clear detected (0x{irqStat:04X})")

                self._last_cad_detected = cad_detected
                self._last_cad_irq_status = irqStat
                if hasattr(self, "_cad_event"):
                    self._cad_event.set()

            rx_interrupts = self._get_rx_irq_mask()
            if irqStat & rx_interrupts:
                # Define terminal interrupts (packet complete or failed - need action)
                terminal_interrupts = (
                    self.lora.IRQ_RX_DONE
                    | self.lora.IRQ_CRC_ERR
                    | self.lora.IRQ_TIMEOUT
                    | self.lora.IRQ_HEADER_ERR
                )

                # Latch reception-progress markers before the chip-side flags
                # are cleared: the TX path reads them (is_receiving_packet)
                # rather than dropping to standby for a CAD scan, which would
                # abort the very reception it is checking for.
                reception_markers = (
                    self.lora.IRQ_PREAMBLE_DETECTED
                    | self.lora.IRQ_SYNC_WORD_VALID
                    | self.lora.IRQ_HEADER_VALID
                )
                if irqStat & reception_markers:
                    if unread:
                        logger.warning(
                            f"[RX] Unread packet at risk: reception started "
                            f"(IRQ 0x{irqStat:04X})"
                        )
                    now_mono = time.monotonic()
                    if irqStat & self.lora.IRQ_HEADER_VALID:
                        # Header valid restarts the clock onto the longer bound.
                        if self._rx_header_at <= 0:
                            self._rx_activity_at = now_mono
                        self._rx_header_at = now_mono
                    elif self._rx_activity_at <= 0:
                        self._rx_activity_at = now_mono
                if irqStat & terminal_interrupts:
                    self._rx_activity_at = 0.0
                    self._rx_header_at = 0.0
                    waiter = self._lbt_rx_waiter
                    if not self._tx_buffer_busy and waiter is not None and not waiter.done():
                        waiter.set_result(None)

                # Log all interrupt types for debugging
                if irqStat & self.lora.IRQ_RX_DONE:
                    _trace("[RX] RX_DONE interrupt (0x{:04X})".format(self.lora.IRQ_RX_DONE))
                if irqStat & self.lora.IRQ_CRC_ERR:
                    logger.debug("[RX] CRC_ERR interrupt (0x{:04X})".format(self.lora.IRQ_CRC_ERR))
                if irqStat & self.lora.IRQ_TIMEOUT:
                    logger.debug("[RX] TIMEOUT interrupt (0x{:04X})".format(self.lora.IRQ_TIMEOUT))
                if irqStat & self.lora.IRQ_HEADER_ERR:
                    logger.debug(
                        "[RX] HEADER_ERR interrupt (0x{:04X})".format(self.lora.IRQ_HEADER_ERR)
                    )
                if irqStat & self.lora.IRQ_PREAMBLE_DETECTED:
                    logger.debug(
                        "[RX] PREAMBLE_DETECTED interrupt (0x{:04X})".format(
                            self.lora.IRQ_PREAMBLE_DETECTED
                        )
                    )
                if irqStat & self.lora.IRQ_SYNC_WORD_VALID:
                    logger.debug(
                        "[RX] SYNC_WORD_VALID interrupt (0x{:04X})".format(
                            self.lora.IRQ_SYNC_WORD_VALID
                        )
                    )
                if irqStat & self.lora.IRQ_HEADER_VALID:
                    logger.debug(
                        "[RX] HEADER_VALID interrupt (0x{:04X})".format(self.lora.IRQ_HEADER_VALID)
                    )

                # Only wake the background task for TERMINAL interrupts
                # Intermediate interrupts (preamble, sync, header valid) are just progress updates
                if irqStat & terminal_interrupts:
                    if not self._tx_buffer_busy:
                        self._rx_done_event.set()
                        _trace(f"[RX] Terminal interrupt 0x{irqStat:04X} - waking background task")
                    else:
                        logger.debug(
                            f"[RX] Ignoring terminal interrupt 0x{irqStat:04X} during TX operation"
                        )
                else:
                    # Non-terminal interrupt - just log it, don't wake background task
                    logger.debug(f"[RX] Progress interrupt 0x{irqStat:04X} - packet still incoming")

            if trace_irq:
                logger.log(
                    TRACE_LEVEL,
                    "[IRQ] snapshot raw=0x%04X mono=%.6f read_ms=%.3f "
                    "tx_lock=%s tx_buffer_busy=%s pending_rx=0x%04X "
                    "rx_at=%.6f header_at=%.6f",
                    irqStat,
                    irq_read_finished,
                    (irq_read_finished - irq_read_started) * 1000,
                    self._tx_lock.locked(),
                    self._tx_buffer_busy,
                    self._pending_rx_irq_status,
                    self._rx_activity_at,
                    self._rx_header_at,
                )
                if irqStat == 0 and getattr(self._gpio_manager, "_backend", None) == "periphery":
                    # Observe an asserted line paired with a zero SPI snapshot,
                    # without changing the existing retry/queue behaviour.
                    logger.log(
                        TRACE_LEVEL,
                        "[IRQ] zero snapshot DIO pin=%d level=%s",
                        self.irq_pin_number,
                        self._gpio_manager.read_pin(self.irq_pin_number),
                    )

            # Native rising-edge delivery needs another check if a newly raised
            # flag kept DIO high during acknowledgement (Semtech RadioIrqProcess).
            # Polling backends already repeat asserted levels. Queue at most one
            # native check, with one snapshot per turn so RX/TX tasks can progress.
            if irqStat:
                self._queue_irq_recheck()

        except Exception as e:
            logger.error(f"IRQ handler error: {e}")
            # A failed read cannot confirm TX_DONE; completion polling may still recover.
            if not self._tx_buffer_busy and self._pending_rx_irq_status:
                self._rx_done_event.set()
            # One fresh read can recover a transient fault without a new edge.
            # Do not retry a failed acknowledgement or sustain a fault loop.
            if retry_on_error and irqStat in (None, 0xFFFF):
                self._queue_irq_recheck(retry_on_error=False)

    def _last_rx_had_crc(self) -> bool:
        """Whether the last received explicit header declared a payload CRC.

        MeshCore 1.19 drops a packet whose header says "no CRC": its payload
        was never checked, so RX_DONE without CRC_ERR proves nothing. Firmware
        assumes a CRC when the header cannot be inspected; a failed register
        read is treated the same way, so a bus hiccup never drops a packet.
        Called under ``_rx_lock`` while the completed RX is being claimed,
        before the radio can start another reception.
        """
        try:
            value = self.lora.readRegister(self.REG_RX_HEADER_CRC, 1)
            return bool(value[0] & self.RX_HEADER_CRC_ON)
        except Exception as exc:
            logger.debug(f"[RX] Could not read the header CRC flag: {exc}")
            return True

    async def _drain_pending_rx_irq_before_buffer_reuse(self) -> None:
        """Drain latched RX terminal state before CAD/TX buffer reuse."""
        if not self._pending_rx_irq_status:
            return

        callback_packet_data = None
        async with self._rx_lock:
            pending_irq = self._pending_rx_irq_status
            if not pending_irq:
                return

            try:
                if pending_irq & self.lora.IRQ_CRC_ERR:
                    self.crc_error_count += 1
                elif pending_irq & self.lora.IRQ_RX_DONE and not self._last_rx_had_crc():
                    self.crc_error_count += 1
                    logger.debug("[RX] Drained a packet whose header says no CRC; dropped")
                elif pending_irq & self.lora.IRQ_RX_DONE:
                    payloadLengthRx, rxStartBufferPointer = self.lora.getRxBufferStatus()
                    if payloadLengthRx > 0:
                        packet_rssi_dbm, snr_db, signal_rssi_dbm = self.lora.getSignalMetrics()
                        self.last_rssi = int(packet_rssi_dbm)
                        self.last_snr = snr_db
                        self.last_signal_rssi = int(signal_rssi_dbm)
                        buffer = self.lora.readBuffer(rxStartBufferPointer, payloadLengthRx)
                        callback_packet_data = bytes(buffer)
                        _trace(
                            f"[RX] Drained pending RX packet before TX/CAD: "
                            f"{callback_packet_data.hex()[:32]}... "
                            f"({len(callback_packet_data)} bytes)"
                        )

                if pending_irq & self.lora.IRQ_HEADER_ERR:
                    logger.debug("[RX] Drained pending HEADER_ERR before TX/CAD")
            finally:
                # Clear only after the latched IRQ state has been consumed. The
                # RX task may already have been woken for this same event: take
                # the terminal bits out of its fallback status and clear the
                # wake-up too, so the event is counted and delivered once.
                self._pending_rx_irq_status = 0
                self._last_irq_status &= ~(
                    self.lora.IRQ_RX_DONE
                    | self.lora.IRQ_CRC_ERR
                    | self.lora.IRQ_HEADER_ERR
                    | self.lora.IRQ_TIMEOUT
                )
                self._rx_done_event.clear()

        if callback_packet_data is not None:
            if self.rx_callback:
                try:
                    self.rx_callback(callback_packet_data)
                except Exception as cb_exc:
                    logger.error(f"RX callback error: {cb_exc}")
            else:
                logger.warning("[RX] No RX callback registered!")

    def set_rx_callback(self, callback):
        """Set a callback to be called with each received packet (bytes)."""
        self.rx_callback = callback

        # If we have interrupts but no background task yet, start it now
        if (
            self._interrupt_setup
            and self._initialized
            and (
                not hasattr(self, "_rx_irq_task")
                or self._rx_irq_task is None
                or self._rx_irq_task.done()
            )
        ):
            try:
                loop = asyncio.get_running_loop()
                # Capture event loop for thread-safe interrupt handling
                self._event_loop = loop
                self._rx_irq_task = loop.create_task(self._rx_irq_background_task())
            except RuntimeError:
                logger.debug("No event loop available for RX task startup")
            except Exception as e:
                logger.warning(f"Failed to start delayed RX IRQ background handler: {e}")

    async def _rx_irq_background_task(self):
        """Background task: waits for RX_DONE IRQ and processes received packets automatically."""
        logger.debug("[RX] Starting RX IRQ background task")
        rx_check_count = 0

        while self._initialized:
            try:
                if self._interrupt_setup:
                    # Wait for RX_DONE event
                    try:
                        await asyncio.wait_for(
                            self._rx_done_event.wait(), timeout=self.RADIO_TIMING_DELAY
                        )
                        self._rx_done_event.clear()
                        _trace("[RX] RX_DONE event triggered!")

                        # Mark that we're processing a packet (prevents noise floor sampling)
                        self._is_receiving_packet = True
                        self._last_packet_activity = time.time()

                        callback_packet_data = None
                        try:
                            async with self._rx_lock:
                                # Claim the latched RX terminal bits under the RX
                                # lock: _last_irq_status may already have been overwritten
                                # by a later PREAMBLE_DETECTED/HEADER_VALID, and claiming
                                # here stops the pre-TX/CAD drain consuming the same event.
                                claimed_rx_irq = self._pending_rx_irq_status & (
                                    self.lora.IRQ_RX_DONE
                                    | self.lora.IRQ_CRC_ERR
                                    | self.lora.IRQ_HEADER_ERR
                                    | self.lora.IRQ_TIMEOUT
                                )
                                self._pending_rx_irq_status &= ~claimed_rx_irq
                                irqStat = claimed_rx_irq or self._last_irq_status

                                # A waiter may already have completed when the pre-TX
                                # drain clears its event. Do not re-arm RX for that
                                # stale wake: a following packet may now be in flight.
                                if not irqStat & (
                                    self.lora.IRQ_RX_DONE
                                    | self.lora.IRQ_CRC_ERR
                                    | self.lora.IRQ_HEADER_ERR
                                    | self.lora.IRQ_TIMEOUT
                                ):
                                    continue

                                if irqStat & self.lora.IRQ_CRC_ERR:
                                    self.crc_error_count += 1

                                    try:
                                        (
                                            packet_rssi_dbm,
                                            snr_db,
                                            signal_rssi_dbm,
                                        ) = self.lora.getSignalMetrics()
                                        (
                                            payloadLengthRx,
                                            rxStartBufferPointer,
                                        ) = self.lora.getRxBufferStatus()
                                        device_errors = self.lora.getDeviceErrors()
                                        noise_floor = self.get_noise_floor()
                                        noise_floor_text = (
                                            f"{noise_floor:.1f}"
                                            if noise_floor is not None
                                            else "n/a"
                                        )
                                        raw_packet_hex = ""
                                        if payloadLengthRx > 0 and payloadLengthRx < 256:
                                            try:
                                                buffer = self.lora.readBuffer(
                                                    rxStartBufferPointer,
                                                    payloadLengthRx,
                                                )
                                                raw_packet_hex = bytes(buffer).hex()
                                            except Exception:
                                                raw_packet_hex = "(read failed)"

                                        logger.warning(
                                            "[RX] CRC error #%d - RSSI=%ddBm, "
                                            "SNR=%.1fdB, SignalRSSI=%ddBm, "
                                            "Length=%d, NoiseFloor=%sdBm, "
                                            "DeviceErrors=0x%04X, IRQ=0x%04X, "
                                            "RawData=%s",
                                            self.crc_error_count,
                                            int(packet_rssi_dbm),
                                            snr_db,
                                            int(signal_rssi_dbm),
                                            payloadLengthRx,
                                            noise_floor_text,
                                            device_errors,
                                            irqStat,
                                            raw_packet_hex,
                                        )
                                    except Exception as diag_err:
                                        # Fallback if diagnostic collection fails
                                        logger.warning(
                                            "[RX] CRC error #%d - "
                                            "Unable to collect diagnostics: %s",
                                            self.crc_error_count,
                                            diag_err,
                                        )
                                elif (
                                    irqStat & self.lora.IRQ_RX_DONE and not self._last_rx_had_crc()
                                ):
                                    # MeshCore 1.19: counted as a receive error.
                                    self.crc_error_count += 1
                                    logger.debug(
                                        "[RX] Packet header says no CRC; dropped (#%d)",
                                        self.crc_error_count,
                                    )
                                elif irqStat & self.lora.IRQ_RX_DONE:
                                    (
                                        payloadLengthRx,
                                        rxStartBufferPointer,
                                    ) = self.lora.getRxBufferStatus()
                                    (
                                        packet_rssi_dbm,
                                        snr_db,
                                        signal_rssi_dbm,
                                    ) = self.lora.getSignalMetrics()
                                    self.last_rssi = int(packet_rssi_dbm)
                                    self.last_snr = snr_db
                                    self.last_signal_rssi = int(signal_rssi_dbm)

                                    logger.debug(
                                        "[RX] Packet received: length=%d, RSSI=%ddBm, SNR=%.1fdB",
                                        payloadLengthRx,
                                        self.last_rssi,
                                        self.last_snr,
                                    )

                                    # Trigger RX LED
                                    self._gpio_manager.blink_led(self.rxled_pin)

                                    if payloadLengthRx > 0:
                                        buffer = self.lora.readBuffer(
                                            rxStartBufferPointer, payloadLengthRx
                                        )
                                        callback_packet_data = bytes(buffer)
                                        if logger.isEnabledFor(TRACE_LEVEL):
                                            _trace(
                                                f"[RX] Packet data: "
                                                f"{callback_packet_data.hex()[:32]}... "
                                                f"({len(callback_packet_data)} bytes)"
                                            )
                                    else:
                                        logger.warning("[RX] Empty packet received")
                                elif irqStat & self.lora.IRQ_TIMEOUT:
                                    logger.warning("[RX] RX timeout detected")
                                elif irqStat & self.lora.IRQ_HEADER_ERR:
                                    logger.warning(
                                        f"[RX] Header error detected (0x{irqStat:04X}) - "
                                        "corrupted header"
                                    )
                                elif irqStat & self.lora.IRQ_PREAMBLE_DETECTED:
                                    logger.debug("[RX] Preamble detected - packet incoming")
                                elif irqStat & self.lora.IRQ_SYNC_WORD_VALID:
                                    logger.debug("[RX] Sync word valid - receiving packet data")
                                elif irqStat & self.lora.IRQ_HEADER_VALID:
                                    logger.debug(
                                        "[RX] Header valid - packet header received, payload coming"
                                    )
                                else:
                                    logger.debug("[RX] Other interrupt: 0x%04X", irqStat)

                                # Continuous RX automatically seeks the next frame
                                # after RX_DONE/CRC/header errors (datasheet 13.1.5).
                                # Only a timeout needs RX recovery here; rearming a
                                # running receiver would also clear its new IRQs.
                                if irqStat & self.lora.IRQ_TIMEOUT and not self._tx_lock.locked():
                                    try:
                                        self.lora.request(self.lora.RX_CONTINUOUS)
                                        await asyncio.sleep(self.RADIO_TIMING_DELAY)
                                        if logger.isEnabledFor(TRACE_LEVEL):
                                            _trace(
                                                f"[RX] Restored RX continuous mode "
                                                f"after IRQ 0x{irqStat:04X}"
                                            )
                                    except Exception as e:
                                        logger.error(f"Failed to restore RX mode: {e}")
                                elif irqStat & self.lora.IRQ_TIMEOUT:
                                    logger.debug(
                                        f"[RX] Skipped RX restore after IRQ 0x{irqStat:04X}"
                                        " — TX lock held, send() will restore RX on completion"
                                    )

                            # Call callback outside _rx_lock so readers and
                            # callback work don't serialize.
                            if callback_packet_data is not None:
                                if self.rx_callback:
                                    try:
                                        self.rx_callback(callback_packet_data)
                                    except Exception as cb_exc:
                                        logger.error(f"RX callback error: {cb_exc}")
                                else:
                                    logger.warning("[RX] No RX callback registered!")
                        except Exception as e:
                            logger.error(f"[IRQ RX] Error processing received packet: {e}")
                        finally:
                            # Clear packet processing flag
                            self._is_receiving_packet = False

                    except asyncio.TimeoutError:
                        # No RX event within timeout - normal operation
                        rx_check_count += 1

                        # Sample noise floor during quiet periods
                        self._sample_noise_floor()

                        # Log every 500 checks (roughly every 5 seconds) to show RX task is alive
                        if rx_check_count % 500 == 0:
                            logger.debug(
                                "[RX Task] Status check #%d, noise_floor=%.1fdBm",
                                rx_check_count,
                                self._noise_floor,
                            )

                else:
                    await asyncio.sleep(0.1)

            except Exception as e:
                logger.error(f"[RX Task] Unexpected error: {e}")
                await asyncio.sleep(1.0)  # Wait and continue

        logger.warning("[RX] RX IRQ background task exiting")

    def check_radio_health(self) -> bool:
        """Simple health check - restart RX task if it's dead."""
        if not self._initialized:
            return False

        # Check if RX task is dead and restart it
        if (
            not hasattr(self, "_rx_irq_task")
            or self._rx_irq_task is None
            or self._rx_irq_task.done()
        ):
            try:
                loop = asyncio.get_running_loop()
                self._rx_irq_task = loop.create_task(self._rx_irq_background_task())
                logger.warning("[RX] Restarted dead RX task")
                return False  # Was dead, now restarted
            except Exception:
                return False  # Failed to restart

        return True  # Task is alive

    def begin(self) -> bool:
        """Initialize the SX1262 radio module. Returns True if successful, False otherwise."""
        # Prevent double initialization
        if self._initialized:
            logger.debug("SX1262 radio already initialized, skipping")
            return True

        self._shutting_down = False

        try:
            logger.debug("Initializing SX1262 radio...")
            self.lora = SX126x()
            # Bind this radio's GPIO manager to the chip instance first so pin
            # setup never races through a peer radio's manager.
            self.lora.set_gpio_manager(self._gpio_manager)

            # Prefer a dedicated SPI transport per radio when spidev is available.
            # Fall back to the module-global transport (CH341 / pre-injected).
            self._bind_instance_spi_transport()

            # Register GPIO interrupt using lightweight trampoline
            self.irq_pin = self._gpio_manager.setup_interrupt_pin(
                self.irq_pin_number, pull_up=False, callback=self._irq_trampoline
            )

            if self.irq_pin is not None:
                self._interrupt_setup = True
            else:
                logger.error(f"Failed to setup interrupt pin {self.irq_pin_number}")
                raise RuntimeError(f"Could not setup IRQ pin {self.irq_pin_number}")

            # SPI and GPIO Pins setting
            self.lora.setSpi(self.bus_id, self.cs_id)
            if self.cs_pin != -1:
                # Override CS pin
                self.lora.setManualCsPin(self.cs_pin)

            self.lora._reset = self.reset_pin
            self.lora._busy = self.busy_pin
            self.lora._irq = self.irq_pin_number
            # Pass -1 for TXEN/RXEN to prevent SX126x driver from controlling them
            # The wrapper handles these pins correctly via _control_tx_rx_pins()
            self.lora._txen = -1  # Managed by wrapper, not low-level driver
            self.lora._rxen = -1  # Managed by wrapper, not low-level driver
            self.lora._wake = -1  # Not used

            # Setup TXEN pin if needed
            if self.txen_pin != -1 and not self._txen_pin_setup:
                if self._gpio_manager.setup_output_pin(self.txen_pin, initial_value=False):
                    logger.debug(f"TXEN pin {self.txen_pin} configured")
                    self._txen_pin_setup = True
                else:
                    logger.warning(f"Could not setup TXEN pin {self.txen_pin}")

            # Setup RXEN pin if needed
            if self.rxen_pin != -1:
                if self._gpio_manager.setup_output_pin(self.rxen_pin, initial_value=False):
                    logger.debug(f"RXEN pin {self.rxen_pin} configured")
                else:
                    logger.warning(f"Could not setup RXEN pin {self.rxen_pin}")

            # Ensure TX/RX pins are in default state (RX mode)
            if self.txen_pin != -1 or self.rxen_pin != -1:
                self._control_tx_rx_pins(tx_mode=False)
                logger.debug("TX/RX control pins set to RX mode")

            # Setup LED pins if specified
            if self.txled_pin != -1 and not self._txled_pin_setup:
                if self._gpio_manager.setup_output_pin(self.txled_pin, initial_value=False):
                    self._txled_pin_setup = True
                    logger.debug(f"TX LED pin {self.txled_pin} configured")
                else:
                    logger.warning(f"Could not setup TX LED pin {self.txled_pin}")

            if self.rxled_pin != -1 and not self._rxled_pin_setup:
                if self._gpio_manager.setup_output_pin(self.rxled_pin, initial_value=False):
                    self._rxled_pin_setup = True
                    logger.debug(f"RX LED pin {self.rxled_pin} configured")
                else:
                    logger.warning(f"Could not setup RX LED pin {self.rxled_pin}")

            # Setup EN pin(s) if specified (powers up the radio when set HIGH).
            # Never drive EN on the CS pin (common misconfig: en_pins:[0] with
            # PineDio cs_pin=0) — that holds SPI CS high and breaks TX.
            if self.en_pins and not self._en_pins_setup:
                all_en_pins_configured = True
                usable_en = []
                for en_pin in self.en_pins:
                    if en_pin is None or en_pin == -1:
                        continue
                    if self.cs_pin != -1 and en_pin == self.cs_pin:
                        logger.error(
                            "Ignoring en_pin/en_pins value %s — it collides with cs_pin. "
                            "SPI CS would be stuck HIGH and TX will timeout. "
                            "For PineDio leave EN unset (en_pin: -1).",
                            en_pin,
                        )
                        all_en_pins_configured = False
                        continue
                    usable_en.append(en_pin)
                    if self._gpio_manager.setup_output_pin(en_pin, initial_value=True):
                        logger.debug(f"EN pin {en_pin} configured and set HIGH")
                    else:
                        all_en_pins_configured = False
                        logger.warning(f"Could not setup EN pin {en_pin}")
                self.en_pins = usable_en
                self.en_pin = usable_en[0] if usable_en else -1
                self._en_pins_setup = all_en_pins_configured and bool(usable_en)

            if self.en_pins and self._en_pins_setup:
                logger.debug("Waiting 100 ms for external radio front end to settle")
                time.sleep(self.FRONTEND_SETTLE_DELAY_S)

            # Basic radio setup
            if not self._basic_radio_setup(use_busy_check=True):
                return False

            # Configure TCXO if enabled
            if self.use_dio3_tcxo:
                # Map voltage to DIO3 constants following Meshtastic pattern
                voltage_map = {
                    1.6: self.lora.DIO3_OUTPUT_1_6,
                    1.7: self.lora.DIO3_OUTPUT_1_7,
                    1.8: self.lora.DIO3_OUTPUT_1_8,
                    2.2: self.lora.DIO3_OUTPUT_2_2,
                    2.4: self.lora.DIO3_OUTPUT_2_4,
                    2.7: self.lora.DIO3_OUTPUT_2_7,
                    3.0: self.lora.DIO3_OUTPUT_3_0,
                    3.3: self.lora.DIO3_OUTPUT_3_3,
                }

                voltage_constant = voltage_map.get(self.dio3_tcxo_voltage)
                if voltage_constant is None:
                    closest_voltage = min(
                        voltage_map.keys(),
                        key=lambda x: abs(x - self.dio3_tcxo_voltage),
                    )
                    voltage_constant = voltage_map[closest_voltage]
                    logger.debug(
                        f"DIO3 TCXO voltage {self.dio3_tcxo_voltage}V "
                        f"mapped to closest {closest_voltage}V"
                    )
                else:
                    logger.debug(f"DIO3 TCXO voltage {self.dio3_tcxo_voltage}V mapped exactly")

                # Set TCXO with 5ms delay (standard value)
                self.lora.setDio3TcxoCtrl(voltage_constant, self.lora.TCXO_DELAY_5)
                logger.info(f"DIO3 TCXO enabled: {self.dio3_tcxo_voltage}V, 5ms delay")
                time.sleep(0.05)  # Allow TCXO to stabilize
            else:
                logger.debug("DIO3 TCXO is not enabled")

            # Regulator, calibration and RF switch configuration (required for all boards)
            self.lora.setRegulatorMode(self.lora.REGULATOR_DC_DC)
            self.lora.calibrate(0x7F)

            # Calibrate here to preserve ordering before RF switch/clamp setup.
            self.lora.calibrateImageForFrequency(self.frequency)

            # Preserve startup history, then establish a baseline for later faults.
            try:
                startup_errors = self.lora.getDeviceErrors()
                logger.info(
                    "[INIT] Device errors after calibration: 0x%04X; clearing startup history",
                    startup_errors,
                )
                self.lora.clearDeviceErrors()
                remaining_errors = self.lora.getDeviceErrors()
                logger.log(
                    logging.WARNING if remaining_errors else logging.INFO,
                    "[INIT] Device errors after startup clear: 0x%04X",
                    remaining_errors,
                )
            except Exception as exc:
                logger.warning("[INIT] Could not establish device-error baseline: %s", exc)

            self.lora.setDio2RfSwitch(self.use_dio2_rf)
            time.sleep(self._RADIO_TIMING_DELAY)
            if self.use_dio2_rf:
                logger.info("DIO2 RF switch control enabled")

            # Common configuration for all board types
            self.lora._fixResistanceAntenna()

            # The startup band was calibrated above; do not calibrate twice.
            self.lora.setFrequency(self.frequency, calibrate_image=False)

            # Set buffer base addresses
            self.lora.setBufferBaseAddress(0x00, 0x80)  # TX=0x00, RX=0x80

            # Set TX power
            logger.info(f"Setting TX power to {self.tx_power} dBm during initialization")
            self.lora.setTxPower(self.tx_power, self.lora.TX_POWER_SX1262)

            # Configure modulation parameters
            # Use the same symbol-time LDRO rule as airtime, CAD and retuning.
            symbol_duration_ms = (2**self.spreading_factor) / (self.bandwidth / 1000)
            ldro = lora_ldro_enabled(self.spreading_factor, self.bandwidth)
            logger.info(
                f"LDRO {'enabled' if ldro else 'disabled'} "
                f"(symbol duration: {symbol_duration_ms:.3f}ms)"
            )
            self.lora.setLoRaModulation(
                self.spreading_factor, self.bandwidth, self.coding_rate, ldro
            )

            # Configure packet parameters
            self.lora.setPacketParamsLoRa(
                self.preamble_length,
                self.lora.HEADER_EXPLICIT,
                64,  # Initial payload length
                self.lora.CRC_ON,
                self.lora.IQ_STANDARD,
            )

            # request() arms RX interrupts; preserve the full clear and gain setup.
            self.lora.clearIrqStatus(0xFFFF)
            self.lora.setRxGain(self.lora.RX_GAIN_BOOSTED)

            self._apply_rx_sensitivity_fix()

            # Program custom CAD thresholds to chip hardware if available
            if self._custom_cad_peak is not None and self._custom_cad_min is not None:
                logger.info(
                    f"Setting CAD thresholds to chip: peak={self._custom_cad_peak},",
                    f"min={self._custom_cad_min}",
                )
                try:
                    self.lora.setCadParams(
                        self.lora.CAD_ON_2_SYMB,  # 2 symbols for detection
                        self._custom_cad_peak,
                        self._custom_cad_min,
                        self.lora.CAD_EXIT_STDBY,  # exit to standby
                        0,  # no timeout
                    )
                    logger.debug("[CAD] Custom thresholds written")
                except Exception as e:
                    logger.warning(f"[CAD] Failed to write thresholds: {e}")

            self.lora.request(self.lora.RX_CONTINUOUS)
            time.sleep(self._RADIO_TIMING_DELAY)

            self._initialized = True
            logger.info("SX1262 radio initialized successfully")

            # Start GPIO interrupt polling now that init is complete
            # (Polling interferes with SPI during init, so we delayed it)
            if self._gpio_manager:
                try:
                    # Start polling on the IRQ pin if it exists
                    irq_pin_num = getattr(self, "irq_pin_number", None)
                    if (
                        irq_pin_num is not None
                        and hasattr(self._gpio_manager, "_pins")
                        and irq_pin_num in self._gpio_manager._pins
                    ):
                        irq_pin_obj = self._gpio_manager._pins[irq_pin_num]
                        if hasattr(irq_pin_obj, "start_polling"):
                            irq_pin_obj.start_polling()
                            logger.info("Started IRQ polling after radio init")
                except Exception as e:
                    logger.warning(f"Failed to start IRQ polling: {e}")

            # Start RX IRQ background handler if using interrupts (only once)
            try:
                if self._interrupt_setup:
                    # Check if task is already running to prevent duplicates
                    if (
                        not hasattr(self, "_rx_irq_task")
                        or self._rx_irq_task is None
                        or self._rx_irq_task.done()
                    ):
                        try:
                            loop = asyncio.get_running_loop()
                            # Capture event loop for thread-safe interrupt handling
                            self._event_loop = loop
                        except RuntimeError:
                            # No event loop running, we'll start the task later
                            # when one is available
                            return True

                        self._rx_irq_task = loop.create_task(self._rx_irq_background_task())
                        logger.debug("[RX] RX IRQ background task started")
                    else:
                        logger.debug("[RX] RX IRQ background task already running")
            except Exception as e:
                logger.warning(f"Failed to start RX IRQ background handler: {e}")
            return True
        except Exception as e:
            logger.error(f"Failed to initialize SX1262 radio: '{e}'")
            self._initialized = False
            # Hard fail immediately - no retries
            raise RuntimeError(f"Failed to initialize SX1262 radio: {e}") from e

    def _calculate_tx_timeout(self, packet_length: int) -> tuple[int, int]:
        """
        Calculate the LoRa packet airtime and transmission timeout.

        Airtime comes from the shared ``calculate_lora_airtime_ms`` (the
        RadioLib-matching Semtech formula; explicit header, CRC on, LDRO by
        the driver's symbol-time auto rule) using this radio's configured SF,
        bandwidth, coding rate, and preamble length.

        Returns:
            timeout_ms (int): Calculated packet transmission timeout in milliseconds
                (airtime + margin).
            driver_timeout (int): Timeout value in units required by the radio driver
                (typically ms * 64).
        """
        sf = self.spreading_factor
        bw_hz = int(self.bandwidth)  # your class already stores Hz
        cr_denom = coding_rate_denominator(self.coding_rate)

        air_time_ms = calculate_lora_airtime_ms(
            packet_length, sf, bw_hz, cr_denom, self.preamble_length
        )
        timeout_ms = math.ceil(air_time_ms) + 1000
        driver_timeout = timeout_ms * 64

        _trace(
            f"TX timing SF{sf}/{bw_hz / 1000:.1f}kHz "
            f"CR4/{cr_denom} {packet_length}B: "
            f"air_time={air_time_ms:.1f}ms, "
            f"timeout={timeout_ms}ms, "
            f"driver_timeout={driver_timeout}"
        )

        return timeout_ms, driver_timeout

    def _calculate_cad_timeout(self) -> float:
        """Bound automatic CAD using SX1261/2 datasheet 6.1.5 and 13.3.6."""
        symbols = self._custom_cad_symbol_num or 2
        symbol_seconds = (2**self.spreading_factor) / self.bandwidth
        scan_seconds = (symbols + 0.5) * symbol_seconds
        tcxo_seconds = self.lora.TCXO_DELAY_5 * 15.625e-6 if self.use_dio3_tcxo else 0.0
        # Semtech gives typical scan time, not a host deadline. Allow 50%
        # plus 50ms for IRQ delivery/scheduling; preserve the old fast-scan floor.
        return max(0.5, 1.5 * scan_seconds + tcxo_seconds + 0.05)

    def _prepare_packet_transmission(self, data_list: list, length: int) -> None:
        """Prepare radio for packet transmission"""
        self.lora.writeBuffer(0x00, data_list, length)
        headerType = self.lora.HEADER_EXPLICIT
        preambleLength = self.preamble_length
        crcType = self.lora.CRC_ON
        invertIq = self.lora.IQ_STANDARD

        self.lora.setPacketParamsLoRa(preambleLength, headerType, length, crcType, invertIq)

    def _setup_tx_interrupts(self) -> None:
        """Configure interrupts for transmission - TX and CAD only, disable RX interrupts"""
        mask = self._get_tx_irq_mask() | self.lora.IRQ_CAD_DONE | self.lora.IRQ_CAD_DETECTED
        self.lora.setDioIrqParams(mask, mask, self.lora.IRQ_NONE, self.lora.IRQ_NONE)

        existing_irq = self.lora.getIrqStatus()
        if existing_irq != 0:
            self.lora.clearIrqStatus(existing_irq)

    # Log taxonomy, shared with the USB/TCP modem radios: [LBT] is the
    # listen-before-talk retry loop, [CAD] a single channel-activity scan,
    # [TX] the transmit path. A nominal TX logs two DEBUG lines — the
    # "[LBT] Summary" and "[TX] Done" — contention adds bounded DEBUG
    # retries, anomalies log at WARNING, and a send that did not happen at
    # ERROR. TRACE carries the chip-level minutiae.
    async def _wait_for_radio_ready(self, timeout_seconds: float) -> bool:
        """Poll BUSY cooperatively without nesting the SDK's five-second wait."""
        # This bounds readiness polling, not the surrounding SPI commands.
        deadline = time.monotonic() + timeout_seconds
        interval = (
            0.001
            if getattr(self._gpio_manager, "_backend", None) == "periphery"
            else self.RADIO_TIMING_DELAY
        )
        while self.lora.busyCheck(timeout=0):
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                return False
            await asyncio.sleep(min(interval, remaining))
        return True

    async def _wait_for_passive_rx_retry(self, deadline: float) -> None:
        """Wake on native RX completion, then retain jitter within the retry window."""
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            return
        waiter = asyncio.get_running_loop().create_future()
        self._lbt_rx_waiter = waiter
        try:
            # Register before rechecking: a terminal IRQ may have arrived since
            # the passive check. Never consume the RX worker's shared event.
            if self.is_receiving_packet():
                try:
                    await asyncio.wait_for(waiter, remaining)
                except asyncio.TimeoutError:
                    return
        finally:
            self._lbt_rx_waiter = None
            if not waiter.done():
                waiter.cancel()
        remaining = deadline - time.monotonic()
        if remaining > 0:
            # Spread simultaneous completions without extending the original
            # jittered retry or absolute LBT deadline. CAD still follows.
            await asyncio.sleep(random.uniform(min(0.01, remaining), remaining))

    async def _prepare_radio_for_tx(self) -> tuple[bool, list[int]]:
        """Prepare radio hardware for transmission. Returns (success, lbt_backoff_delays_ms)."""
        # Listen Before Talk, bounded in TIME rather than attempts: short
        # jittered retries run for the whole budget, keeping two nodes' checks
        # decorrelated and bounding the post-clear latency to one retry
        # interval. (MeshCore: 200 ms retry, getCADFailMaxDuration() 4 s cap.)
        lbt_backoff_delays: list[int] = []
        lbt_deadline = time.monotonic() + self.lbt_max_wait_seconds
        lbt_started = time.monotonic()
        latch_defers = 0
        cad_checks = 0
        outcome = "forced" if self.lbt_enabled else "off"

        while self.lbt_enabled:
            scanned = False
            passive_rx = False
            try:
                # Passive check first: a latched in-progress reception is
                # authoritative and free — and it must be consulted BEFORE
                # any standby(), because perform_cad() drops to standby,
                # which aborts the very reception it is probing for.
                if self.is_receiving_packet():
                    passive_rx = True
                    channel_busy = True
                    latch_defers += 1
                    logger.debug("[LBT] Reception in progress - deferring TX")
                else:
                    scanned = True
                    cad_checks += 1
                    channel_busy = await self.perform_cad(
                        timeout=self._calculate_cad_timeout(), respect_tx_lock=False
                    )
                if not channel_busy:
                    outcome = "clear"
                    _trace("[LBT] Channel clear")
                    break
            except Exception as e:
                channel_busy = True
                logger.warning("[LBT] Channel check failed: %s; channel state is unknown", e)

            if time.monotonic() >= lbt_deadline:
                # Keep TX bounded, but finish the current valid-header RX
                # before forcing standby (SX1261/2 datasheet 8.5, 13.1.5).
                # Capture one header and its airtime bound: new traffic must
                # not renew the allowance and hold TX indefinitely.
                if self._rx_header_at > 0 and self.is_receiving_packet():
                    header_at = self._rx_header_at
                    rx_deadline = header_at + self._max_reception_seconds()
                    logger.debug(
                        "[LBT] RX completion grace: remaining=%.0fms",
                        max(0.0, rx_deadline - time.monotonic()) * 1000,
                    )
                    while self._rx_header_at == header_at:
                        remaining = rx_deadline - time.monotonic()
                        if remaining <= 0:
                            logger.warning("[LBT] RX completion grace expired; forcing TX")
                            break
                        # IRQs update the latch; no SPI polling or RX re-arm.
                        await asyncio.sleep(min(0.01, remaining))
                    else:
                        logger.debug("[LBT] RX completion grace ended; proceeding with TX")
                logger.warning(
                    f"[LBT] Budget exhausted ({self.lbt_max_wait_seconds:.1f}s) - "
                    "forcing pending TX (channel not confirmed clear)"
                )
                break

            delay_ms = self.lbt_retry_interval_ms * random.uniform(0.5, 1.5)
            remaining_ms = (lbt_deadline - time.monotonic()) * 1000.0
            delay_ms = max(10.0, min(delay_ms, remaining_ms))
            if scanned:
                # Only a CAD scan leaves the radio in standby, so only then is
                # there RX to re-arm before the wait. After the passive check
                # the radio is still receiving, and re-arming would clear the
                # IRQ flags and drop to standby — aborting the very reception
                # that set the latch, with no terminal IRQ left to clear it.
                await self._restore_rx_mode()
            logger.debug(f"[LBT] Deferring TX - retrying in {delay_ms:.0f}ms")
            if passive_rx and getattr(self._gpio_manager, "_backend", None) == "periphery":
                started = time.monotonic()
                await self._wait_for_passive_rx_retry(
                    min(lbt_deadline, started + delay_ms / 1000.0)
                )
                waited_ms = (time.monotonic() - started) * 1000.0
                logger.debug(
                    "[LBT] Passive RX retry: waited=%.0fms limit=%.0fms", waited_ms, delay_ms
                )
            else:
                await asyncio.sleep(delay_ms / 1000.0)
                waited_ms = delay_ms
            # Persist actual waiting when RX completion shortened the retry.
            lbt_backoff_delays.append(round(waited_ms))

        # Committing to TX aborts any reception still in progress, so its
        # terminal IRQ will never arrive — clear the reception markers here,
        # or the next send would defer on a ghost, without running a single
        # CAD, until the staleness bound expired. (MeshCore is immune by
        # construction: its isReceiving() re-reads the live chip flags, and
        # a transmit clears them.)
        self._rx_activity_at = 0.0
        self._rx_header_at = 0.0

        elapsed_ms = (time.monotonic() - lbt_started) * 1000
        logger.debug(
            f"[LBT] Summary: outcome={outcome} elapsed={elapsed_ms:.0f}ms "
            f"latch_defers={latch_defers} cad_checks={cad_checks} "
            f"backoff_total={sum(lbt_backoff_delays):.0f}ms"
        )

        # Stage the TX only now: dropping to standby before the LBT loop would
        # abort any reception in progress before even checking for one.
        self.lora.setStandby(self.lora.STANDBY_RC)
        # Native GPIO reads live BUSY below; retain the margin for other backends.
        if getattr(self._gpio_manager, "_backend", None) != "periphery":
            await asyncio.sleep(self.RADIO_TIMING_DELAY)
        await self._wait_for_radio_ready(0.2)

        self._control_tx_rx_pins(tx_mode=True)

        if self.lora.busyCheck(timeout=0):
            logger.warning("[TX] Radio busy before start")
            if not await self._wait_for_radio_ready(1.0):
                logger.error("[TX] Radio stayed busy - aborting")
                return False, lbt_backoff_delays

        self._tx_done_event.clear()
        self._rx_done_event.clear()

        # Drain here rather than before the LBT loop: a packet latched during
        # the backoffs would otherwise be clobbered by the buffer reuse below.
        await self._drain_pending_rx_irq_before_buffer_reuse()

        return True, lbt_backoff_delays

    def _control_tx_rx_pins(self, tx_mode: bool) -> None:
        """Control TXEN/RXEN pins for the E22 module (simple and deterministic)."""

        # TX: TXEN=HIGH, RXEN=LOW
        if tx_mode:
            if self.txen_pin != -1:
                self._gpio_manager.set_pin_high(self.txen_pin)
            if self.rxen_pin != -1:
                self._gpio_manager.set_pin_low(self.rxen_pin)

        # RX or idle: TXEN=LOW, RXEN=HIGH
        else:
            if self.txen_pin != -1:
                self._gpio_manager.set_pin_low(self.txen_pin)
            if self.rxen_pin != -1:
                self._gpio_manager.set_pin_high(self.rxen_pin)

    async def _execute_transmission(self, driver_timeout: int) -> bool:
        """Execute the actual transmission. Returns True if successful."""
        # Start transmission
        self.lora.setTx(driver_timeout)

        # Check if radio accepted the TX command (wait for busy to clear)
        if not await self._wait_for_radio_ready(0.5):
            logger.error(
                "[TX] Radio stayed busy after TX command - transmission may not have started"
            )
            return False

        # Check initial interrupt status immediately after TX command
        # NOTE: On some USB-SPI backends, a very early read can occasionally return 0xFFFF
        # (SPI read glitch / radio still transitioning). Retry briefly before treating it as fatal.
        initial_status = 0xFFFF
        for attempt in range(3):
            initial_status = self.lora.getIrqStatus()
            if initial_status != 0xFFFF:
                break
            await asyncio.sleep(0.002)

        # Check for critical errors
        if initial_status == 0xFFFF:
            logger.warning(
                "IRQ status read returned 0xFFFF after TX command (possible SPI read glitch); "
                "continuing and relying on TX_DONE interrupt"
            )
            return True

        if initial_status & self.lora.IRQ_TIMEOUT:
            logger.error(
                "TX_TIMEOUT detected immediately after TX command - radio configuration issue"
            )
            self.lora.clearIrqStatus(initial_status)
            return False
        elif initial_status != 0:
            logger.warning(f"Unexpected initial interrupt status: 0x{initial_status:04X}")
            # Clear any unexpected flags but continue
            self.lora.clearIrqStatus(initial_status)

        return True

    async def _wait_for_transmission_complete(self, timeout_seconds: float) -> bool:
        """Wait for transmission to complete.

        Primary path: IRQ edge -> _tx_done_event.
        Fallback path: periodic polling of IRQ status (useful if an IRQ edge is missed).
        """
        _trace(f"[TX] Waiting for TX completion (timeout: {timeout_seconds}s)")
        start_time = time.time()

        poll_interval = 0.05  # 50ms polling fallback
        next_poll = start_time

        while True:
            # A busy event loop can resume after the deadline even though the
            # IRQ handler has already recorded and cleared TX_DONE.
            if self._tx_done_event.is_set():
                return True

            elapsed = time.time() - start_time
            remaining = timeout_seconds - elapsed
            if remaining <= 0:
                # The GPIO callback may still be queued. Check the chip before
                # declaring failure, without accepting a 0xFFFF SPI read glitch.
                irq = self.lora.getIrqStatus()
                if irq != 0xFFFF and irq & self.lora.IRQ_TX_DONE:
                    logger.debug("[TX] TX_DONE detected at completion deadline")
                    return True
                logger.error("[TX] Completion timeout - no interrupt received")
                await self._handle_transmission_timeout(timeout_seconds, start_time)
                return False

            # Wait for either an interrupt event or the next polling tick
            wait_for = min(remaining, max(0.0, next_poll - time.time()))
            if wait_for <= 0:
                wait_for = 0.0

            try:
                await asyncio.wait_for(self._tx_done_event.wait(), timeout=wait_for)
                _trace("[TX] TX completion interrupt received!")
                return True
            except asyncio.TimeoutError:
                pass

            # Poll IRQ status periodically as a fallback
            now = time.time()
            if now >= next_poll:
                next_poll = now + poll_interval
                try:
                    irq = self.lora.getIrqStatus()
                except Exception as e:
                    logger.debug(f"[TX] IRQ status poll failed: {e}")
                    continue

                # 0xFFFF is usually a read glitch / bus not responding
                if irq == 0xFFFF:
                    continue

                if irq & self.lora.IRQ_TX_DONE:
                    logger.debug("[TX] TX_DONE detected via IRQ status poll")
                    return True

                if irq & self.lora.IRQ_TIMEOUT:
                    logger.error("[TX] TX_TIMEOUT detected via IRQ status poll")
                    # Clear and fail
                    try:
                        self.lora.clearIrqStatus(irq)
                    except Exception:
                        pass
                    return False

    async def _handle_transmission_timeout(self, timeout_seconds: float, start_time: float) -> None:
        """Handle transmission timeout and provide diagnostic information"""
        logger.error(
            f"[TX] Transmission wait timed out after {timeout_seconds:.1f}s - "
            f"radio may not be transmitting"
        )

        # Check interrupt status to see what happened
        irqStat = self.lora.getIrqStatus()
        logger.error(f"[TX] Interrupt status at timeout: 0x{irqStat:04X}")

        # Check if this is a configuration issue
        if irqStat == 0x0200:  # Only timeout bit set
            logger.error("[TX] Radio configuration issue - timed out without starting")

        self.lora.clearIrqStatus(irqStat)

    def _finalize_transmission(self) -> None:
        """Finalize transmission by checking status and logging results"""
        # Get final interrupt status
        irqStat = self.lora.getIrqStatus()

        # Check what actually happened
        _trace(f"[TX] Final interrupt status: 0x{irqStat:04X}")

        if irqStat & self.lora.IRQ_TX_DONE:
            pass  # Success
        elif irqStat & self.lora.IRQ_TIMEOUT:
            logger.warning("[TX] TX_TIMEOUT interrupt received - transmission failed")
        else:
            # No warning for 0x0000 - interrupt already cleared by handler
            pass

        # Get transmission stats if available
        try:
            tx_time = self.lora.transmitTime()
            if tx_time > 0:
                data_rate = self.lora.dataRate()
                _trace(f"[TX] Chip stats: {tx_time:.2f}ms, {data_rate:.2f} bytes/s")
        except Exception as e:
            _trace(f"[TX] Chip stats not available: {e}")

        # Clear interrupt status
        self.lora.clearIrqStatus(irqStat)

        # Reset TX/RX enable pins after transmission
        self._control_tx_rx_pins(tx_mode=False)

    async def _restore_rx_mode(self) -> None:
        """Return the radio to RX_CONTINUOUS.

        Command order per SX1261/2 datasheet 14.3: standby, SetDioIrqParams,
        SetRx. The RF switch is set first so the receive path is connected
        before the chip starts listening.
        """
        try:
            if not self.lora:
                return

            self._control_tx_rx_pins(tx_mode=False)

            self.lora.setStandby(self.lora.STANDBY_RC)
            # SPI commands wait for live BUSY on native periphery (datasheet 8.3.1).
            # Other backends may cache BUSY, so keep their existing settling margin.
            if getattr(self._gpio_manager, "_backend", None) != "periphery":
                await asyncio.sleep(self.RADIO_TIMING_DELAY)

            self.lora.clearIrqStatus(0xFFFF)
            # request() owns RX IRQ routing before issuing SetRx.
            self.lora.request(self.lora.RX_CONTINUOUS)
            await asyncio.sleep(self.RADIO_TIMING_DELAY)

            _trace("[RX] RX_CONTINUOUS restored")
        except Exception as e:
            logger.warning(f"[RX] Failed to restore RX mode: {e}")

    async def send(self, data: bytes) -> dict:
        """Send a packet asynchronously. Returns transmission metadata including LBT metrics."""
        if not self._initialized or self.lora is None:
            raise RuntimeError("Radio not initialized")

        async with self._tx_lock:
            try:
                data_list = list(data)
                length = len(data_list)

                # Calculate transmission timeout and airtime
                final_timeout_ms, driver_timeout = self._calculate_tx_timeout(length)
                timeout_seconds = (final_timeout_ms / 1000.0) + 0.5  # Add margin
                # Airtime is the timeout minus the 1000ms margin we add
                airtime_ms = final_timeout_ms - 1000

                _trace(
                    f"[TX] Setting timeout: {final_timeout_ms}ms "
                    f"(tOut={driver_timeout}) for {length} bytes"
                )

                # Prepare for TX and capture LBT metrics
                tx_ready, lbt_backoff_delays = await self._prepare_radio_for_tx()
                if not tx_ready:
                    raise RuntimeError("Radio not ready for TX")

                self._tx_buffer_busy = True
                self._prepare_packet_transmission(data_list, length)

                # Setup TX interrupts AFTER CAD checks (CAD changes interrupt config)
                self._setup_tx_interrupts()
                # Native SPI with configured BUSY gates commands; DIO2 owns RF switching.
                # Retain the margin for polling and manual/unknown RF frontends.
                if not (
                    getattr(self._gpio_manager, "_backend", None) == "periphery"
                    and self.busy_pin is not None
                    and self.busy_pin >= 0
                    and self.use_dio2_rf
                    and self.txen_pin == -1
                    and self.rxen_pin == -1
                ):
                    await asyncio.sleep(self.RADIO_TIMING_DELAY)
                self.lora.setTxPower(self.tx_power, self.lora.TX_POWER_SX1262)

                if not await self._execute_transmission(driver_timeout):
                    raise RuntimeError("Radio failed to start TX")

                tx_ok = await self._wait_for_transmission_complete(timeout_seconds)
                if not tx_ok:
                    raise RuntimeError("TX completion timeout")

                self._finalize_transmission()

                # Trigger TX LED
                self._gpio_manager.blink_led(self.txled_pin)

                logger.debug(f"[TX] Done {length}B airtime={airtime_ms:.0f}ms")

                # Build and return transmission metadata
                return {
                    "airtime_ms": airtime_ms,
                    "lbt_attempts": len(lbt_backoff_delays),
                    "lbt_backoff_delays_ms": lbt_backoff_delays,
                    "lbt_channel_busy": len(lbt_backoff_delays) > 0,
                }

            except Exception as e:
                logger.error(f"[TX] Send failed: {e}")
                raise
            finally:
                # Never leave the TX buffer marked busy: it gates RX wakeups.
                self._tx_buffer_busy = False
                # Always leave radio in RX continuous mode after TX
                await self._restore_rx_mode()

    async def wait_for_rx(self) -> bytes:
        """Not implemented: use set_rx_callback instead."""
        raise NotImplementedError(
            "Use set_rx_callback(callback) to receive packets asynchronously."
        )

    def sleep(self) -> None:
        """Put the radio into low-power sleep mode"""
        if self._initialized and self.lora:
            try:
                self.lora.sleep()
                logger.debug("Radio in sleep mode")
            except Exception as e:
                logger.error(f"Failed to put radio to sleep: {e}")

    def get_last_rssi(self) -> int:
        """Return last received RSSI in dBm"""
        return self.last_rssi

    def get_last_snr(self) -> float:
        """Return last received SNR in dB"""
        return self.last_snr

    def get_last_signal_rssi(self) -> int:
        """Return last received signal RSSI in dBm"""
        return self.last_signal_rssi

    def _sample_noise_floor(self) -> None:
        """Sample noise floor"""
        if not self._initialized or self.lora is None:
            return

        # Take one instantaneous RSSI sample every 5 seconds during idle periods.
        now = time.time()
        if now - self._last_sample_check < self.NOISE_FLOOR_UPDATE_INTERVAL:
            return

        # Don't sample during TX operations.
        if self._tx_lock.locked():
            return

        # Don't sample during reception, packet processing, or pending RX terminal IRQs.
        if self._is_receiving_packet or self.is_receiving_packet():
            return
        if self._pending_rx_irq_status:
            return

        # Give 500ms quiet time after any packet activity before touching SPI.
        if now - self._last_packet_activity < 0.5:
            return

        # Skip during in-flight RX activity indicated by hardware IRQ flags.
        rx_activity_mask = (
            self.lora.IRQ_PREAMBLE_DETECTED
            | self.lora.IRQ_HEADER_VALID
            | self.lora.IRQ_RX_DONE
            | self.lora.IRQ_CRC_ERR
            | self.lora.IRQ_HEADER_ERR
        )
        irq_status = self.lora.getIrqStatus()
        if irq_status & rx_activity_mask:
            return

        self._last_sample_check = now

        try:
            raw_rssi = self.lora.getRssiInst()
            if raw_rssi is None:
                logger.debug("[Noise] Sample rejected: RSSI read returned None")
                return

            current_rssi = -(float(raw_rssi) / 2.0)
            if not (-127.5 <= current_rssi < 0.0):
                logger.debug("[Noise] Sample rejected: out-of-range RSSI %.1f dBm", current_rssi)
                return

            self._noise_floor_samples.append(current_rssi)
            if len(self._noise_floor_samples) > self.NUM_NOISE_FLOOR_SAMPLES:
                self._noise_floor_samples.pop(0)

            self._num_floor_samples = len(self._noise_floor_samples)
            self._floor_sample_sum = sum(self._noise_floor_samples)
            self._noise_floor = self._floor_sample_sum / self._num_floor_samples

            logger.debug(
                "[Noise] Sample accepted: %.1f dBm, floor=%.1f dBm, samples=%d",
                current_rssi,
                self._noise_floor,
                self._num_floor_samples,
            )
        except Exception as e:
            logger.debug(f"Failed to sample noise floor: {e}")

    def get_noise_floor(self) -> Optional[float]:
        """
        Get current noise floor in dBm.
        Returns properly sampled noise floor from background measurements.
        """
        if not self._initialized or self.lora is None:
            return None

        # Unavailable while TX is active; callers should treat None as "no sample".
        if hasattr(self, "_tx_lock") and self._tx_lock.locked():
            return None

        # No accepted background sample yet; internal -120.0 is a reset sentinel.
        if self._num_floor_samples <= 0:
            return None

        # Return the properly sampled and averaged noise floor
        return self._noise_floor

    def get_cached_noise_floor(self) -> Optional[float]:
        """
        Return the last accepted background sample in dBm without I/O, or None.
        Unlike get_noise_floor(), stays available while the TX lock is held.
        """
        if not self._initialized or self.lora is None:
            return None
        if self._num_floor_samples <= 0:
            return None
        return self._noise_floor

    def set_frequency(self, frequency: int) -> bool:
        """Set operating frequency"""

        def set_freq():
            self.frequency = frequency
            self.lora.setFrequency(frequency)

        return self._safe_radio_operation(
            "set frequency", set_freq, f"Frequency set to {frequency / 1e6:.1f} MHz"
        )

    def set_tx_power(self, power: int) -> bool:
        """Set TX power in dBm"""

        def set_power():
            self.tx_power = power
            self.lora.setTxPower(power, self.lora.TX_POWER_SX1262)

        return self._safe_radio_operation("set TX power", set_power, f"TX power set to {power} dBm")

    def set_spreading_factor(self, sf: int) -> bool:
        """Set spreading factor (6-12)"""

        def set_sf():
            self.spreading_factor = sf
            self.lora.setLoRaModulation(
                sf, self.bandwidth, self.coding_rate, lora_ldro_enabled(sf, self.bandwidth)
            )

        return self._safe_radio_operation(
            "set spreading factor", set_sf, f"Spreading factor set to {sf}"
        )

    def set_bandwidth(self, bw: int) -> bool:
        """Set bandwidth in Hz"""

        def set_bw():
            self.bandwidth = bw
            self.lora.setLoRaModulation(
                self.spreading_factor,
                bw,
                self.coding_rate,
                lora_ldro_enabled(self.spreading_factor, bw),
            )

        return self._safe_radio_operation(
            "set bandwidth", set_bw, f"Bandwidth set to {bw / 1000:.0f} kHz"
        )

    # How long a reconfigure may wait for an in-flight TX to release the radio.
    CONFIGURE_TX_WAIT_SECONDS = 10.0

    def _resolve_radio_params(self, frequency, bandwidth, spreading_factor, coding_rate):
        return (
            frequency if frequency is not None else self.frequency,
            bandwidth if bandwidth is not None else self.bandwidth,
            spreading_factor if spreading_factor is not None else self.spreading_factor,
            coding_rate if coding_rate is not None else self.coding_rate,
        )

    def _apply_radio_params(self, freq: int, bw: int, sf: int, cr: int) -> bool:
        """Retune the chip and restore RX_CONTINUOUS. The caller guarantees no
        TX is in progress (it holds ``_tx_lock``, or runs on the loop thread
        while the lock is free)."""
        ldro = lora_ldro_enabled(sf, bw)
        try:
            self.lora.clearIrqStatus(0xFFFF)
            self.lora.setStandby(self.lora.STANDBY_RC)
            time.sleep(self._RADIO_TIMING_DELAY)
            self.lora.setFrequency(freq)
            self.lora.setLoRaModulation(sf, bw, cr, ldro)
            self._noise_floor = -120.0
            self._num_floor_samples = 0
            self._floor_sample_sum = 0.0
            self._noise_floor_samples = []
            self.lora.clearIrqStatus(0xFFFF)
            self.lora.request(self.lora.RX_CONTINUOUS)
            time.sleep(self._RADIO_TIMING_DELAY)
            self.lora.clearIrqStatus(0xFFFF)
            self._control_tx_rx_pins(tx_mode=False)
            # Publish the new params only once the whole retune, RX re-arm
            # included, has succeeded: callers read them as what the radio runs
            # and would otherwise never retry a half-applied change.
            self.frequency = freq
            self.bandwidth = bw
            self.spreading_factor = sf
            self.coding_rate = cr
            logger.info(
                "Radio reconfigured: %.3f MHz BW=%.1f kHz SF%d CR4/%d",
                freq / 1e6,
                bw / 1000,
                sf,
                cr,
            )
            return True
        except Exception as e:
            logger.error("Failed to configure radio: %s", e)
            return False

    @property
    def pending_configure(self) -> Optional[asyncio.Task]:
        """A reconfigure queued behind the in-flight TX, if any."""
        return getattr(self, "_pending_configure", None)

    def _supersede_pending_configure(self) -> None:
        """A newer reconfigure (or cleanup) wins over one still waiting for its TX."""
        pending = getattr(self, "_pending_configure", None)
        self._pending_configure = None
        if pending is None or pending.done():
            return
        # Python < 3.12's wait_for can drop a cancel that lands as the lock is
        # granted, so the task also checks this once it holds the lock.
        if getattr(self, "_superseded_configures", None) is None:
            self._superseded_configures = weakref.WeakSet()
        self._superseded_configures.add(pending)
        try:
            task_loop = pending.get_loop()
            if task_loop.is_closed():
                raise RuntimeError("its event loop is closed")
            try:
                on_task_loop = asyncio.get_running_loop() is task_loop
            except RuntimeError:
                on_task_loop = False
            if on_task_loop or not task_loop.is_running():
                pending.cancel()
            else:
                task_loop.call_soon_threadsafe(pending.cancel)
        except RuntimeError as e:  # its loop is already closed
            logger.debug("Could not cancel queued radio reconfigure: %s", e)
            pending.get_coro().close()  # it will never run; don't leave it unawaited

    def _on_queued_configure_done(self, task: asyncio.Task) -> None:
        if getattr(self, "_pending_configure", None) is task:
            self._pending_configure = None
        if task.cancelled():
            return
        exc = task.exception()
        if exc is not None:
            logger.error("Queued radio reconfigure failed: %s", exc)
        elif task.result() is not True:
            logger.error("Queued radio reconfigure was not applied")

    async def configure_radio_async(
        self,
        frequency: Optional[int] = None,
        bandwidth: Optional[int] = None,
        spreading_factor: Optional[int] = None,
        coding_rate: Optional[int] = None,
    ) -> bool:
        """Reconfigure LoRa parameters without restarting the radio.

        Awaits any in-flight TX by taking ``_tx_lock`` and holds it for the
        retune, so no TX can start mid-reconfigure and the event loop keeps
        running while it waits. Omitted parameters keep their current value.
        Returns False when not initialised or when the TX does not finish
        within ``CONFIGURE_TX_WAIT_SECONDS``.
        """
        if not self._initialized or self.lora is None:
            logger.error("Cannot configure radio: not initialised")
            return False
        # A direct call is a newer request than any retune still queued behind
        # the TX (that queued task is itself a call to this method).
        if self._pending_configure is not asyncio.current_task():
            self._supersede_pending_configure()
        try:
            await asyncio.wait_for(self._tx_lock.acquire(), timeout=self.CONFIGURE_TX_WAIT_SECONDS)
        except asyncio.TimeoutError:
            logger.error(
                "configure_radio: TX did not complete within %.0fs",
                self.CONFIGURE_TX_WAIT_SECONDS,
            )
            return False
        superseded = getattr(self, "_superseded_configures", None)
        if superseded is not None and asyncio.current_task() in superseded:
            self._tx_lock.release()
            raise asyncio.CancelledError()
        try:
            if not self._initialized or self.lora is None:
                return False
            return self._apply_radio_params(
                *self._resolve_radio_params(frequency, bandwidth, spreading_factor, coding_rate)
            )
        finally:
            self._tx_lock.release()

    def configure_radio(
        self,
        frequency: Optional[int] = None,
        bandwidth: Optional[int] = None,
        spreading_factor: Optional[int] = None,
        coding_rate: Optional[int] = None,
    ) -> bool:
        """Synchronous reconfigure; prefer :meth:`configure_radio_async` from a coroutine.

        ``_tx_lock`` is an asyncio lock, so this never waits for it by blocking:

        - on the event-loop thread with no TX in flight, the retune runs at once
          (nothing else can start a TX while this code runs);
        - on the event-loop thread during a TX, the retune is scheduled to run
          as soon as the TX releases the radio and True is returned: the
          request is queued, not dropped, and a later reconfigure supersedes it;
        - from another thread or another event loop (e.g. a web handler), it runs
          on the radio's loop and this call waits for the result;
        - when the radio's loop is not running, it runs directly.

        A queued retune that later fails is logged; :attr:`pending_configure`
        lets a caller follow it.
        """
        if not self._initialized or self.lora is None:
            logger.error("Cannot configure radio: not initialised")
            return False
        params = (frequency, bandwidth, spreading_factor, coding_rate)

        try:
            running = asyncio.get_running_loop()
        except RuntimeError:
            running = None

        loop = self._event_loop
        # Only the radio's own loop may touch it without taking the TX lock: a
        # coroutine on some other loop is as foreign as a worker thread.
        if running is not None and (loop is None or running is loop):
            self._supersede_pending_configure()
            if not self._tx_lock.locked():
                return self._apply_radio_params(*self._resolve_radio_params(*params))
            logger.info("configure_radio: TX in progress; retuning once it completes")
            task = running.create_task(self.configure_radio_async(*params))
            task.add_done_callback(self._on_queued_configure_done)
            self._pending_configure = task
            return True

        if loop is not None and loop.is_running():
            coro = self.configure_radio_async(*params)
            try:
                future = asyncio.run_coroutine_threadsafe(coro, loop)
            except RuntimeError as e:  # the loop closed under us
                coro.close()
                logger.error("configure_radio: radio event loop unavailable: %s", e)
                return False
            try:
                return future.result(timeout=self.CONFIGURE_TX_WAIT_SECONDS + 2.0)
            except concurrent.futures.TimeoutError:
                future.cancel()
                logger.error("configure_radio: timed out waiting for the radio's event loop")
                return False

        # No loop anywhere: nothing can be holding the asyncio TX lock.
        return self._apply_radio_params(*self._resolve_radio_params(*params))

    def get_status(self) -> dict:
        """Get radio status information"""
        status = {
            "initialized": self._initialized,
            "frequency": self.frequency,
            "tx_power": self.tx_power,
            "spreading_factor": self.spreading_factor,
            "bandwidth": self.bandwidth,
            "coding_rate": self.coding_rate,
            "last_rssi": self.last_rssi,
            "last_snr": self.last_snr,
            "last_signal_rssi": self.last_signal_rssi,
            "crc_error_count": self.crc_error_count,
        }

        if self._initialized and self.lora:
            try:
                # Add hardware-specific status if available
                status["hardware_ready"] = True
            except Exception as e:
                logger.debug(f"Could not get hardware status: {e}")
                status["hardware_ready"] = False

        return status

    def set_custom_cad_thresholds(self, peak: int, min_val: int) -> None:
        """Set custom CAD thresholds that override the defaults.

        Args:
            peak: CAD detection peak threshold (0-255)
            min_val: CAD detection minimum threshold (0-255)
        """
        if not (0 <= peak <= 255) or not (0 <= min_val <= 255):
            raise ValueError("CAD thresholds must be between 0 and 255")

        self._custom_cad_peak = peak
        self._custom_cad_min = min_val
        logger.info(f"[CAD] Custom thresholds set: peak={peak}, min={min_val}")

    def clear_custom_cad_thresholds(self) -> None:
        """Clear custom CAD thresholds and revert to defaults."""
        self._custom_cad_peak = None
        self._custom_cad_min = None
        logger.info("[CAD] Custom thresholds cleared, reverting to defaults")

    def set_custom_cad_symbol_num(self, cad_symbol_num: int) -> None:
        """Set custom CAD symbol count that overrides the default runtime value."""
        if cad_symbol_num not in {1, 2, 4, 8, 16}:
            raise ValueError("cad_symbol_num must be one of: 1, 2, 4, 8, 16")
        self._custom_cad_symbol_num = int(cad_symbol_num)
        logger.info("[CAD] Custom symbol count set: symbols=%s", self._custom_cad_symbol_num)

    def _get_thresholds_for_current_settings(self) -> tuple[int, int]:
        """Fetch CAD thresholds for the current spreading factor.
        Returns (cadDetPeak, cadDetMin).
        """
        # Use custom thresholds if set
        if self._custom_cad_peak is not None and self._custom_cad_min is not None:
            return (self._custom_cad_peak, self._custom_cad_min)

        # Default CAD thresholds by SF (based on Semtech TR013 recommendations)
        DEFAULT_CAD_THRESHOLDS = {
            7: (22, 10),
            8: (22, 10),
            9: (24, 10),
            10: (25, 10),
            11: (26, 10),
            12: (30, 10),
        }

        # Fall back to SF7 values if unknown
        return DEFAULT_CAD_THRESHOLDS.get(self.spreading_factor, (22, 10))

    def _resolve_cad_symbol_constant(self, cad_symbol_num: int) -> int:
        symbol_map = {
            1: self.lora.CAD_ON_1_SYMB,
            2: self.lora.CAD_ON_2_SYMB,
            4: self.lora.CAD_ON_4_SYMB,
            8: self.lora.CAD_ON_8_SYMB,
            16: self.lora.CAD_ON_16_SYMB,
        }
        if cad_symbol_num not in symbol_map:
            raise ValueError("cad_symbol_num must be one of: 1, 2, 4, 8, 16")
        return symbol_map[cad_symbol_num]

    def _max_reception_seconds(self) -> float:
        """Worst-case max-size packet airtime + 50%.

        Once a header is seen (MeshCore: _maxPayloadMillis).
        """
        final_timeout_ms, _ = self._calculate_tx_timeout(255)
        # _calculate_tx_timeout returns airtime + 1000 ms margin.
        return max(0.5, (final_timeout_ms - 1000) * 1.5 / 1000.0)

    def _max_preamble_seconds(self) -> float:
        """Preamble-to-header-valid latency bound.

        Recomputed live from SF/BW/CR (MeshCore: _preambleMillis).
        """
        preamble_only_ms = calculate_lora_airtime_ms(
            0,
            self.spreading_factor,
            int(self.bandwidth),
            self.coding_rate,
            self.preamble_length,
        )
        return max(0.05, preamble_only_ms * 1.5 / 1000.0)

    def is_receiving_packet(self) -> bool:
        """True while the chip reported an in-progress reception.

        Passive and free: reads the software latch fed by the interrupt
        handler (preamble / sync word / header IRQs), so the TX path can
        detect a busy channel without touching the radio — a CAD scan drops
        to standby first, which aborts the reception it is probing for, and
        CAD's 2-symbol scan is unreliable mid-payload anyway. Parity with
        MeshCore CustomSX1262::isReceiving().
        """
        started = self._rx_activity_at
        if started <= 0:
            return False
        has_header = self._rx_header_at > 0
        bound = self._max_reception_seconds() if has_header else self._max_preamble_seconds()
        elapsed = time.monotonic() - started
        if elapsed > bound:
            logger.debug(
                f"Reception latch expired ({'header' if has_header else 'preamble'} phase, "
                f"{elapsed * 1000:.0f}ms > {bound * 1000:.0f}ms bound)"
            )
            self._rx_activity_at = 0.0
            self._rx_header_at = 0.0
            return False
        return True

    async def perform_cad(
        self,
        det_peak: Optional[int] = None,
        det_min: Optional[int] = None,
        timeout: float = 1.0,
        calibration: bool = False,
        cad_symbol_num: Optional[int] = None,
        respect_tx_lock: bool = True,
    ) -> Union[bool, dict]:
        """
        Perform Channel Activity Detection (CAD).
        If calibration=True, uses provided thresholds and returns info.
        If calibration=False, uses pre-calibrated/default thresholds.

        Returns:
            bool: Channel activity detected (when calibration=False)
            dict: Calibration data (when calibration=True)
        """
        if not self._initialized:
            raise RuntimeError("Radio not initialized")

        if not self.lora:
            raise RuntimeError("LoRa radio object not available")

        # Choose thresholds
        if det_peak is None or det_min is None:
            det_peak, det_min = self._get_thresholds_for_current_settings()
        if not (0 <= int(det_peak) <= 255 and 0 <= int(det_min) <= 255):
            raise ValueError("CAD thresholds must be between 0 and 255")
        if cad_symbol_num is None:
            cad_symbol_num = self._custom_cad_symbol_num or 2
        cad_symbol_num = int(cad_symbol_num)
        acquired_tx_lock = False
        try:
            cad_symbol_constant = self._resolve_cad_symbol_constant(cad_symbol_num)

            if respect_tx_lock:
                try:
                    await asyncio.wait_for(
                        self._tx_lock.acquire(),
                        timeout=max(0.1, float(timeout) + 0.25),
                    )
                    acquired_tx_lock = True
                except asyncio.TimeoutError:
                    if logger.isEnabledFor(TRACE_LEVEL):
                        logger.log(
                            TRACE_LEVEL,
                            "[CAD] lock wait timeout mono=%.6f wait_limit_ms=%.1f "
                            "calibration=%s tx_lock=%s tx_buffer_busy=%s acquired=False",
                            time.monotonic(),
                            max(0.1, float(timeout) + 0.25) * 1000,
                            calibration,
                            self._tx_lock.locked(),
                            self._tx_buffer_busy,
                        )
                    if calibration:
                        return {
                            "frequency": self.frequency,
                            "sf": self.spreading_factor,
                            "bw": self.bandwidth,
                            "det_peak": det_peak,
                            "det_min": det_min,
                            "cad_symbol_num": cad_symbol_num,
                            "detected": False,
                            "cad_done": False,
                            "timestamp": time.time(),
                            "error": "cad_waited_for_tx_lock_timeout",
                        }
                    raise TimeoutError("CAD could not acquire the TX lock")

            await self._drain_pending_rx_irq_before_buffer_reuse()
            # Critical sequence to prevent interrupt race conditions during CAD

            # Step 1: Put radio in standby mode before CAD configuration
            self.lora.setStandby(self.lora.STANDBY_RC)
            if (
                getattr(self._gpio_manager, "_backend", None) == "periphery"
                and self.busy_pin is not None
                and self.busy_pin >= 0
            ):
                if not await self._wait_for_radio_ready(5.0):
                    raise TimeoutError("CAD standby BUSY did not clear within 5 seconds")
                # Preserve queued IRQ dispatch before clearing flags or reusing RX data.
                await asyncio.sleep(0)
                await self._drain_pending_rx_irq_before_buffer_reuse()
            else:
                # Polling/USB backends can cache BUSY; retain their settling margin.
                await asyncio.sleep(self.RADIO_TIMING_DELAY)

            # Step 2: Clear any existing interrupt flags
            existing_irq = self.lora.getIrqStatus()
            if existing_irq != 0:
                self.lora.clearIrqStatus(existing_irq)
                await asyncio.sleep(0.01)  # Wait for IRQ pin to go LOW after clearing

            # Step 2.5: Verify IRQ pin is LOW after clearing interrupts
            # If it's HIGH, we need to clear again
            for retry in range(3):
                irq_pin_state = self._gpio_manager.read_pin(self.irq_pin_number)
                if not irq_pin_state:  # LOW is good
                    _trace(f"[CAD] IRQ pin is LOW after clear (retry {retry})")
                    break
                else:
                    logger.warning(
                        f"[CAD] IRQ pin still HIGH after clear, retrying (attempt {retry + 1}/3)"
                    )
                    self.lora.clearIrqStatus(0xFFFF)
                    await asyncio.sleep(0.01)
            else:
                logger.warning("[CAD] IRQ pin stuck HIGH, proceeding anyway")

            # Step 3: Clear the CAD event before configuring
            self._cad_event.clear()

            # Step 4: Configure CAD interrupts
            cad_mask = self.lora.IRQ_CAD_DONE | self.lora.IRQ_CAD_DETECTED
            self.lora.setDioIrqParams(cad_mask, cad_mask, self.lora.IRQ_NONE, self.lora.IRQ_NONE)
            await asyncio.sleep(0.001)  # Let interrupt config settle

            # Step 5: Configure CAD parameters
            ldro = lora_ldro_enabled(self.spreading_factor, self.bandwidth)
            self.lora.setLoRaModulation(
                self.spreading_factor, self.bandwidth, self.coding_rate, ldro
            )
            self.lora.setCadParams(
                cad_symbol_constant,
                det_peak,
                det_min,
                self.lora.CAD_EXIT_STDBY,  # exit to standby
                0,  # no timeout
            )

            # Step 6: Prime the IRQ pin state before starting CAD.
            # This helps edge-detection/polling GPIO backends establish a baseline.
            _ = self._gpio_manager.read_pin(self.irq_pin_number)

            # Native periphery uses kernel edge events, not polling. Keep the
            # baseline guard for polling and unknown/external GPIO backends.
            # This is before SetCad; scan completion still comes from its IRQ.
            if getattr(self._gpio_manager, "_backend", None) != "periphery":
                await asyncio.sleep(0.02)  # one poll cycle

            # Step 7: Start CAD operation
            self.lora.setCad()

            # Give hardware time to start CAD and GPIO polling to detect state changes
            # Don't call getMode() or busyCheck() here - they hold the lock and prevent
            # GPIO polling from detecting the CAD completion interrupt
            await asyncio.sleep(
                0.01
            )  # 10ms should be enough for CAD to complete (~8ms for 2 symbols)

            _trace(
                f"[CAD] Operation started - checking channel with peak={det_peak}, min={det_min}"
            )

            current_irq = None
            try:
                await asyncio.wait_for(self._cad_event.wait(), timeout=timeout)
            except asyncio.TimeoutError:
                # Only the event wait belongs to this timeout handler. A BUSY
                # timeout from a subsequent SPI read must remain a hardware error.
                irq = self.lora.getIrqStatus()
                current_irq = irq
                if irq == 0xFFFF or not irq & self.lora.IRQ_CAD_DONE:
                    if irq != 0:
                        self.lora.clearIrqStatus(irq)
                    if calibration:
                        return {
                            "frequency": self.frequency,
                            "sf": self.spreading_factor,
                            "bw": self.bandwidth,
                            "det_peak": det_peak,
                            "det_min": det_min,
                            "cad_symbol_num": cad_symbol_num,
                            "detected": False,
                            "cad_done": False,
                            "timestamp": time.time(),
                            "irq_status": irq,
                            "timeout": True,
                        }
                    raise TimeoutError("CAD scan did not complete before timeout")
                _trace(f"[CAD] Completion found after missed event - IRQ status: 0x{irq:04X}")
            else:
                self._cad_event.clear()
                irq = self._last_cad_irq_status

            if irq == 0xFFFF or not irq & self.lora.IRQ_CAD_DONE:
                raise RuntimeError(f"CAD completion not confirmed: IRQ 0x{irq:04X}")
            detected = bool(irq & self.lora.IRQ_CAD_DETECTED)
            _trace(f"[CAD] Scan completed - IRQ status: 0x{irq:04X}")
            _trace(
                "[CAD] BUSY - channel activity detected"
                if detected
                else "[CAD] CLEAR - no channel activity detected"
            )

            # Preserve the normal IRQ clear; a late result was already read above.
            if current_irq is None:
                current_irq = self.lora.getIrqStatus()
            if current_irq != 0:
                self.lora.clearIrqStatus(current_irq)

            if calibration:
                return {
                    "frequency": self.frequency,
                    "sf": self.spreading_factor,
                    "bw": self.bandwidth,
                    "det_peak": det_peak,
                    "det_min": det_min,
                    "cad_symbol_num": cad_symbol_num,
                    "detected": detected,
                    "cad_done": True,
                    "timestamp": time.time(),
                    "irq_status": irq,
                }
            return detected

        except Exception as e:
            logger.error(f"[CAD] Scan failed: {e}")
            if calibration:
                return {
                    "frequency": self.frequency,
                    "sf": self.spreading_factor,
                    "bw": self.bandwidth,
                    "det_peak": det_peak,
                    "det_min": det_min,
                    "cad_symbol_num": cad_symbol_num,
                    "detected": False,
                    "cad_done": False,
                    "timestamp": time.time(),
                    "error": str(e),
                }
            else:
                raise
        finally:
            try:
                self.lora.clearIrqStatus(0xFFFF)

                self.lora.setStandby(self.lora.STANDBY_RC)
                # Subsequent SPI commands already gate on live BUSY for periphery.
                if getattr(self._gpio_manager, "_backend", None) != "periphery":
                    await asyncio.sleep(self.RADIO_TIMING_DELAY)

                self.lora.setDioIrqParams(
                    self.lora.IRQ_NONE,
                    self.lora.IRQ_NONE,
                    self.lora.IRQ_NONE,
                    self.lora.IRQ_NONE,
                )
                await asyncio.sleep(0.001)  # Let interrupt config settle

                self.lora.clearIrqStatus(0xFFFF)
                await asyncio.sleep(0.001)
                if acquired_tx_lock or not self._tx_lock.locked():
                    # request() arms RX IRQs only when we actually resume RX.
                    self.lora.request(self.lora.RX_CONTINUOUS)
                    await asyncio.sleep(
                        self.RADIO_TIMING_DELAY
                    )  # Give hardware time to enter RX mode
                else:
                    # TX still owns the radio: preserve routing without starting RX.
                    rx_mask = self._get_rx_irq_mask()
                    self.lora.setDioIrqParams(
                        rx_mask, rx_mask, self.lora.IRQ_NONE, self.lora.IRQ_NONE
                    )

                # Step 7: Final interrupt clear to start fresh
                self.lora.clearIrqStatus(0xFFFF)
                if acquired_tx_lock:
                    self._control_tx_rx_pins(tx_mode=False)
                    self._noise_floor = -120.0
                    self._num_floor_samples = 0
                    self._floor_sample_sum = 0.0
                    self._noise_floor_samples = []
            except Exception as e:
                logger.warning(f"[CAD] Failed to restore RX mode: {e}")
            finally:
                if acquired_tx_lock and self._tx_lock.locked():
                    self._tx_lock.release()

    async def measure_rssi_dwell(
        self,
        freq_hz: int,
        dwell_s: float = 0.4,
        sample_gap_s: float = 0.0007,
        settle_s: float = 0.02,
        respect_tx_lock: bool = True,
        lock_timeout: float = 5.0,
        cad_symbols: Optional[int] = None,
        cad_count: int = 0,
    ) -> dict:
        """
        Listen on one frequency and return every instantaneous RSSI sample heard.

        This is the measurement half of a spectrum sweep. The radio is retuned to
        freq_hz, put into RX_CONTINUOUS, and GetRssiInst is polled every
        sample_gap_s until dwell_s has elapsed. The samples come back raw so the
        caller can derive its own statistics; nothing is averaged here.

        The mesh is off the air for the dwell: the TX lock is held so the
        dispatcher cannot transmit on the wrong frequency, and the DIO IRQ routes
        are disabled so the interrupt handler does not fire on off-channel
        traffic. The original frequency and RX IRQ routes are restored in the
        finally block whatever happens, and self.frequency is never touched, so
        status readers keep reporting the configured mesh frequency throughout.

        Readings >= -1 dBm or <= -126 dBm are unsettled front-end or bus noise
        and are counted in `discarded` rather than returned.

        With cad_count > 0 the dwell ends with that many back-to-back CADs on the
        same channel (cad_symbols 1/2/4/8/16, default the radio's own setting)
        and adds a "cad" block: hits, the longest run of hits, and timeouts.

        Returns:
            dict: {"freq_hz", "dwell_s", "started_ts", "n", "samples", "discarded"}
                  on success, plus "cad" when requested, or {"error": <reason>}
                  if the radio could not be taken (for example, a transmit held
                  the lock past lock_timeout).
        """
        if not self._initialized:
            raise RuntimeError("Radio not initialized")

        if not self.lora:
            raise RuntimeError("LoRa radio object not available")

        if cad_count > 0:
            if cad_symbols is None:
                cad_symbols = self._custom_cad_symbol_num or 2
            cad_symbol_constant = self._resolve_cad_symbol_constant(int(cad_symbols))

        acquired_tx_lock = False
        if respect_tx_lock:
            try:
                await asyncio.wait_for(self._tx_lock.acquire(), timeout=lock_timeout)
                acquired_tx_lock = True
            except asyncio.TimeoutError:
                return {"error": "waited_for_tx_lock_timeout", "freq_hz": int(freq_hz)}

        original_freq = self.frequency
        samples: list[float] = []
        discarded = 0
        started_ts = time.time()

        try:
            # The RX buffer is about to be reused on another frequency: read out
            # a packet whose RX_DONE is latched first, the same as before a CAD.
            await self._drain_pending_rx_irq_before_buffer_reuse()
            self.lora.setStandby(self.lora.STANDBY_RC)
            await asyncio.sleep(self.RADIO_TIMING_DELAY)

            # Retune the chip directly. self.set_frequency would also update
            # self.frequency, which must keep reporting the mesh channel.
            self.lora.setFrequency(int(freq_hz))
            self._control_tx_rx_pins(tx_mode=False)
            self.lora.request(self.lora.RX_CONTINUOUS)
            # request() arms the full RX IRQ mask on its way into RX, so the
            # routes are quieted after it, not before: GetRssiInst needs the
            # chip in RX, and an off-channel preamble must not wake the handler
            # mid-dwell.
            self.lora.setDioIrqParams(
                self.lora.IRQ_NONE,
                self.lora.IRQ_NONE,
                self.lora.IRQ_NONE,
                self.lora.IRQ_NONE,
            )
            await asyncio.sleep(max(0.0, float(settle_s)))

            deadline = time.monotonic() + max(0.0, float(dwell_s))
            while time.monotonic() < deadline:
                raw = self.lora.getRssiInst()
                if raw is None:
                    discarded += 1
                else:
                    value = -(float(raw) / 2.0)
                    if value >= -1.0 or value <= -126.0:
                        discarded += 1
                    else:
                        samples.append(value)
                await asyncio.sleep(max(0.0, float(sample_gap_s)))

            result = {
                "freq_hz": int(freq_hz),
                "dwell_s": float(dwell_s),
                "started_ts": started_ts,
                "n": len(samples),
                "samples": samples,
                "discarded": discarded,
            }
            if cad_count > 0:
                result["cad"] = await self._cad_burst(
                    cad_symbol_constant, int(cad_symbols), int(cad_count)
                )
            return result
        finally:
            try:
                # Back to the mesh channel before the RX routes come up, so the
                # first packet the handler sees is on the right frequency; then
                # the same RX restore a transmit ends with.
                self.lora.setStandby(self.lora.STANDBY_RC)
                await asyncio.sleep(self.RADIO_TIMING_DELAY)
                self.lora.setFrequency(int(original_freq))
                if acquired_tx_lock or not self._tx_lock.locked():
                    await self._restore_rx_mode()
            except Exception as e:
                logger.warning(f"Failed to restore RX mode after RSSI dwell: {e}")
            finally:
                if acquired_tx_lock and self._tx_lock.locked():
                    self._tx_lock.release()

    async def _cad_burst(self, cad_symbol_constant: int, cad_symbols: int, cad_count: int) -> dict:
        """
        Run cad_count CADs on the channel the chip is tuned to now; the caller
        holds the lock and restores. Not perform_cad: its cleanup re-arms the RX
        routes on the current channel after every CAD.
        """
        det_peak, det_min = self._get_thresholds_for_current_settings()
        cad_mask = self.lora.IRQ_CAD_DONE | self.lora.IRQ_CAD_DETECTED
        self.lora.setStandby(self.lora.STANDBY_RC)
        await asyncio.sleep(self.RADIO_TIMING_DELAY)
        self.lora.clearIrqStatus(0xFFFF)
        self.lora.setDioIrqParams(cad_mask, cad_mask, self.lora.IRQ_NONE, self.lora.IRQ_NONE)
        self.lora.setCadParams(cad_symbol_constant, det_peak, det_min, self.lora.CAD_EXIT_STDBY, 0)

        hits = timeouts = run = longest = 0
        for _ in range(cad_count):
            _ = self._gpio_manager.read_pin(self.irq_pin_number)  # prime edge detection
            await asyncio.sleep(0.02)  # one poll cycle, as perform_cad does
            # Cleared last thing before the CAD starts, so a late interrupt from a
            # CAD that timed out cannot be taken for this one's answer.
            self._cad_event.clear()
            self.lora.setCad()
            try:
                await asyncio.wait_for(self._cad_event.wait(), timeout=self.CAD_BURST_TIMEOUT_S)
                detected = bool(self._last_cad_detected)
            except asyncio.TimeoutError:
                timeouts += 1
                detected = False
            if detected:
                hits += 1
                run += 1
                longest = max(longest, run)
            else:
                run = 0
            irq = self.lora.getIrqStatus()
            if irq:
                self.lora.clearIrqStatus(irq)

        _trace(f"[CAD] Burst done - {hits}/{cad_count} hits, run {longest}, {timeouts} timeouts")

        return {
            "symbols": int(cad_symbols),
            "n_cad": int(cad_count),
            "hits": hits,
            "longest_run": longest,
            "timeouts": timeouts,
            "det_peak": int(det_peak),
            "det_min": int(det_min),
            "sf": self.spreading_factor,
            "bw_hz": self.bandwidth,
        }

    def _bind_instance_spi_transport(self) -> None:
        """Attach a per-instance SPI transport when possible.

        Prefer an explicitly provided transport (multi-CH341). Else reuse a
        process-global SPI transport (legacy single CH341). Else create an
        SPIDevTransport owned by this radio.
        """
        import openhop_core.hardware.lora.LoRaRF.SX126x as sx126x_module

        if self._spi_transport is not None:
            # Caller-owned transport (e.g. one CH341SPITransport per radio).
            self.lora.set_spi_transport(self._spi_transport, owns=False)
            return

        global_spi = getattr(sx126x_module, "spi", None)
        # CH341 / custom transports expose transfer/xfer2 and are shared.
        if global_spi is not None and not hasattr(global_spi, "open"):
            # Unusual object; bind as shared.
            self.lora.set_spi_transport(global_spi, owns=False)
            self._spi_transport = global_spi
            return
        if global_spi is not None and type(global_spi).__name__ not in (
            "SpiDev",
            "FakeSpi",
        ):
            # Likely CH341SPITransport or similar injected transport.
            cls_name = type(global_spi).__name__
            if "CH341" in cls_name or hasattr(global_spi, "transfer"):
                self.lora.set_spi_transport(global_spi, owns=False)
                self._spi_transport = global_spi
                return

        # Default: dedicated spidev transport per radio instance.
        try:
            from .transports.spidev_transport import SPIDevTransport

            transport = SPIDevTransport()
            self.lora.set_spi_transport(transport, owns=True)
            self._spi_transport = transport
        except Exception as e:
            # spidev unavailable — fall back to module global SpiDev if present.
            logger.debug("Per-instance SPIDevTransport unavailable (%s); using module spi", e)
            if global_spi is not None:
                self.lora.set_spi_transport(global_spi, owns=False)
                self._spi_transport = global_spi

    def cleanup(self) -> None:
        """Clean up this radio instance's resources only."""
        self._shutting_down = True
        self._supersede_pending_configure()
        self._event_loop = None
        self._irq_recheck_loop = None
        self._interrupt_setup = False

        if hasattr(self, "_rx_irq_task") and self._rx_irq_task is not None:
            try:
                if not self._rx_irq_task.done():
                    self._rx_irq_task.cancel()
            except Exception as e:
                logger.debug(f"Could not cancel RX IRQ task during cleanup: {e}")

        if hasattr(self, "lora") and self.lora:
            try:
                self.lora.end()
            except Exception as e:
                logger.error(f"Error during cleanup: {e}")

        # Only tear down GPIO pins owned by this instance. Shared external
        # managers (CH341) must remain intact for any surviving radios.
        if hasattr(self, "_gpio_manager") and self._gpio_manager is not None:
            if getattr(self, "_owns_gpio_manager", False):
                self._gpio_manager.cleanup_all()
            else:
                # Best-effort release of pins this radio configured.
                owned_pins = {
                    self.irq_pin_number,
                    self.reset_pin,
                    self.busy_pin,
                    self.txen_pin,
                    self.rxen_pin,
                    self.txled_pin,
                    self.rxled_pin,
                    *list(getattr(self, "en_pins", []) or []),
                }
                if self.cs_pin != -1:
                    owned_pins.add(self.cs_pin)
                for pin in owned_pins:
                    if pin is None or pin == -1:
                        continue
                    try:
                        if hasattr(self._gpio_manager, "cleanup_pin"):
                            self._gpio_manager.cleanup_pin(pin)
                    except Exception:
                        logger.debug("Pin cleanup failed for %s", pin, exc_info=True)

        self._initialized = False

        SX1262Radio._active_instances.discard(self)
        if SX1262Radio._active_instance is self:
            SX1262Radio._active_instance = next(iter(SX1262Radio._active_instances), None)

    @classmethod
    def get_instance(cls, **kwargs):
        """Return a live instance or construct a new one."""
        if cls._active_instance is not None:
            return cls._active_instance
        if cls._active_instances:
            return next(iter(cls._active_instances))
        return cls(**kwargs)


# Factory function for easy instantiation
def create_sx1262_radio(**kwargs) -> SX1262Radio:
    """Create and initialize an SX1262 radio instance"""
    radio = SX1262Radio(**kwargs)
    if radio.begin():
        return radio
    else:
        raise RuntimeError("Failed to initialize SX1262 radio")
