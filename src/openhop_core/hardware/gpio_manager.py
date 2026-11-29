"""
GPIO Pin Manager for Linux SBCs
Manages GPIO pins abstraction using libgpiod's Linux GPIO character device
interface. Works on Raspberry Pi, Orange Pi, Luckfox, and other Linux SBCs.
"""

import glob
import logging
import sys
import threading
import time
from typing import Callable, Dict, Optional

try:
    import gpiod
    from gpiod.line import Bias, Direction, Edge, Value

    GPIOD_AVAILABLE = True
except Exception:
    gpiod = None
    Bias = Direction = Edge = Value = None
    GPIOD_AVAILABLE = False


class GPIOImportError(ImportError):
    """Raised when GPIO functionality is used without the gpiod library"""

    def __init__(self):
        super().__init__(
            "\n\nError: libgpiod (the 'gpiod' Python package) is required for GPIO management.\n"
            "━" * 60 + "\n"
            "This application requires GPIO hardware access which is only\n"
            "available on Linux-based systems (Raspberry Pi, Orange Pi, etc.)\n\n"
            "Reason: libgpiod uses Linux kernel interfaces that don't exist\n"
            "        on macOS or Windows.\n\n"
            "Solutions:\n"
            "   • Install it with: pip install 'gpiod>=2.4.0'\n"
            "   • Run this application on a Linux SBC\n"
            "━" * 60
        )


logger = logging.getLogger("GPIOPinManager")


def _gpiod_bias(bias: Optional[str]):
    """Translate python-periphery style bias names to libgpiod Bias values"""
    if Bias is None:
        return None
    return {
        "pull_up": Bias.PULL_UP,
        "pull_down": Bias.PULL_DOWN,
        "disabled": Bias.DISABLED,
    }.get(bias)


def _gpiod_edge(edge: Optional[str]):
    """Translate python-periphery style edge names to libgpiod Edge values"""
    if Edge is None:
        return None
    return {
        "rising": Edge.RISING,
        "falling": Edge.FALLING,
        "both": Edge.BOTH,
    }.get(edge)


class GpiodGPIO:
    """libgpiod-backed GPIO line.

    Exposes the subset of the python-periphery ``GPIO`` API that
    :class:`GPIOPinManager` relies on (``write``/``read``/``close``/
    ``direction``) plus the compatibility no-ops ``poll``/``read_event``.
    """

    def __init__(self, chip_path, lineoffset, direction, bias=None, edge=None):
        try:
            self._chip = gpiod.Chip(chip_path)
        except Exception as e:
            raise FileNotFoundError(f"gpiod Chip '{chip_path}' not found: {e}") from e

        self._offset = lineoffset
        self.direction = direction
        self._consumer = "openhop_core"
        self._request = None

        settings = {"direction": Direction.OUTPUT if direction == "out" else Direction.INPUT}
        bias_value = _gpiod_bias(bias)
        if bias_value is not None:
            settings["bias"] = bias_value
        edge_value = _gpiod_edge(edge)
        if edge_value is not None:
            settings["edge_detection"] = edge_value

        try:
            self._request = self._chip.request_lines(
                {lineoffset: gpiod.LineSettings(**settings)},
                consumer=self._consumer,
            )
        except Exception:
            self._chip.close()
            raise

    def write(self, value: bool) -> None:
        self._request.set_value(self._offset, Value.ACTIVE if value else Value.INACTIVE)

    def read(self) -> bool:
        return self._request.get_value(self._offset) == Value.ACTIVE

    def close(self) -> None:
        if self._request is not None:
            try:
                self._request.release()
            except Exception:
                pass
            self._request = None
        if self._chip is not None:
            try:
                self._chip.close()
            except Exception:
                pass
            self._chip = None

    def poll(self, timeout) -> bool:
        # Hardware edge events are not used: the manager detects interrupts by
        # polling for gpiod. Kept for interface compatibility.
        return False

    def read_event(self):
        return None


# Historical alias: the rest of the codebase (and external callers) instantiate
# ``GPIO`` from this module. With python-periphery dropped it now refers to the
# libgpiod wrapper.
GPIO = GpiodGPIO


class GPIOPinManager:
    """Manages GPIO pins abstraction using Linux GPIO character device interface"""

    def __init__(self, gpio_chip: str = "/dev/gpiochip0", backend: str = "auto"):
        """
        Initialize GPIO Pin Manager

        Args:
            gpio_chip: Path to GPIO chip device (default: /dev/gpiochip0)
                      Set to "auto" to auto-detect first available chip
            backend: kept for backwards compatibility; libgpiod is the only
                     supported backend ("auto" and "gpiod" are accepted)

        Raises:
            GPIOImportError: If libgpiod (the 'gpiod' package) is not available
        """
        if not GPIOD_AVAILABLE:
            raise GPIOImportError()

        if backend not in ("auto", "gpiod"):
            logger.warning(
                "GPIO backend %r is no longer supported; using libgpiod instead", backend
            )
        self._backend = "gpiod"

        self._gpio_chip = self._resolve_gpio_chip(gpio_chip)
        self._chip_line_counts: Dict[str, int] = {}
        self._pins: Dict[int, GPIO] = {}
        self._led_threads: Dict[int, threading.Thread] = {}  # Track active LED threads
        self._led_stop_events: Dict[int, threading.Event] = {}  # Stop events for LED threads
        self._input_callbacks: Dict[int, Callable] = {}  # Track input pin callbacks
        self._edge_threads: Dict[int, threading.Thread] = {}  # Track edge detection threads
        self._edge_stop_events: Dict[int, threading.Event] = {}  # Stop events for edge threads

        logger.debug(
            f"GPIO Manager initialized with chip: {self._gpio_chip} using backend: {self._backend}"
        )

    def _resolve_gpio_chip(self, gpio_chip: str) -> str:
        """Resolve GPIO chip path, auto-detecting if needed"""
        if gpio_chip == "auto":
            chips = sorted(glob.glob("/dev/gpiochip*"))
            if chips:
                logger.info(f"Auto-detected GPIO chips: {chips}, using {chips[0]}")
                return chips[0]
            else:
                logger.warning("No GPIO chips found, defaulting to /dev/gpiochip0")
                return "/dev/gpiochip0"
        return gpio_chip

    def _chip_num_lines(self, chip_path: str) -> int:
        """Number of GPIO lines on *chip_path*, as reported by libgpiod.

        The value is cached because it cannot change while the process runs.
        """
        if chip_path in self._chip_line_counts:
            return self._chip_line_counts[chip_path]

        num_lines = 0
        try:
            chip = gpiod.Chip(chip_path)
            try:
                num_lines = chip.get_info().num_lines
            finally:
                chip.close()
        except Exception as e:
            logger.debug("Could not read gpiochip info for %s: %s", chip_path, e)

        self._chip_line_counts[chip_path] = num_lines
        return num_lines

    def _ordered_chip_line_counts(self):
        """[(chip_path, num_lines), ...] for every /dev/gpiochip* device."""
        return [(path, self._chip_num_lines(path)) for path in sorted(glob.glob("/dev/gpiochip*"))]

    def _gpio_ref_for_pin(self, pin_number: int):
        """
        Resolve a configured pin number to a gpiochip path and line offset.

        Raspberry Pi style BCM numbers are line offsets on the default chip and
        keep working as before. Larger global GPIO numbers (common in
        Luckfox/Rockchip documentation) are mapped across the available chips
        using the real per-chip line count reported by libgpiod's ``get_info``,
        rather than assuming 32 lines per bank.
        """
        base_lines = self._chip_num_lines(self._gpio_chip)
        if base_lines and 0 <= pin_number < base_lines:
            return self._gpio_chip, pin_number

        remaining = pin_number
        for chip_path, num_lines in self._ordered_chip_line_counts():
            if num_lines <= 0:
                continue
            if remaining < num_lines:
                logger.debug(
                    "Mapped global GPIO %s to %s line %s", pin_number, chip_path, remaining
                )
                return chip_path, remaining
            remaining -= num_lines

        logger.warning(
            "GPIO %s falls outside all detected gpiochips; using %s line %s",
            pin_number,
            self._gpio_chip,
            pin_number,
        )
        return self._gpio_chip, pin_number

    def setup_output_pin(self, pin_number: int, initial_value: bool = False) -> bool:
        """
        Setup an output pin with initial value

        Args:
            pin_number: GPIO line number
            initial_value: Initial state (True=HIGH, False=LOW)
        """
        if pin_number == -1:
            return False

        try:
            # Close existing pin if already configured
            if pin_number in self._pins:
                self._pins[pin_number].close()
                del self._pins[pin_number]

            chip, line = self._gpio_ref_for_pin(pin_number)
            gpio = GPIO(chip, line, "out")
            gpio.write(initial_value)
            self._pins[pin_number] = gpio

            logger.debug(f"Output pin {pin_number} configured (initial={initial_value})")
            return True
        except Exception as e:
            error_msg = str(e).lower()
            if "busy" in error_msg or "device or resource busy" in error_msg:
                logger.error(f"GPIO pin {pin_number} is already in use by another process: {e}")
                print(f"\nFATAL: GPIO Pin {pin_number} is already in use")
                print("━" * 60)
                print("The pin is being used by another process.")
                print(f"\nDebug: sudo lsof /dev/gpiochip* | grep {pin_number}")
                print("\nThe system cannot function without GPIO access.")
                print("━" * 60)
                sys.exit(1)
            elif "permission denied" in error_msg:
                logger.error(f"Permission denied for GPIO pin {pin_number}: {e}")
                print(f"\nFATAL: Permission denied for GPIO pin {pin_number}")
                print("━" * 60)
                print("Solutions:")
                print("  • Add user to gpio group: sudo usermod -a -G gpio $USER")
                print("  • Then logout and login again")
                print("━" * 60)
                sys.exit(1)
            else:
                logger.error(
                    f"Failed to setup output pin {pin_number} on {self._gpio_chip} "
                    f"(backend={self._backend}): {e}"
                )
                print(
                    f"\nFATAL: Cannot setup GPIO pin {pin_number} on {self._gpio_chip} "
                    f"(backend={self._backend})"
                )
                print("━" * 60)
                print(f"Error: {e}")
                print("\nThe system cannot function without GPIO access.")
                print("━" * 60)
                sys.exit(1)

    def setup_input_pin(
        self,
        pin_number: int,
        pull_up: bool = False,
        callback: Optional[Callable] = None,
    ) -> bool:
        """
        Setup an input pin with optional callback using hardware edge detection

        Args:
            pin_number: GPIO line number
            pull_up: Enable pull-up resistor (not all chips support this)
            callback: Function to call on rising edge (hardware interrupt)
        """
        if pin_number == -1:
            return False

        try:
            # Close existing pin if already configured
            if pin_number in self._pins:
                self._pins[pin_number].close()
                del self._pins[pin_number]

            # Determine bias setting
            bias = "pull_up" if pull_up else "default"

            # Open the pin as input. libgpiod edge events are not used here, so
            # a plain input plus a polling thread handles interrupt callbacks.
            chip, line = self._gpio_ref_for_pin(pin_number)
            gpio = GPIO(chip, line, "in", bias=bias)
            self._pins[pin_number] = gpio
            if callback:
                self._input_callbacks[pin_number] = callback
                self._start_polling_detection(pin_number)

            logger.debug(
                f"Input pin {pin_number} configured "
                f"(pull_up={pull_up}, callback={callback is not None})"
            )
            return True
        except Exception as e:
            error_msg = str(e).lower()
            if "busy" in error_msg or "device or resource busy" in error_msg:
                logger.error(f"GPIO pin {pin_number} is already in use by another process: {e}")
                print(f"\nFATAL: GPIO Pin {pin_number} is already in use")
                print("━" * 60)
                print("The pin is being used by another process.")
                print(f"\nDebug: sudo lsof /dev/gpiochip* | grep {pin_number}")
                print("\nThe system cannot function without GPIO access.")
                print("━" * 60)
                sys.exit(1)
            elif "permission denied" in error_msg:
                logger.error(f"Permission denied for GPIO pin {pin_number}: {e}")
                print(f"\nFATAL: Permission denied for GPIO pin {pin_number}")
                print("━" * 60)
                print("Solutions:")
                print("  • Add user to gpio group: sudo usermod -a -G gpio $USER")
                print("  • Then logout and login again")
                print("━" * 60)
                sys.exit(1)
            else:
                logger.error(
                    f"Failed to setup input pin {pin_number} on {self._gpio_chip} "
                    f"(backend={self._backend}): {e}"
                )
                print(
                    f"\nFATAL: Cannot setup GPIO pin {pin_number} on {self._gpio_chip} "
                    f"(backend={self._backend})"
                )
                print("━" * 60)
                print(f"Error: {e}")
                print("\nThe system cannot function without GPIO access.")
                print("━" * 60)
                sys.exit(1)

    def setup_interrupt_pin(
        self,
        pin_number: int,
        pull_up: bool = False,
        callback: Optional[Callable] = None,
    ) -> Optional[GPIO]:
        """
        Setup an interrupt pin with edge detection (alias for setup_input_pin)

        Args:
            pin_number: GPIO line number
            pull_up: Enable pull-up resistor
            callback: Function to call on rising edge (hardware interrupt)

        Returns:
            GPIO object for direct access, or None on failure
        """
        if pin_number == -1:
            return None

        try:
            # Close existing pin if already configured
            if pin_number in self._pins:
                self._pins[pin_number].close()
                del self._pins[pin_number]

            # Determine bias setting
            bias = "pull_up" if pull_up else "default"

            # Open the pin as input. gpiod edge events are not used, so a
            # polling thread detects rising edges and fires the callback.
            chip, line = self._gpio_ref_for_pin(pin_number)
            gpio = GPIO(chip, line, "in", bias=bias)
            self._pins[pin_number] = gpio
            if callback:
                self._input_callbacks[pin_number] = callback
                self._start_polling_detection(pin_number)

            logger.debug(
                f"Interrupt pin {pin_number} configured "
                f"(pull_up={pull_up}, callback={callback is not None})"
            )
            return gpio
        except Exception as e:
            error_msg = str(e).lower()
            if "busy" in error_msg or "device or resource busy" in error_msg:
                print(f"\nFATAL: GPIO Pin {pin_number} is already in use")
                print("━" * 60)
                print("The pin is being used by another process.")
                print(f"\nDebug: sudo lsof /dev/gpiochip* | grep {pin_number}")
                print("\nThe system cannot function without GPIO access.")
                print("━" * 60)
                sys.exit(1)
            elif "permission denied" in error_msg:
                print(f"\nFATAL: Permission denied for GPIO pin {pin_number}")
                print("━" * 60)
                print("Solutions:")
                print("  • Add user to gpio group: sudo usermod -a -G gpio $USER")
                print("  • Then logout and login again")
                print("━" * 60)
                sys.exit(1)
            else:
                logger.error(
                    f"Failed to setup interrupt pin {pin_number} on {self._gpio_chip} "
                    f"(backend={self._backend}): {e}"
                )
                print(
                    f"\nFATAL: Cannot setup GPIO pin {pin_number} on {self._gpio_chip} "
                    f"(backend={self._backend})"
                )
                print("━" * 60)
                print(f"Error: {e}")
                print("\nThe system cannot function without GPIO access.")
                print("━" * 60)
                sys.exit(1)

    def _start_polling_detection(self, pin_number: int, interval: float = 0.02) -> None:
        """Start a polling thread to detect rising edges for GPIO lines."""
        stop_event = threading.Event()
        self._edge_stop_events[pin_number] = stop_event

        thread = threading.Thread(
            target=self._monitor_polling,
            args=(pin_number, stop_event, interval),
            daemon=True,
            name=f"GPIO-Poll-{pin_number}",
        )
        thread.start()
        self._edge_threads[pin_number] = thread
        logger.debug(
            f"Polling detection thread started for pin {pin_number} (interval={interval}s)"
        )

    def _monitor_polling(
        self, pin_number: int, stop_event: threading.Event, interval: float
    ) -> None:
        """Poll input state and invoke callback on rising edge (low->high)."""
        try:
            gpio = self._pins.get(pin_number)
            if not gpio:
                return

            # initialize last_state
            try:
                last_state = bool(gpio.read())
            except Exception:
                last_state = False

            while not stop_event.is_set() and pin_number in self._pins:
                try:
                    current = bool(self._pins[pin_number].read())
                    if current and not last_state:
                        callback = self._input_callbacks.get(pin_number)
                        if callback:
                            try:
                                callback()
                            except Exception:
                                pass
                    elif current and last_state:
                        # Recover when a brief LOW between polls is missed on gpiod polling.
                        logger.debug(
                            f"[GPIO] Pin {pin_number}: stuck-HIGH detected, resetting edge baseline"
                        )
                        last_state = False
                        time.sleep(interval)
                        continue
                    last_state = current
                    time.sleep(interval)
                except Exception:
                    if not stop_event.is_set():
                        time.sleep(0.1)

        except Exception as e:
            logger.error(f"Polling detection error for pin {pin_number}: {e}")

    def set_pin_high(self, pin_number: int) -> bool:
        """Set output pin to HIGH"""
        if pin_number in self._pins:
            try:
                gpio = self._pins[pin_number]
                if gpio.direction == "out":
                    gpio.write(True)
                    return True
                else:
                    logger.warning(f"Pin {pin_number} is not configured as output")
            except Exception as e:
                logger.warning(f"Failed to set pin {pin_number} HIGH: {e}")
        return False

    def set_pin_low(self, pin_number: int) -> bool:
        """Set output pin to LOW"""
        if pin_number in self._pins:
            try:
                gpio = self._pins[pin_number]
                if gpio.direction == "out":
                    gpio.write(False)
                    return True
                else:
                    logger.warning(f"Pin {pin_number} is not configured as output")
            except Exception as e:
                logger.warning(f"Failed to set pin {pin_number} LOW: {e}")
        return False

    def read_pin(self, pin_number: int) -> Optional[bool]:
        """
        Read current state of a pin

        Returns:
            True for HIGH, False for LOW, None if pin not configured or error
        """
        if pin_number in self._pins:
            try:
                return self._pins[pin_number].read()
            except Exception as e:
                logger.warning(f"Failed to read pin {pin_number}: {e}")
        return None

    def cleanup_pin(self, pin_number: int) -> None:
        """Clean up a specific pin"""
        # Stop any LED thread for this pin
        if pin_number in self._led_stop_events:
            self._led_stop_events[pin_number].set()
        if pin_number in self._led_threads:
            self._led_threads[pin_number].join(timeout=2.0)
            del self._led_threads[pin_number]
        if pin_number in self._led_stop_events:
            del self._led_stop_events[pin_number]

        # Stop any edge detection thread for this pin
        if pin_number in self._edge_stop_events:
            self._edge_stop_events[pin_number].set()
        if pin_number in self._edge_threads:
            self._edge_threads[pin_number].join(timeout=2.0)
            del self._edge_threads[pin_number]
        if pin_number in self._edge_stop_events:
            del self._edge_stop_events[pin_number]

        # Remove callback
        if pin_number in self._input_callbacks:
            del self._input_callbacks[pin_number]

        # Close GPIO pin
        if pin_number in self._pins:
            try:
                self._pins[pin_number].close()
                del self._pins[pin_number]
                logger.debug(f"Pin {pin_number} cleaned up")
            except Exception as e:
                logger.warning(f"Failed to cleanup pin {pin_number}: {e}")

    def cleanup_all(self) -> None:
        """Clean up all managed pins"""
        # Stop all LED threads
        for stop_event in self._led_stop_events.values():
            stop_event.set()
        for thread in self._led_threads.values():
            thread.join(timeout=2.0)
        self._led_threads.clear()
        self._led_stop_events.clear()

        # Stop all edge detection threads
        for stop_event in self._edge_stop_events.values():
            stop_event.set()
        for thread in self._edge_threads.values():
            thread.join(timeout=2.0)
        self._edge_threads.clear()
        self._edge_stop_events.clear()

        # Clear callbacks
        self._input_callbacks.clear()

        # Clean up all pins
        for pin_number in list(self._pins.keys()):
            try:
                self._pins[pin_number].close()
                del self._pins[pin_number]
            except Exception as e:
                logger.warning(f"Failed to cleanup pin {pin_number}: {e}")

        logger.debug("All GPIO pins cleaned up")

    def _led_blink_thread(
        self, pin_number: int, duration: float, stop_event: threading.Event
    ) -> None:
        """Internal thread function to blink LED for specified duration"""
        try:
            # Turn LED on
            self.set_pin_high(pin_number)
            logger.debug(f"LED {pin_number} turned ON for {duration}s")

            # Wait for duration or stop event
            stop_event.wait(timeout=duration)

            # Turn LED off
            self.set_pin_low(pin_number)
            logger.debug(f"LED {pin_number} turned OFF")

        except Exception as e:
            logger.warning(f"LED {pin_number} thread error: {e}")
            # Ensure LED is off on error
            try:
                self.set_pin_low(pin_number)
            except Exception:
                pass
        finally:
            # Remove from active threads
            if pin_number in self._led_threads:
                del self._led_threads[pin_number]
            if pin_number in self._led_stop_events:
                del self._led_stop_events[pin_number]

    def blink_led(self, pin_number: int, duration: float = 0.2) -> None:
        """
        Blink LED for specified duration (non-blocking)

        Args:
            pin_number: GPIO pin number for LED
            duration: How long to keep LED on (seconds, default: 0.2)
        """
        if pin_number == -1:
            return  # LED disabled

        if pin_number not in self._pins:
            logger.debug(f"LED pin {pin_number} not configured, skipping")
            return

        try:
            # Stop any existing LED thread for this pin
            if pin_number in self._led_stop_events:
                self._led_stop_events[pin_number].set()
            if pin_number in self._led_threads:
                self._led_threads[pin_number].join(timeout=0.1)

            # Start new LED thread
            stop_event = threading.Event()
            self._led_stop_events[pin_number] = stop_event

            thread = threading.Thread(
                target=self._led_blink_thread,
                args=(pin_number, duration, stop_event),
                daemon=True,
                name=f"GPIO-LED-{pin_number}",
            )
            thread.start()
            self._led_threads[pin_number] = thread

        except Exception as e:
            logger.warning(f"Failed to start LED thread for pin {pin_number}: {e}")
