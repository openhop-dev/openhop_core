"""
TCP LoRa Radio Driver for openhop_core

Implements the LoRaRadio interface using an openHop Modem in Wi-Fi/TCP
mode. Same binary protocol as USBLoRaRadio — only
the transport differs.

Drop-in replacement for SX1262Radio in openhop_core's hardware layer.

Default sync word is 0x12 (MeshCore private syncword), matching the
firmware default — change only if the deployment uses a custom value.

Usage:
    from openhop_core.hardware.tcp_radio import TCPLoRaRadio

    radio = TCPLoRaRadio(
        host="192.168.1.50",
        port=5055,
        token="",                # empty = no auth (matches firmware NVS)
        frequency=869618000,
        bandwidth=62500,
        spreading_factor=8,
        coding_rate=8,
        tx_power=22,
        sync_word=0x12,
        preamble_length=16,
    )
    radio.begin()
    radio.set_rx_callback(my_callback)
    await radio.send(packet_bytes)
"""

import asyncio
import logging
import random
import socket
import struct
import threading
import time
from typing import Optional

from .frame_rf_frontend import FrameRfControls
from .protocol_constants import (
    CMD_AUTH,
    CMD_AUTH_OK,
    CMD_CAD_PARAMS_RESP,
    CMD_CAD_REQUEST,
    CMD_CAD_RESP,
    CMD_CONFIG_RESP,
    CMD_ERROR,
    CMD_NOISE_REQ,
    CMD_NOISE_RESP,
    CMD_PING,
    CMD_PONG,
    CMD_RX_PACKET,
    CMD_RX_START,
    CMD_RX_STARTED,
    CMD_SET_CAD_PARAMS,
    CMD_SET_CONFIG,
    CMD_STATUS_REQ,
    CMD_STATUS_RESP,
    CMD_TX_DONE,
    CMD_TX_FAIL,
    CMD_TX_REQUEST,
    ERR_CHANNEL_BUSY,
    ERR_UNAUTHORIZED,
    MAX_LORA_PAYLOAD,
    PROTO_SYNC,
    RADIO_CONFIG_FMT,
    RADIO_CONFIG_SIZE,
    STATUS_RESP_FMT,
    STATUS_RESP_SIZE,
    build_cad_params_payload,
    build_frame,
    crc16_ccitt,
)
from .rx_delivery import RxCallback, deliver_rx_packet

logger = logging.getLogger("TCPLoRaRadio")


def _configure_socket_keepalive(sock: socket.socket) -> None:
    """Enable OS-level TCP keepalive and user timeout on the modem socket."""
    try:
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_KEEPALIVE, 1)
    except OSError as exc:
        logger.warning("Failed to enable SO_KEEPALIVE on modem socket: %s", exc)
        return

    idle_opt = getattr(socket, "TCP_KEEPIDLE", None)
    if idle_opt is None:
        # macOS exposes per-socket keepalive idle seconds as TCP_KEEPALIVE.
        idle_opt = getattr(socket, "TCP_KEEPALIVE", None)

    tcp_options = (
        (idle_opt, 15),
        (getattr(socket, "TCP_KEEPINTVL", None), 5),
        (getattr(socket, "TCP_KEEPCNT", None), 3),
        (getattr(socket, "TCP_USER_TIMEOUT", None), 15000),
    )
    for opt, value in tcp_options:
        if opt is None:
            continue
        try:
            sock.setsockopt(socket.IPPROTO_TCP, opt, value)
        except OSError as exc:
            logger.debug("Optional TCP socket option %s unsupported: %s", opt, exc)


# Import LoRaRadio base conditionally — allows standalone testing
try:
    from openhop_core.hardware.base import LoRaRadio

    _HAS_BASE = True
except ImportError:
    _HAS_BASE = False

if _HAS_BASE:

    class _RadioBase(LoRaRadio):
        pass

else:

    class _RadioBase:
        pass


class TCPLoRaRadio(_RadioBase, FrameRfControls):
    """TCP LoRa Radio — openhop_core LoRaRadio interface over Wi-Fi/TCP.

    Communicates with an openHop Modem in Wi-Fi STA mode. Provides the
    same interface as SX1262Radio and USBLoRaRadio
    for transparent integration with openhop_core.
    """

    def __init__(
        self,
        host: str,
        port: int = 5055,
        token: str = "",
        frequency: int = 869618000,
        bandwidth: int = 62500,
        spreading_factor: int = 8,
        coding_rate: int = 8,
        tx_power: int = 22,
        sync_word: int = 0x12,
        preamble_length: int = 16,
        lbt_enabled: bool = True,
        lbt_max_attempts: int = 5,
        lbt_max_wait_seconds: float = 4.0,
        lbt_retry_interval_ms: int = 200,
        connect_timeout: float = 5.0,
        radio_config: Optional[dict] = None,
    ):
        self.host = host
        self.port = port
        self.token = token or ""
        self.connect_timeout = connect_timeout

        # Radio config — matches SX1262Radio/USBLoRaRadio constructor params
        self.frequency = frequency
        self.bandwidth = bandwidth
        self.spreading_factor = spreading_factor
        self.coding_rate = coding_rate
        self.tx_power = tx_power
        self.tx_power_actual: Optional[int] = None
        self.sync_word = sync_word
        self.preamble_length = preamble_length

        # LBT (Listen Before Talk) via CAD, bounded in TIME rather than
        # attempts, so an occupation longer than the budget cannot leave two
        # neighbours forcing their TX in lockstep. Defaults match MeshCore
        # (4 s cap, 200 ms retry); the jitter keeps two nodes decorrelated.
        # lbt_max_attempts is accepted for call-site compatibility only.
        self.lbt_enabled = lbt_enabled
        self.lbt_max_attempts = lbt_max_attempts
        self.lbt_max_wait_seconds = max(0.5, float(lbt_max_wait_seconds))
        self.lbt_retry_interval_ms = max(20, int(lbt_retry_interval_ms))
        # Last CMD_ERROR code seen, so send() can tell a firmware-side
        # auto-CAD refusal (ERR_CHANNEL_BUSY) from a real TX failure.
        self._last_modem_error = None  # int error code, or None

        # State
        self._sock: Optional[socket.socket] = None
        self._sock_lock = threading.Lock()  # guards socket writes
        self._initialized = False
        self._rx_thread: Optional[threading.Thread] = None
        self._stop_event = threading.Event()
        self._event_loop: Optional[asyncio.AbstractEventLoop] = None
        # Serialize command/response transactions. Multiple callers can wait
        # for the same response command (notably consecutive CAD updates), and
        # the response-event map supports only one waiter per command byte.
        self._command_lock = asyncio.Lock()

        # Custom CAD thresholds. Set lazily by set_custom_cad_thresholds()
        # or perform_cad(det_peak=..., det_min=...); read by _reopen_socket
        # to re-push to the firmware after a reconnect, so they must exist
        # from construction time even when never customised.
        self._custom_cad_peak: Optional[int] = None
        self._custom_cad_min: Optional[int] = None
        self._custom_cad_symbol_num: Optional[int] = None

        # Signal metrics
        self.last_rssi: int = -99
        self.last_snr: float = 0.0
        self.last_signal_rssi: int = -99
        self._noise_floor: float = -99.0

        # RX callback
        self.rx_callback: Optional[RxCallback] = None

        # Response synchronization
        self._response_events: dict[int, asyncio.Event] = {}
        self._response_data: dict[int, Optional[bytes]] = {}
        self._response_lock = threading.Lock()

        # TX lock
        self._tx_lock = asyncio.Lock()

        # Consecutive command timeout tracking for half-open socket recovery
        self._consecutive_timeouts = 0
        self._max_consecutive_timeouts = 3

        # Stats
        self._tx_count = 0
        self._rx_count = 0
        self._crc_errors = 0
        self.crc_error_count = 0

        logger.info(
            f"TCPLoRaRadio configured: {host}:{port} "
            f"(auth={'token' if self.token else 'open'}), "
            f"freq={frequency / 1e6:.1f}MHz, sf={spreading_factor}, "
            f"bw={bandwidth / 1000:.0f}kHz, power={tx_power}dBm, "
            f"syncword=0x{sync_word:04X}"
        )
        self._init_rf_controls(radio_config)

    # ══════════════════════════════════════════════════════════
    # LoRaRadio interface
    # ══════════════════════════════════════════════════════════

    def _lbt_retry_delay_ms(self, deadline: float) -> float:
        """One short jittered LBT retry delay, clamped to the remaining budget."""
        delay_ms = self.lbt_retry_interval_ms * random.uniform(0.5, 1.5)
        remaining_ms = (deadline - time.monotonic()) * 1000.0
        return max(0.0, min(delay_ms, remaining_ms))

    def begin(self) -> bool:
        """Open TCP connection, authenticate (if token set), push config.

        If the initial connect/handshake fails, the radio is still marked
        initialised and the RX worker is started in deferred-connect mode —
        it will keep retrying the connection with exponential backoff until
        the modem appears. This lets the repeater's HTTP server / setup
        wizard come up even when the modem is offline or its host has not
        been set yet (e.g. placeholder hostname after a fresh install).
        """
        if self._initialized:
            return True

        connected = False
        try:
            self._sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            self._sock.settimeout(self.connect_timeout)
            self._sock.connect((self.host, self.port))
            # TCP_NODELAY mirrors the firmware side and avoids Nagle delay
            self._sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
            _configure_socket_keepalive(self._sock)
            self._consecutive_timeouts = 0
            logger.info(f"TCP connected to {self.host}:{self.port}")
            connected = True

            if self.token and not self._auth_sync(timeout=3.0):
                logger.error("Modem rejected AUTH token — entering deferred mode")
                self._close_sock()
                connected = False
            elif not self._ping_sync(timeout=3.0):
                logger.error("Modem not responding to PING — entering deferred mode")
                self._close_sock()
                connected = False
            elif not self._apply_config_sync():
                logger.error("Failed to configure radio — entering deferred mode")
                self._close_sock()
                connected = False
        except Exception as e:
            logger.warning(
                f"Could not reach modem at {self.host}:{self.port} ({e}); "
                f"starting in deferred-connect mode — RX worker will keep retrying"
            )
            self._close_sock()
            connected = False

        # Always start the RX worker. When connected it processes traffic
        # immediately; otherwise _reconnect_with_backoff drives reconnection
        # so the repeater UI can stay up while the user sets modem_tcp.host
        # via /api/setup_wizard or /api/update_radio_config.
        self._stop_event.clear()
        self._rx_thread = threading.Thread(target=self._rx_worker, daemon=True, name="tcp-lora-rx")
        self._rx_thread.start()

        self._initialized = True
        if connected:
            logger.info("TCPLoRaRadio initialized successfully")
        else:
            logger.info(
                "TCPLoRaRadio initialised in deferred-connect mode "
                "(no modem yet — radio commands will return None until reachable)"
            )
        return True

    def _gfsk_ready(self, *, duplex: bool) -> bool:
        return (not duplex or bool(self.token)) and self._rf_link_open()

    async def send(self, data: bytes) -> Optional[dict]:
        """Send a LoRa packet asynchronously with LBT (CAD)."""
        if not self._initialized:
            logger.error("Radio not initialized")
            return None

        async with self._tx_lock:
            if self._gfsk_session is not None:
                return None
            # Log taxonomy, shared with the SPI radio: [LBT] is the
            # listen-before-talk retry loop, [CAD] a single channel-activity
            # scan, [TX] the transmit path. A nominal TX logs two DEBUG lines
            # ("[LBT] Summary" and "[TX] Done"); contention adds bounded
            # DEBUG retries, anomalies log at WARNING, failed sends at ERROR.
            lbt_backoff_delays: list[int] = []

            # Bounded in TIME rather than attempts: short jittered retries run
            # for the whole budget. The deadline is shared with the
            # ERR_CHANNEL_BUSY retry below, so firmware-side auto-CAD refusals
            # draw from the same budget.
            lbt_deadline = time.monotonic() + self.lbt_max_wait_seconds
            cad_checks = 0
            modem_refusals = 0
            outcome = "clear" if self.lbt_enabled else "off"
            if self.lbt_enabled:
                while True:
                    remaining = lbt_deadline - time.monotonic()
                    if remaining <= 0:
                        outcome = "forced"
                        logger.warning(
                            f"[LBT] Budget exhausted ({self.lbt_max_wait_seconds:.1f}s) - "
                            "channel not confirmed clear, transmitting anyway"
                        )
                        break
                    cad_failed = False
                    try:
                        cad_checks += 1
                        channel_busy = await self._perform_cad(timeout=min(1.0, remaining))
                    except Exception as e:
                        cad_failed = True
                        channel_busy = True
                        logger.warning(f"[LBT] Channel check failed: {e}, retrying within budget")
                    if not channel_busy:
                        outcome = "clear"
                        break
                    if time.monotonic() >= lbt_deadline:
                        outcome = "forced"
                        logger.warning(
                            f"[LBT] Budget exhausted ({self.lbt_max_wait_seconds:.1f}s) - "
                            "channel not confirmed clear, transmitting anyway"
                        )
                        break
                    delay_ms = self._lbt_retry_delay_ms(lbt_deadline)
                    lbt_backoff_delays.append(round(delay_ms))
                    reason = "Channel check failed" if cad_failed else "Channel busy"
                    logger.debug(f"[LBT] {reason} - retrying in {delay_ms:.0f}ms")
                    await asyncio.sleep(delay_ms / 1000.0)

            try:
                while True:
                    self._last_modem_error = None
                    resp = await self._send_command(
                        CMD_TX_REQUEST,
                        data,
                        expect_cmd=CMD_TX_DONE,
                        timeout=10.0,
                    )
                    if resp is not None:
                        break
                    # Firmware-side auto-CAD (CMD_SET_AUTO_CAD) refuses a busy
                    # channel with ERR_CHANNEL_BUSY instead of trampling a
                    # neighbour. That is LBT feedback, not a failure: retry
                    # within the same time budget the host-side loop uses.
                    if (
                        self._last_modem_error == ERR_CHANNEL_BUSY
                        and time.monotonic() < lbt_deadline
                    ):
                        modem_refusals += 1
                        delay_ms = self._lbt_retry_delay_ms(lbt_deadline)
                        lbt_backoff_delays.append(round(delay_ms))
                        logger.debug(
                            f"[LBT] Modem reports channel busy - retrying TX in {delay_ms:.0f}ms"
                        )
                        await asyncio.sleep(delay_ms / 1000.0)
                        continue
                    if self._last_modem_error == ERR_CHANNEL_BUSY:
                        # Unlike the host-side loop there is nothing to force
                        # here: the modem is alive and refusing, not wedged.
                        outcome = "refused"
                        modem_refusals += 1
                        logger.warning("[LBT] Modem refused TX - channel busy for the whole budget")
                    break

                logger.debug(
                    f"[LBT] Summary: outcome={outcome} cad_checks={cad_checks} "
                    f"modem_refusals={modem_refusals} "
                    f"backoff_total={sum(lbt_backoff_delays):.0f}ms"
                )

                if resp is not None:
                    self._tx_count += 1
                    airtime_us = 0
                    if len(resp) >= 4:
                        airtime_us = struct.unpack("<I", resp[:4])[0]
                    airtime_ms = airtime_us / 1000.0

                    logger.debug(f"[TX] Done {len(data)}B airtime={airtime_ms:.0f}ms")

                    await self._send_command(
                        CMD_RX_START,
                        b"",
                        expect_cmd=CMD_RX_STARTED,
                        timeout=2.0,
                    )

                    return {
                        "airtime_ms": airtime_ms,
                        "lbt_attempts": len(lbt_backoff_delays),
                        "lbt_backoff_delays_ms": lbt_backoff_delays,
                        "lbt_channel_busy": len(lbt_backoff_delays) > 0,
                    }
                else:
                    logger.error("[TX] Failed - no TX_DONE response")
                    await self._send_command(
                        CMD_RX_START,
                        b"",
                        expect_cmd=CMD_RX_STARTED,
                        timeout=2.0,
                    )
                    return None

            except Exception as e:
                logger.error(f"[TX] Error: {e}")
                return None

    async def wait_for_rx(self) -> bytes:
        """Not used — packets arrive via set_rx_callback()."""
        raise NotImplementedError(
            "Use set_rx_callback(callback) to receive packets asynchronously."
        )

    def set_event_loop(self, loop) -> None:
        # Called by repeater.main so radio can schedule live config pushes.
        self._event_loop = loop

    def set_rx_callback(self, callback: Optional[RxCallback]) -> None:
        """Set RX callback — called by Dispatcher."""
        self.rx_callback = callback
        logger.info("RX callback registered")
        try:
            self._event_loop = asyncio.get_running_loop()
        except RuntimeError:
            pass

    def sleep(self):
        logger.debug("Sleep not applicable for TCP modem")

    def get_last_rssi(self) -> int:
        return self.last_rssi

    def get_last_snr(self) -> float:
        return self.last_snr

    def get_last_signal_rssi(self) -> int:
        return self.last_signal_rssi

    # ══════════════════════════════════════════════════════════
    # Extended interface
    # ══════════════════════════════════════════════════════════

    def check_radio_health(self) -> bool:
        if not self._initialized:
            return False

        if self._rx_thread is None or not self._rx_thread.is_alive():
            logger.warning("RX thread dead — restarting")
            self._stop_event.clear()
            self._rx_thread = threading.Thread(
                target=self._rx_worker, daemon=True, name="tcp-lora-rx"
            )
            self._rx_thread.start()
            return False

        if self._event_loop:
            self._event_loop.call_soon_threadsafe(
                lambda: self._event_loop.create_task(self._refresh_background_metrics())
            )
        return True

    def get_status(self) -> dict:
        return {
            "initialized": self._initialized,
            "frequency": self.frequency,
            "tx_power": self.tx_power_actual if self.tx_power_actual is not None else self.tx_power,
            "tx_power_requested": self.tx_power,
            "spreading_factor": self.spreading_factor,
            "bandwidth": self.bandwidth,
            "coding_rate": self.coding_rate,
            "last_rssi": self.last_rssi,
            "last_snr": self.last_snr,
            "last_signal_rssi": self.last_signal_rssi,
            "hardware_ready": self._initialized,
            "driver": "modem_tcp",
            "host": self.host,
            "port": self.port,
            "tx_count": self._tx_count,
            "rx_count": self._rx_count,
            "crc_errors": self._crc_errors,
            "crc_error_count": self.crc_error_count,
        }

    async def get_modem_status(self) -> Optional[dict]:
        resp = await self._send_command(
            CMD_STATUS_REQ,
            b"",
            expect_cmd=CMD_STATUS_RESP,
            timeout=2.0,
        )
        if resp and len(resp) >= STATUS_RESP_SIZE:
            fields = struct.unpack(STATUS_RESP_FMT, resp[:STATUS_RESP_SIZE])
            status = {
                "uptime_sec": fields[0],
                "rx_count": fields[1],
                "tx_count": fields[2],
                "crc_errors": fields[3],
                "last_rssi": fields[4],
                "last_snr": fields[5] / 10.0,
                "noise_floor": fields[6] / 10.0,
                "temp_c": fields[7],
                "radio_state": ["idle/rx", "tx", "error"][min(fields[8], 2)],
            }
            self._crc_errors = status["crc_errors"]
            self.crc_error_count = status["crc_errors"]
            return status
        return None

    async def _refresh_background_metrics(self) -> None:
        try:
            await self.refresh_noise_floor()
        except Exception as e:
            logger.debug(f"Noise-floor refresh failed: {e}")
        try:
            await self.get_modem_status()
        except Exception as e:
            logger.debug(f"Status refresh failed: {e}")

    def get_noise_floor(self) -> Optional[float]:
        if not self._initialized:
            return None
        if self._tx_lock.locked():
            return None
        return self._noise_floor

    async def refresh_noise_floor(self) -> Optional[float]:
        resp = await self._send_command(
            CMD_NOISE_REQ,
            b"",
            expect_cmd=CMD_NOISE_RESP,
            timeout=2.0,
        )
        if resp and len(resp) >= 2:
            nf_x10 = struct.unpack("<h", resp[:2])[0]
            self._noise_floor = nf_x10 / 10.0
            logger.debug(f"Noise floor: {self._noise_floor:.1f} dBm")
            return self._noise_floor
        return None

    async def perform_cad(
        self,
        det_peak: Optional[int] = None,
        det_min: Optional[int] = None,
        timeout: float = 1.0,
        calibration: bool = False,
        cad_symbol_num: Optional[int] = None,
    ) -> bool:
        """Public CAD interface compatible with sx1262_wrapper.perform_cad().

        When det_peak/det_min are supplied (e.g. by the repeater's CAD
        calibration tool), program the chip with those thresholds and the
        requested symbol count via CMD_SET_CAD_PARAMS before running the scan.
        """
        if cad_symbol_num is None:
            cad_symbol_num = self._custom_cad_symbol_num or 2
        cad_symbol_num = int(cad_symbol_num)

        if det_peak is not None and det_min is not None:
            new_peak = int(det_peak)
            new_min = int(det_min)
            # Skip the firmware roundtrip when all CAD parameters match the
            # previous call. Changing only symbol count must still be pushed.
            if (
                new_peak != self._custom_cad_peak
                or new_min != self._custom_cad_min
                or cad_symbol_num != self._custom_cad_symbol_num
            ):
                payload = build_cad_params_payload(cad_symbol_num, new_peak, new_min)
                await self._send_command(
                    CMD_SET_CAD_PARAMS,
                    payload,
                    expect_cmd=CMD_CAD_PARAMS_RESP,
                    timeout=2.0,
                )
                self._custom_cad_peak = new_peak
                self._custom_cad_min = new_min
                self._custom_cad_symbol_num = cad_symbol_num

        # Calibration engine passes 0.3s, which is tight for TCP transport
        # with the firmware's CAD-prime delay; floor it so the sweep gets
        # real samples instead of missing a response at the command deadline.
        effective = max(timeout, 0.6)
        return await self._perform_cad(effective)

    def cleanup(self):
        self._initialized = False
        self._stop_event.set()

        if self._rx_thread and self._rx_thread.is_alive():
            self._rx_thread.join(timeout=2.0)

        self._close_sock()
        self._rf_reconnecting = False
        logger.info("TCPLoRaRadio cleanup complete")

    # ══════════════════════════════════════════════════════════
    # Private — socket I/O
    # ══════════════════════════════════════════════════════════

    def _close_sock(self):
        self._rf_reconnecting = True
        self._rf_retire_link()
        sock = self._sock
        self._sock = None
        if sock is not None:
            try:
                sock.shutdown(socket.SHUT_RDWR)
            except Exception:
                pass
            try:
                sock.close()
            except Exception:
                pass

    def _sock_write(self, data: bytes):
        """Thread-safe write to the TCP socket."""
        with self._sock_lock:
            sock = self._sock
            if sock is None:
                raise ConnectionError("socket not open")
            sock.sendall(data)

    def _auth_sync(self, timeout: float = 3.0) -> bool:
        """Send CMD_AUTH with token payload, expect CMD_AUTH_OK."""
        frame = build_frame(CMD_AUTH, self.token.encode("utf-8"))
        self._sock_write(frame)

        deadline = time.time() + timeout
        while time.time() < deadline:
            resp = self._read_frame_sync(timeout=max(0.1, deadline - time.time()))
            if resp is None:
                continue
            cmd, payload = resp
            if cmd == CMD_AUTH_OK:
                logger.info("Modem accepted AUTH token")
                return True
            if cmd == CMD_ERROR:
                err = payload[0] if payload else 0xFF
                if err == ERR_UNAUTHORIZED:
                    logger.error("AUTH rejected: ERR_UNAUTHORIZED")
                    return False
                logger.warning(f"Unexpected error during AUTH: 0x{err:02X}")
            # Ignore other frames (e.g. broadcast RX) during auth handshake
        return False

    def _ping_sync(self, timeout: float = 3.0) -> bool:
        frame = build_frame(CMD_PING)
        self._sock_write(frame)

        deadline = time.time() + timeout
        while time.time() < deadline:
            resp = self._read_frame_sync(timeout=max(0.1, deadline - time.time()))
            if resp and resp[0] == CMD_PONG:
                logger.info("Modem PONG received — alive")
                return True
        return False

    def _record_config_response(self, payload: bytes) -> bool:
        """Record modem-reported power without overwriting the requested setting."""
        if len(payload) < RADIO_CONFIG_SIZE:
            logger.warning("Invalid CONFIG_RESP length: %d", len(payload))
            return False
        self.tx_power_actual = struct.unpack_from(RADIO_CONFIG_FMT, payload)[4]
        if self.tx_power_actual != self.tx_power:
            logger.info(
                "Modem TX power: %ddBm (requested %ddBm)", self.tx_power_actual, self.tx_power
            )
        return True

    def _apply_config_sync(self) -> bool:
        payload = struct.pack(
            RADIO_CONFIG_FMT,
            self.frequency,
            self.bandwidth,
            self.spreading_factor,
            self.coding_rate,
            self.tx_power,
            self.sync_word,
            self.preamble_length,
        )
        frame = build_frame(CMD_SET_CONFIG, payload)
        self._sock_write(frame)

        # The firmware may emit RX_PACKET broadcasts concurrently; filter by cmd.
        deadline = time.time() + 3.0
        while time.time() < deadline:
            resp = self._read_frame_sync(timeout=max(0.1, deadline - time.time()))
            if resp is None:
                continue
            cmd, payload = resp
            if cmd == CMD_CONFIG_RESP:
                if not self._record_config_response(payload):
                    return False
                logger.info(
                    f"Radio configured: {self.frequency / 1e6:.1f}MHz "
                    f"SF{self.spreading_factor} BW{self.bandwidth / 1000:.0f}kHz "
                    f"{self.tx_power_actual}dBm sync=0x{self.sync_word:04X} "
                    f"pre={self.preamble_length}"
                )
                if not self._apply_cad_config_sync():
                    logger.warning("Radio configured but cached CAD settings were not restored")
                self.apply_saved_rf_controls()
                return True
            if cmd == CMD_ERROR:
                err = payload[0] if payload else 0xFF
                logger.error(f"Config rejected by modem: error 0x{err:02X}")
                return False
            # Ignore RX_PACKET or other unrelated frames during config
        logger.error("No config response from modem")
        return False

    def _write_cad_frame_sync(self, payload: bytes) -> bool:
        """Push one complete CAD configuration before the RX worker handles responses."""
        self._sock_write(build_frame(CMD_SET_CAD_PARAMS, payload))
        deadline = time.time() + 3.0
        while time.time() < deadline:
            resp = self._read_frame_sync(timeout=max(0.1, deadline - time.time()))
            if resp is None:
                continue
            cmd, response_payload = resp
            if cmd == CMD_CAD_PARAMS_RESP:
                return True
            if cmd == CMD_ERROR:
                err = response_payload[0] if response_payload else 0xFF
                logger.error(f"CAD configuration rejected by modem: error 0x{err:02X}")
                return False
        logger.error("No CAD configuration response from modem")
        return False

    def _apply_cad_config_sync(self) -> bool:
        """Restore cached CAD settings during initial connect or reconnect."""
        if self._custom_cad_peak is None or self._custom_cad_min is None:
            return True
        payload = build_cad_params_payload(
            self._custom_cad_symbol_num or 2,
            self._custom_cad_peak,
            self._custom_cad_min,
        )
        return self._write_cad_frame_sync(payload)

    def _read_frame_sync(self, timeout: float = 2.0) -> Optional[tuple]:
        """Read one frame synchronously with a single timeout budget."""
        if self._sock is None:
            return None
        try:
            self._sock.settimeout(timeout)

            # Look for SYNC byte
            sync_found = False
            deadline = time.time() + timeout
            while time.time() < deadline:
                b = self._sock.recv(1)
                if not b:
                    return None
                if b[0] == PROTO_SYNC:
                    sync_found = True
                    break
            if not sync_found:
                return None

            # Header (cmd + len)
            hdr = b""
            while len(hdr) < 3:
                chunk = self._sock.recv(3 - len(hdr))
                if not chunk:
                    return None
                hdr += chunk

            cmd = hdr[0]
            length = struct.unpack("<H", hdr[1:3])[0]

            payload = b""
            while len(payload) < length:
                chunk = self._sock.recv(length - len(payload))
                if not chunk:
                    return None
                payload += chunk

            crc_bytes = b""
            while len(crc_bytes) < 2:
                chunk = self._sock.recv(2 - len(crc_bytes))
                if not chunk:
                    return None
                crc_bytes += chunk

            received_crc = struct.unpack("<H", crc_bytes)[0]
            computed_crc = crc16_ccitt(hdr + payload)
            if received_crc != computed_crc:
                logger.warning(f"CRC mismatch: recv=0x{received_crc:04X} comp=0x{computed_crc:04X}")
                return None
            return (cmd, payload)
        except socket.timeout:
            return None
        except (OSError, ConnectionError) as e:
            logger.warning(f"Socket read error: {e}")
            return None

    # ── RX background thread ─────────────────────────────────

    def _reopen_socket(self) -> bool:
        """Open a fresh TCP socket + auth + push config. Returns True on success.
        Does NOT start a new RX worker (we are already in one); does NOT flip
        self._initialized (the radio is still the same instance from the host's
        point of view). Used by _reconnect_with_backoff after a dropped link."""
        self._rf_reconnecting = True
        try:
            self._sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            self._sock.settimeout(self.connect_timeout)
            self._sock.connect((self.host, self.port))
            self._sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
            _configure_socket_keepalive(self._sock)
            self._consecutive_timeouts = 0
            logger.info(f"TCP re-connected to {self.host}:{self.port}")
            if self.token and not self._auth_sync(timeout=3.0):
                logger.error("Reconnect: AUTH rejected")
                self._close_sock()
                return False
            if not self._ping_sync(timeout=3.0):
                logger.error("Reconnect: PING failed")
                self._close_sock()
                return False
            if not self._apply_config_sync():
                logger.error("Reconnect: SET_CONFIG failed")
                self._close_sock()
                return False
            return True
        except Exception as e:
            logger.error(f"Reconnect socket open failed: {e}")
            self._close_sock()
            return False
        finally:
            self._rf_reconnecting = False

    def _reconnect_with_backoff(self) -> bool:
        """Exponential backoff (1, 2, 5, 10, 30 s) until socket is up or stop_event fires."""
        self._rf_reconnecting = True
        try:
            return self._reconnect_attempts_with_backoff()
        finally:
            self._rf_reconnecting = False

    def _reconnect_attempts_with_backoff(self) -> bool:
        for delay in (1.0, 2.0, 5.0, 10.0, 30.0):
            if self._stop_event.is_set():
                return False
            logger.info(f"Reconnect attempt in {delay:.0f}s…")
            if self._stop_event.wait(delay):
                return False
            if self._reopen_socket():
                return True
        # Last resort: keep trying at 30 s intervals forever.
        while not self._stop_event.is_set():
            if self._stop_event.wait(30.0):
                return False
            if self._reopen_socket():
                return True
        return False

    def _rx_worker(self):
        """Background thread: reads socket, dispatches RX packets and responses."""
        logger.debug("RX worker thread started")
        buf = bytearray()

        while not self._stop_event.is_set():
            try:
                sock = self._sock
                if sock is None:
                    # Deferred-connect mode: begin() couldn't reach the
                    # modem, so we drive the reconnect ourselves with the
                    # same exponential backoff used after a runtime drop.
                    # Returns False if stop_event fires while waiting.
                    buf.clear()
                    if not self._reconnect_with_backoff():
                        return
                    buf.clear()
                    continue

                # Short recv timeout so stop_event is honoured promptly
                try:
                    sock.settimeout(0.1)
                    chunk = sock.recv(4096)
                except socket.timeout:
                    continue
                except (OSError, ConnectionError) as e:
                    logger.error(f"Socket read error in RX worker: {e} — reconnecting")
                    self._close_sock()
                    buf.clear()
                    if not self._reconnect_with_backoff():
                        return
                    continue

                if not chunk:
                    # Remote closed — try to reopen instead of dying; the
                    # previous behaviour left tcp_radio permanently offline
                    # until systemctl restart (known_issue_tcp_no_reconnect).
                    logger.warning("TCP connection closed by peer — attempting reconnect")
                    self._close_sock()
                    buf.clear()
                    if self._reconnect_with_backoff():
                        continue
                    return

                buf.extend(chunk)

                # Parse complete frames from buffer
                while len(buf) >= 6:
                    sync_idx = buf.find(PROTO_SYNC)
                    if sync_idx < 0:
                        buf.clear()
                        break
                    if sync_idx > 0:
                        buf = buf[sync_idx:]

                    if len(buf) < 4:
                        break

                    cmd = buf[1]
                    length = buf[2] | (buf[3] << 8)
                    # Sanity-cap the LEN field. The largest legitimate frame
                    # is RX_PACKET (6 B header + MAX_LORA_PAYLOAD); anything
                    # bigger means we're parsing garbage from a desync.
                    # Drop the SYNC byte we just consumed and resync rather
                    # than waiting indefinitely for a phantom 64 KB frame.
                    if length > MAX_LORA_PAYLOAD + 32:
                        logger.warning(
                            f"RX frame LEN={length} exceeds sanity bound — "
                            f"dropping SYNC byte and resyncing"
                        )
                        buf = buf[1:]
                        continue
                    frame_size = 1 + 1 + 2 + length + 2

                    if len(buf) < frame_size:
                        break

                    hdr = bytes(buf[1:4])
                    payload = bytes(buf[4 : 4 + length])
                    crc_recv = buf[4 + length] | (buf[5 + length] << 8)
                    crc_comp = crc16_ccitt(hdr + payload)

                    buf = buf[frame_size:]

                    if crc_recv != crc_comp:
                        logger.warning(f"RX CRC mismatch, cmd=0x{cmd:02X}, dropping")
                        continue

                    self._dispatch_frame(cmd, payload)

            except Exception as e:
                logger.error(f"RX worker error: {e}")
                time.sleep(0.1)

        logger.debug("RX worker thread exiting")

    def _dispatch_frame(self, cmd: int, payload: bytes):
        """Route a received frame."""
        # Any valid CRC-checked frame from the modem proves the TCP link is alive.
        self._consecutive_timeouts = 0
        if self._dispatch_gfsk(cmd, payload):
            return

        if cmd == CMD_RX_PACKET:
            if len(payload) < 6:
                logger.warning(f"RX_PACKET too short: {len(payload)}B")
                return

            rssi = struct.unpack("<h", payload[0:2])[0]
            snr_x10 = struct.unpack("<h", payload[2:4])[0]
            signal_rssi = struct.unpack("<h", payload[4:6])[0]
            lora_data = payload[6:]

            self.last_rssi = rssi
            self.last_snr = snr_x10 / 10.0
            self.last_signal_rssi = signal_rssi
            self._rx_count += 1

            logger.debug(f"RX: {len(lora_data)}B RSSI={rssi}dBm SNR={snr_x10 / 10:.1f}dB")

            if self.rx_callback:
                if self._event_loop is None:
                    try:
                        self._event_loop = asyncio.get_event_loop()
                    except RuntimeError:
                        pass

                if self._event_loop and self._event_loop.is_running():
                    self._event_loop.call_soon_threadsafe(
                        deliver_rx_packet, self.rx_callback, lora_data, rssi, snr_x10 / 10.0
                    )
                else:
                    try:
                        deliver_rx_packet(self.rx_callback, lora_data, rssi, snr_x10 / 10.0)
                    except Exception as e:
                        logger.error(f"RX callback error: {e}")
            else:
                logger.warning("RX packet but no callback registered")

        elif cmd == CMD_ERROR:
            err_code = payload[0] if payload else 0xFF
            if err_code == ERR_CHANNEL_BUSY:
                # LBT feedback, not an anomaly: the send loop retries it.
                logger.debug(f"Modem error: 0x{err_code:02X} (channel busy)")
            else:
                logger.warning(f"Modem error: 0x{err_code:02X}")
            self._last_modem_error = err_code
            with self._response_lock:
                if self._deliver_waiting_frame(CMD_ERROR, payload):
                    pass
                elif self._rf_note_unsolicited(CMD_ERROR, payload):
                    pass
                else:
                    for evt_cmd, evt in list(self._response_events.items()):
                        self._response_data[evt_cmd] = None
                        if self._event_loop:
                            self._event_loop.call_soon_threadsafe(evt.set)

        elif cmd == CMD_TX_FAIL:
            # The TX request reached the radio but the chip never asserted
            # TX_DONE before the firmware's own timeout. Wake up whoever is
            # blocked on CMD_TX_DONE so the caller doesn't have to wait out
            # the full 10 s driver timeout.
            logger.warning("[TX] Modem TX_FAIL - radio did not assert TX_DONE")
            with self._response_lock:
                evt = self._response_events.get(CMD_TX_DONE)
                if evt is not None:
                    self._response_data[CMD_TX_DONE] = None
                    if self._event_loop:
                        self._event_loop.call_soon_threadsafe(evt.set)

        else:
            with self._response_lock:
                if not self._deliver_waiting_frame(cmd, payload):
                    self._rf_note_unsolicited(cmd, payload)

    # ── Async command/response ────────────────────────────────

    async def _send_command(
        self,
        cmd: int,
        payload: bytes,
        expect_cmd: int,
        timeout: float = 5.0,
    ) -> Optional[bytes]:
        deadline = time.monotonic() + timeout
        async with self._command_lock:
            remaining = deadline - time.monotonic()
            if remaining <= 0 or not await self._rf_wait_clean_async(remaining):
                return None
            if self._sock is None:
                return None
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                return None

            if self._event_loop is None:
                try:
                    self._event_loop = asyncio.get_running_loop()
                except RuntimeError:
                    pass

            evt = asyncio.Event()
            with self._response_lock:
                self._response_events[expect_cmd] = evt
                self._response_data.pop(expect_cmd, None)

            try:
                frame = build_frame(cmd, payload)
                try:
                    self._sock_write(frame)
                except (OSError, ConnectionError) as e:
                    logger.error(f"TCP write failed: {e} — closing socket for reconnect")
                    self._consecutive_timeouts = 0
                    self._close_sock()
                    return None

                try:
                    await asyncio.wait_for(evt.wait(), timeout=max(0, deadline - time.monotonic()))
                except asyncio.TimeoutError:
                    self._consecutive_timeouts += 1
                    logger.warning(f"Timeout: cmd=0x{cmd:02X} → expected 0x{expect_cmd:02X}")
                    if self._consecutive_timeouts >= self._max_consecutive_timeouts:
                        logger.error(
                            "Consecutive modem command timeouts (%d) — closing TCP socket "
                            "to force reconnect",
                            self._consecutive_timeouts,
                        )
                        self._consecutive_timeouts = 0
                        self._close_sock()
                    return None

                self._consecutive_timeouts = 0
                return self._response_data.get(expect_cmd)

            finally:
                with self._response_lock:
                    self._response_events.pop(expect_cmd, None)
                    self._response_data.pop(expect_cmd, None)

    async def _perform_cad(self, timeout: float = 1.0) -> bool:
        """Return whether CAD detected activity; raise if no scan result is available."""
        resp = await self._send_command(
            CMD_CAD_REQUEST,
            b"",
            expect_cmd=CMD_CAD_RESP,
            timeout=timeout,
        )
        if resp and len(resp) >= 1:
            busy = resp[0] != 0
            logger.debug(
                "[CAD] BUSY - channel activity detected"
                if busy
                else "[CAD] CLEAR - no channel activity detected"
            )
            return busy
        raise RuntimeError("CAD response missing or empty")

    # ── Config setters — live push to firmware ───────────────
    #
    # Callers (repeater HTTP UI) invoke these from threads that are not
    # the asyncio loop, so we bridge with run_coroutine_threadsafe().
    # Local state is always updated first; firmware ack is best-effort —
    # a timeout downgrades to False but keeps the in-memory state current
    # so the next begin()/_apply_config_sync will flush it.
    def _run_async_safe(self, coro, wait_timeout: float = 6.0):
        """Run *coro* on self._event_loop, whether we're on that loop or not.
        On-loop caller: schedule with ensure_future (fire-and-forget, logs in bg).
        Off-loop caller: block with run_coroutine_threadsafe and return its result.
        Returns True on success/scheduled, False on timeout/exception."""
        try:
            running = asyncio.get_running_loop()
        except RuntimeError:
            running = None
        if running is self._event_loop:
            # Same thread/loop — can't block; schedule and log outcome asynchronously.
            async def _bg():
                try:
                    res = await coro
                    logger.info(f"Async config push result: ok={res is not None}")
                except Exception as e:
                    logger.error(f"Async config push error: {e}", exc_info=True)

            asyncio.ensure_future(_bg())
            return True
        # Different thread — blocking wait is fine.
        try:
            fut = asyncio.run_coroutine_threadsafe(coro, self._event_loop)
            resp = fut.result(timeout=wait_timeout)
            return resp is not None
        except Exception as e:
            logger.error(f"Cross-thread config push error: {e}", exc_info=True)
            return False

    async def _send_config_live(self, payload: bytes):
        response = await self._send_command(
            CMD_SET_CONFIG, payload, expect_cmd=CMD_CONFIG_RESP, timeout=5.0
        )
        if response is None or not self._record_config_response(response):
            return None
        return response

    def _push_config_live(self, changed: str) -> bool:
        if not self._initialized:
            return True
        if self._event_loop is None or not self._event_loop.is_running():
            return True
        payload = struct.pack(
            RADIO_CONFIG_FMT,
            self.frequency,
            self.bandwidth,
            self.spreading_factor,
            self.coding_rate,
            self.tx_power,
            self.sync_word,
            self.preamble_length,
        )
        ok = self._run_async_safe(
            self._send_config_live(payload),
            wait_timeout=6.0,
        )
        logger.info(f"Live config push ({changed}): {'OK' if ok else 'FAILED'}")
        return ok

    def set_frequency(self, frequency: int) -> bool:
        self.frequency = frequency
        return self._push_config_live(f"freq={frequency}")

    def set_tx_power(self, power: int) -> bool:
        self.tx_power = power
        return self._push_config_live(f"power={power}")

    def set_spreading_factor(self, sf: int) -> bool:
        self.spreading_factor = sf
        return self._push_config_live(f"sf={sf}")

    def set_bandwidth(self, bw: int) -> bool:
        self.bandwidth = bw
        return self._push_config_live(f"bw={bw}")

    def set_coding_rate(self, cr: int) -> bool:
        self.coding_rate = cr
        return self._push_config_live(f"cr={cr}")

    def set_preamble_length(self, preamble: int) -> bool:
        self.preamble_length = preamble
        return self._push_config_live(f"preamble={preamble}")

    def set_sync_word(self, sync_word: int) -> bool:
        self.sync_word = sync_word
        return self._push_config_live(f"syncword=0x{sync_word:04X}")

    # CAD thresholds — v0.5.4 firmware exposes them via CMD_SET_CAD_PARAMS.
    # symNum=0x01 (2 symbols) and exitMode=0x00 (STDBY) match pymc_core SX1262 defaults.
    def set_tcp_target(
        self,
        host: Optional[str] = None,
        port: Optional[int] = None,
        token: Optional[str] = None,
    ) -> bool:
        """Change the modem TCP endpoint at runtime.

        Updates self.host/port/token in place, closes the current socket,
        and lets _rx_worker re-establish the connection via the existing
        backoff path. Returns True if any field actually changed.

        Use case: a fresh repeater install starts in deferred-connect mode
        with a placeholder host; the user supplies the real one later
        through a dedicated config panel, and we apply it without a
        service restart.
        """
        changed = []
        if host is not None and host != self.host:
            self.host = host
            changed.append(f"host={host}")
        if port is not None:
            try:
                p = int(port)
            except (TypeError, ValueError):
                p = self.port
            if p != self.port and 1 <= p <= 65535:
                self.port = p
                changed.append(f"port={p}")
        if token is not None and token != self.token:
            self.token = token
            changed.append("token=***")

        if not changed:
            return False

        logger.info(f"TCP target changed: {', '.join(changed)} — forcing reconnect")
        # Drop the socket; _rx_worker sees self._sock is None and runs
        # _reconnect_with_backoff against the new host/port.
        self._close_sock()
        return True

    def set_custom_cad_thresholds(self, peak: int, min_val: int) -> bool:
        if not (0 <= int(peak) <= 255) or not (0 <= int(min_val) <= 255):
            raise ValueError("CAD thresholds must be between 0 and 255")
        self._custom_cad_peak = int(peak)
        self._custom_cad_min = int(min_val)
        return self._push_cad_config_live()

    def _push_cad_config_live(self) -> bool:
        """Push the complete cached CAD tuple when the modem is connected."""
        if self._custom_cad_peak is None or self._custom_cad_min is None:
            return True
        if not self._initialized:
            return True
        if self._event_loop is None or not self._event_loop.is_running():
            return True
        payload = build_cad_params_payload(
            self._custom_cad_symbol_num or 2,
            self._custom_cad_peak,
            self._custom_cad_min,
        )
        ok = self._run_async_safe(
            self._send_command(
                CMD_SET_CAD_PARAMS, payload, expect_cmd=CMD_CAD_PARAMS_RESP, timeout=3.0
            ),
            wait_timeout=4.0,
        )
        logger.info(
            "[CAD] Settings pushed symbols=%s peak=%s min=%s: %s",
            self._custom_cad_symbol_num or 2,
            self._custom_cad_peak,
            self._custom_cad_min,
            "OK" if ok else "TIMEOUT",
        )
        return ok

    def set_custom_cad_symbol_num(self, cad_symbol_num: int) -> bool:
        """Cache and live-apply a validated CAD symbol count."""
        build_cad_params_payload(cad_symbol_num, 0, 0)
        self._custom_cad_symbol_num = int(cad_symbol_num)
        return self._push_cad_config_live()

    def clear_custom_cad_thresholds(self) -> None:
        self._custom_cad_peak = None
        self._custom_cad_min = None
        # Firmware retains last programmed values until reboot; explicit
        # reset would need a dedicated command — out of scope for v0.5.4.

    def __del__(self):
        try:
            self.cleanup()
        except Exception:
            pass
