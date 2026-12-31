"""Exclusive RX and opt-in duplex GFSK leases on an established frame modem link."""

import asyncio
import queue
import secrets
import struct
import time
from dataclasses import dataclass
from typing import Callable

from . import protocol_constants as w

ENTER, STATUS, RENEW, EXIT, STATE, RECEIVE, TX, RESULT = range(0xA0, 0xA8)
GFSK_PRESETS = {1: 433_175_000, 2: 864_100_000, 3: 915_000_000}
TTL_MS = 30000
# Span a latched SF7/BW62.5 header guard without overriding modem admission.
_ENTER_BACKOFF = (0.10, 0.20, 0.40, 0.80)
_ENTER_RETRY_WINDOW = 2.0


class GfskCommandRejected(RuntimeError):
    """An explicit one-byte modem refusal, not a timeout or a malformed reply."""

    def __init__(self, command: int, code: int, generation: int):
        self.command, self.code = command, code
        self.generation = generation
        self.restored = False
        super().__init__(f"Modem rejected GFSK command 0x{command:02X}: 0x{code:02X}")


@dataclass(frozen=True)
class GfskTxResult:
    """Local completion only. No assertion about an over-the-air response."""

    tag: int
    status: int
    rearm_us: int | None


class ModemGfskSession:
    """One fixed-preset borrow. All commands run on the driver's event loop."""

    def __init__(self, radio, *, duplex: bool, preset: int = 3):
        if type(preset) is not int or preset not in GFSK_PRESETS:
            raise ValueError("GFSK preset must be 1, 2 or 3")
        self._preset = preset
        self._duplex = duplex
        self._tx_failed = False
        self._last_tag = 0
        self._next_tx = 0.0
        self.radio = radio
        self.generation = radio._rf_generation
        self.cookie = struct.pack("<I", secrets.randbelow(0xFFFFFFFF) + 1)
        self._packets = queue.Queue(maxsize=32)
        self._lock = asyncio.Lock()
        self._renew_at = self._expires = 0.0
        self._config = None
        self._refusal: int | None = None
        self._entered = False

    @property
    def preset(self) -> int:
        """Modem preset ID selected for this session."""
        return self._preset

    @property
    def duplex(self) -> bool:
        """Whether this borrow requested TX as well as RX."""
        return self._duplex

    def _on_link(self) -> bool:
        return (
            self.radio._gfsk_session is self
            and self.generation == self.radio._rf_generation
            and self.radio._gfsk_ready(duplex=self.duplex)
        )

    def _check(self):
        if not self._on_link():
            raise RuntimeError("Modem GFSK session is no longer on its original link")

    async def _request(self, cmd, data=b"", expect=STATE, *, permitted=None):
        self._check()
        reply = await self.radio._rf_transact_async(
            cmd, data, expect, 2.0, generation=self.generation, permitted=permitted or self._on_link
        )
        self._check()
        if reply and reply[0] == w.CMD_ERROR and len(reply[1]) == 1:
            raise GfskCommandRejected(cmd, reply[1][0], self.generation)
        if not reply or reply[0] != expect:
            raise RuntimeError("Modem did not confirm GFSK command")
        return reply[1]

    async def _state(self, command, payload=b"", active=False, *, permitted=None):
        before = time.monotonic()
        data = await self._request(command, payload, permitted=permitted)
        if len(data) != 8:
            raise RuntimeError("Invalid modem GFSK status")
        version, mode, preset, features, left, _ = struct.unpack("<BBBBHH", data)
        if (version, mode, preset, features) != (
            1,
            int(active),
            self.preset if active else 0,
            3 if active and self.duplex else 1,
        ):
            raise RuntimeError("Unexpected modem receive mode")
        if not active and left:
            raise RuntimeError("Invalid idle deadline")
        if active:
            if not 20000 <= left <= TTL_MS:
                raise RuntimeError("Invalid GFSK session lifetime")
            self._expires = before + left / 1000
            self._renew_at = before + 10

    async def _enter(self, request: bytes, permitted: Callable[[], bool] | None) -> None:
        deadline = time.monotonic() + _ENTER_RETRY_WINDOW

        def may_enter():
            return (
                self._on_link()
                and not self.radio._stop_event.is_set()
                and time.monotonic() < deadline
                and (permitted is None or permitted())
            )

        def authorize_write():
            # Checked again after waiting for the command lock / executor.
            if not may_enter():
                return False
            self._refusal = None
            self._entered = True  # A partial write or lost reply must be reconciled.
            return True

        for delay in (*_ENTER_BACKOFF, None):
            if not may_enter():
                raise RuntimeError("Modem ENTER admission expired or cancelled")
            try:
                await self._state(ENTER, request, True, permitted=authorize_write)
                return
            except GfskCommandRejected as exc:
                self._entered = False
                self._refusal = exc.code
                if (
                    exc.code != w.ERR_CHANNEL_BUSY
                    or delay is None
                    or time.monotonic() + delay >= deadline
                ):
                    raise
                await asyncio.sleep(delay)
                if not may_enter():
                    raise
            except RuntimeError as exc:
                # If a retry was denied at the writer, the last definite
                # refusal still stands. Never do this for a partial write.
                if self._refusal is not None and self._on_link():
                    raise GfskCommandRejected(ENTER, self._refusal, self.generation) from exc
                raise

    async def open(self, *, permitted: Callable[[], bool] | None = None) -> "ModemGfskSession":
        async with self.radio._tx_lock:
            if not self.radio._gfsk_ready(duplex=self.duplex):
                raise RuntimeError("GFSK requires a live modem and authenticated TCP for duplex")
            if self.radio._gfsk_session is not None or not self.radio._initialized:
                raise RuntimeError("Modem unavailable or already borrowed")
            self.radio._gfsk_session = self
            try:
                caps = await self._request(w.CMD_GET_RF_CAPS, expect=w.CMD_RF_CAPS_RESP)
                if len(caps) == 4:
                    with self.radio._response_lock:
                        if self.generation == self.radio._rf_generation:
                            self.radio._rf_caps = int.from_bytes(caps, "little")
                mask = 0x30 if self.duplex else 0x10
                if len(caps) != 4 or caps[0] & mask != mask:
                    raise RuntimeError("Modem lacks requested GFSK capabilities")
                await self._state(STATUS)
                self._config = await self._request(w.CMD_GET_CONFIG, expect=w.CMD_CONFIG_RESP)
                if len(self._config) != w.RADIO_CONFIG_SIZE:
                    raise RuntimeError("Cannot snapshot LoRa configuration")
                request = struct.pack("<BBH", 1, self.preset, TTL_MS) + self.cookie
                await self._enter(request + (b"\x01" if self.duplex else b""), permitted)
                return self
            except BaseException as exc:
                try:
                    owned = self._on_link()
                    await self.close()
                    if isinstance(exc, GfskCommandRejected) and exc.command == ENTER:
                        exc.restored = owned and self.generation == self.radio._rf_generation
                except Exception:
                    # The caller must not report handback on an ambiguous link.
                    if self.generation == self.radio._rf_generation:
                        await asyncio.to_thread(self.radio.cleanup)
                raise

    def feed(self, payload: bytes) -> None:
        """RX worker: filter before buffering; never feed a GFSK frame to LoRa."""
        if (
            self._entered
            and self._on_link()
            and 7 <= len(payload) <= 261
            and payload[:4] == self.cookie
            and payload[5] == len(payload) - 6
        ):
            try:
                self._packets.put_nowait((bytes(payload[6:]), -payload[4] / 2))
            except queue.Full:
                pass  # bounded, never block the command-response reader

    async def _ensure_live(self):
        self._check()
        if time.monotonic() >= self._expires:
            raise RuntimeError("GFSK session expired")
        if time.monotonic() >= self._renew_at:
            await self._state(RENEW, self.cookie + struct.pack("<H", TTL_MS), True)

    async def transmit(
        self, packet: bytes, *, tag: int, permitted: Callable[[], bool] | None = None
    ) -> GfskTxResult:
        """Write one opaque packet; the RX worker keeps buffering during TX."""
        if not self.duplex:
            raise RuntimeError("GFSK session is receive only")
        if not isinstance(packet, bytes) or not 1 <= len(packet) <= 255:
            raise ValueError("Expected 1..255 bytes")
        async with self._lock:
            if self._tx_failed:
                raise RuntimeError("Previous GFSK TX was inconclusive; release the session")
            if type(tag) is not int or not self._last_tag < tag <= 65535:
                raise ValueError("Expected a strictly increasing nonzero uint16 tag")
            delay = self._next_tx - time.monotonic()
            if delay > 0:
                await asyncio.sleep(delay)
            await self._ensure_live()
            self._last_tag = tag
            header = self.cookie + struct.pack("<H", tag)
            # Consume the tag before dispatch. Cancellation/timeout may follow an
            # actual transmission. Never retry or send again on an ambiguous link.
            self._tx_failed = True

            def may_write():
                return (
                    self._on_link()
                    and time.monotonic() + 0.060 < self._expires
                    and (permitted is None or permitted())
                )

            reply = await self.radio._rf_transact_async(
                TX, header + packet, RESULT, 2.0, generation=self.generation, permitted=may_write
            )
            self._check()
            if not reply:
                raise RuntimeError("Missing GFSK completion; release the session")
            command, data = reply
            busy = (w.ERR_RADIO_BUSY, w.ERR_CHANNEL_BUSY)
            if command == w.CMD_ERROR and len(data) == 1 and data[0] in busy:
                status, elapsed = data[0], 0xFFFFFFFF
            elif command == RESULT and len(data) == 11 and data[:6] == header:
                status, elapsed = struct.unpack_from("<BI", data, 6)
                if status not in (0, *busy, w.ERR_TX_TIMEOUT, w.ERR_RADIO_FAULT):
                    raise RuntimeError("Unknown GFSK status")
            else:
                raise RuntimeError("Invalid GFSK completion")
            self._next_tx = time.monotonic() + 0.100
            self._tx_failed = status not in (0, *busy)
            return GfskTxResult(tag, status, None if elapsed == 0xFFFFFFFF else elapsed)

    async def receive(self, timeout: float = 0.2) -> tuple[bytes, float] | None:
        """Return (packet, RSSI dBm) or None. Only active polling renews the device TTL."""
        if not 0 <= timeout <= 1:
            raise ValueError("Receive timeout must be between 0 and 1 second")
        async with self._lock:
            await self._ensure_live()
            try:
                item = await asyncio.to_thread(self._packets.get, True, timeout)
            except queue.Empty:
                item = None
            self._check()
            return item

    async def close(self) -> None:
        """Exit explicitly and verify the original packed LoRa config before reuse."""
        async with self._lock:
            if self.radio._gfsk_session is not self:
                return
            try:
                if self._entered:
                    try:
                        await self._state(EXIT, self.cookie)
                    except RuntimeError:
                        # TTL expiry and a modem-side TX fault may have restored
                        # LoRa already. Require a fresh idle response on this link.
                        await self._state(STATUS)
                elif self._refusal is not None:
                    # A rejected ENTER never granted the cookie. Do not EXIT it.
                    await self._state(STATUS)
                if self._entered or self._refusal is not None:
                    if (
                        await self._request(w.CMD_GET_CONFIG, expect=w.CMD_CONFIG_RESP)
                        != self._config
                    ):
                        raise RuntimeError("Modem LoRa settings changed during handover")
            finally:
                self._entered = False
                self._refusal = None
                if self.radio._gfsk_session is self:
                    self.radio._gfsk_session = None
