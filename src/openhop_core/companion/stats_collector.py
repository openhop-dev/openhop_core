"""Packet and radio statistics collector for companion radio."""

from __future__ import annotations

import time

from .models import PacketStats


class StatsCollector:
    """Collects packet transmission/reception statistics.

    Tracks flood vs direct packet counts, errors, and uptime.
    Matches the firmware's statistics reporting via CMD_GET_STATS.
    """

    def __init__(self) -> None:
        self.packets = PacketStats()
        self._start_time = time.time()

    def record_tx(self, is_flood: bool) -> None:
        """Record a successful transmission."""
        if is_flood:
            self.packets.flood_tx += 1
        else:
            self.packets.direct_tx += 1

    def record_recv(self) -> None:
        """Record one frame received by the radio (firmware ``getPacketsRecv``).

        Counted for every reception, before parsing, blacklisting or duplicate
        filtering, so it includes repeats heard from several repeaters.
        """
        self.packets.recv += 1

    def record_rx(self, is_flood: bool) -> None:
        """Record a parsed received packet (firmware ``n_recv_flood``/``n_recv_direct``).

        Firmware counts these in ``Dispatcher::checkRecv`` before ``hasSeen``,
        so duplicates count too.
        """
        if is_flood:
            self.packets.flood_rx += 1
        else:
            self.packets.direct_rx += 1

    def record_tx_error(self) -> None:
        """Record a transmission error."""
        self.packets.tx_errors += 1

    def get_uptime_secs(self) -> int:
        """Return the number of seconds since the collector was created."""
        return int(time.time() - self._start_time)

    def get_totals(self) -> dict:
        """Return a summary of all statistics."""
        return {
            "flood_tx": self.packets.flood_tx,
            "flood_rx": self.packets.flood_rx,
            "direct_tx": self.packets.direct_tx,
            "direct_rx": self.packets.direct_rx,
            "tx_errors": self.packets.tx_errors,
            "total_tx": self.packets.flood_tx + self.packets.direct_tx,
            "total_rx": self.packets.flood_rx + self.packets.direct_rx,
            # CMD_GET_STATS packets frame fields (firmware radio-level counters).
            "recv": self.packets.recv,
            "sent": self.packets.flood_tx + self.packets.direct_tx,
            "uptime_secs": self.get_uptime_secs(),
        }

    def reset(self) -> None:
        """Reset all counters and restart uptime."""
        self.packets = PacketStats()
        self._start_time = time.time()
