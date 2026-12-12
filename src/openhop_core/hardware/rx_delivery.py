"""Hand a received frame to an RX callback together with its own signal metrics."""

import inspect
import logging
from threading import Lock
from typing import Callable, Optional, Union
from weakref import WeakValueDictionary

RxCallback = Union[Callable[[bytes], None], Callable[[bytes, int, float], None]]

logger = logging.getLogger(__name__)
_logged_fallbacks: WeakValueDictionary[int, Callable[..., None]] = WeakValueDictionary()
_logged_without_weakref: dict[int, Callable[..., None]] = {}
_fallback_lock = Lock()


def _log_data_only_callback(callback: Callable[..., None]) -> None:
    if not logger.isEnabledFor(logging.DEBUG):
        return

    key = id(callback)
    with _fallback_lock:
        if key in _logged_fallbacks or key in _logged_without_weakref:
            return
        try:
            _logged_fallbacks[key] = callback
        except TypeError:
            # Some callable objects cannot be weakly referenced. Keep those alive
            # so their IDs cannot be reused by another callback.
            _logged_without_weakref[key] = callback

    logger.debug("Delivering RX packets without RSSI/SNR to callback %r", callback)


def deliver_rx_packet(
    callback: Callable[..., None], data: bytes, rssi: Optional[int], snr: Optional[float]
) -> None:
    """Call ``callback(data, rssi, snr)``, or ``callback(data)`` if it takes only data.

    The Dispatcher and RFFabric accept per-packet ``rssi``/``snr``. Without them
    they read the radio's ``last_rssi``/``last_snr`` later, from the event loop,
    by which time the reader thread may have stored the next frame's values.

    Binding is checked before the call, so a TypeError raised inside the
    callback is not mistaken for a data-only signature and delivered twice.
    """
    try:
        inspect.signature(callback).bind(data, rssi, snr)
    except (TypeError, ValueError):
        _log_data_only_callback(callback)
        callback(data)
    else:
        callback(data, rssi, snr)
