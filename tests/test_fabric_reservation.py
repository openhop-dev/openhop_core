"""Exercise actual selector, callback and physical-send boundaries."""

import asyncio

import pytest

from openhop_core.rf_fabric import FabricRadio


class Endpoint:
    def __init__(self):
        self.sent = []
        self.checks = 0
        self.started = asyncio.Event()
        self.done = asyncio.Event()
        self.done.set()

    def set_rx_callback(self, callback):
        self.rx = callback

    async def send(self, data):
        self.sent.append(data)
        self.started.set()
        await self.done.wait()
        return {}

    def check_radio_health(self):
        self.checks += 1
        return True


@pytest.mark.asyncio
@pytest.mark.parametrize("pause_all", [False, True])
async def test_selective_pause_never_falls_back_or_replays_old_callbacks(pause_all):
    a, b = Endpoint(), Endpoint()
    stack = FabricRadio(radios=[(a, "a"), (b, "b")])
    f = stack.fabric
    got = []
    stack.set_rx_callback(lambda data: got.append(data))
    old = a.rx
    token = await f.reserve_radio("a", pause_all=pause_all)
    assert f.default_radio_id == "a" and list(f.radios) == ["a", "b"]
    assert await stack.send(b"default") is None
    assert await stack.send(b"explicit", radio_id="a") is None
    f.set_tx_selector(lambda data: "a")
    assert await stack.send(b"selector") is None
    old(b"late")
    assert not got
    assert f.check_radio_health() and a.checks == 0
    if pause_all:
        assert await stack.send(b"all", radio_id="b") is None
        assert b.rx is None and not b.sent and b.checks == 0
    else:
        b.rx(b"peer")
        assert got == [b"peer"]
        assert (await stack.send(b"peer", radio_id="b"))["radio_id"] == "b"
        assert b.sent == [b"peer"] and b.checks == 1
    assert not a.sent
    with pytest.raises(RuntimeError):
        await f.reserve_radio("b")
    with pytest.raises(RuntimeError):
        f.unregister_radio("a")
    f.arm()
    assert a.rx is None
    new = Endpoint()
    f.return_radio(token, new)
    old(b"stale")
    new.rx(b"new")
    assert got[-1] == b"new" and b"stale" not in got
    assert (await stack.send(b"restored"))["radio_id"] == "a" and new.sent == [b"restored"]
    with pytest.raises(RuntimeError):
        f.return_radio(token, a)


@pytest.mark.asyncio
async def test_drain_is_per_endpoint_and_timeout_rolls_back():
    a, b = Endpoint(), Endpoint()
    stack = FabricRadio(radios=[(a, "a"), (b, "b")])
    f = stack.fabric
    a.done.clear()
    tx = asyncio.create_task(stack.send(b"first"))
    await a.started.wait()
    try:
        token = await f.reserve_radio("b")
        f.return_radio(token)
        with pytest.raises(asyncio.TimeoutError):
            await asyncio.wait_for(f.reserve_radio("b", pause_all=True), 0.05)
        assert callable(a.rx) and callable(b.rx)
        wait = asyncio.create_task(f.reserve_radio("a"))
        await asyncio.sleep(0)
        assert not wait.done() and not tx.cancelled()
        assert await stack.send(b"late", radio_id="a") is None
        assert await stack.send(b"allowed", radio_id="b")
    finally:
        a.done.set()
        await tx
    token = await wait
    assert a.sent == [b"first"] and b.sent == [b"allowed"]
    f.return_radio(token)
    assert await stack.send(b"restored")
