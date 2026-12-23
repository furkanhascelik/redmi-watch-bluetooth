"""Runs the BLE link against a stand-in for the Bleak client."""

import asyncio
import inspect
import struct
from types import SimpleNamespace

import bleak
import pytest
from bleak.exc import BleakError

from watchapp import ble, classic
from watchapp.session import WatchSession
from watchapp.simulator import DEMO_KEY, SimulatedLink, SimulatedWatch


class FakeClient:
    needs_pairing = False
    instance = None

    def __init__(self, device, timeout, disconnected_callback):
        FakeClient.instance = self
        self.on_disconnect, self.paired, self.callbacks = disconnected_callback, False, {}
        self.mtu_size = 23
        self.watch = SimulatedWatch(interval=0.02)
        self.sim = SimulatedLink(self.watch)
        self.sim._from_watch, self.sim._to_watch = ble.CHAR_FROM_WATCH, ble.CHAR_TO_WATCH
        self.sim._activity = ble.CHAR_ACTIVITY
        self.sim._notify = lambda uuid, packet: self.callbacks[uuid](None, bytearray(packet))
        names = {uuid: SimpleNamespace(uuid=uuid, properties=["write-without-response", "notify"])
                 for uuid in (ble.CHAR_FROM_WATCH, ble.CHAR_TO_WATCH, ble.CHAR_ACTIVITY)}
        self.services = SimpleNamespace(get_characteristic=names.get)

    async def connect(self):
        self.watch.reset()
        self.tasks = [asyncio.create_task(c) for c in (self.sim._watch_sender(), self.sim._live())]
        asyncio.get_running_loop().call_later(0.05, setattr, self, "mtu_size", 247)

    async def pair(self):
        self.paired = True

    async def start_notify(self, uuid, callback):
        if self.needs_pairing and not self.paired:
            raise BleakError("Access Denied")
        self.callbacks[uuid] = callback

    async def write_gatt_char(self, characteristic, data, response):
        assert response is False and len(data) <= self.mtu_size - 3
        if characteristic.uuid == ble.CHAR_TO_WATCH:
            await self.sim._app_wrote(data)
        else:
            await self.sim._app_wrote_to_read_side(data)

    async def disconnect(self):
        for task in self.tasks:
            task.cancel()
        self.on_disconnect(self)


@pytest.mark.parametrize("needs_pairing", [False, True])
def test_ble_link(monkeypatch, needs_pairing):
    monkeypatch.setattr(ble, "BleakClient", FakeClient)
    monkeypatch.setattr(FakeClient, "needs_pairing", needs_pairing)
    readings = {}

    async def scenario():
        session = WatchSession(ble.BleLink(device=None), DEMO_KEY, readings.update)
        await session.open()
        await session.authenticate()
        await session.start_data()
        await session.refresh_activity()
        await asyncio.sleep(0.4)
        await session.close()
        assert session.link.closed.is_set()

    asyncio.run(scenario())
    assert readings["battery"] == 82 and readings["steps"] >= 3412 and readings["heart_rate"] > 0
    assert FakeClient.instance.paired is needs_pairing
    assert FakeClient.instance.watch.received[-1] == (8, 46)


def test_the_installed_bleak_has_the_functions_we_use():
    assert "callback" in inspect.signature(bleak.BleakClient.start_notify).parameters
    assert "response" in inspect.signature(bleak.BleakClient.write_gatt_char).parameters
    assert "disconnected_callback" in inspect.signature(bleak.BleakClient.__init__).parameters
    assert "timeout" in inspect.signature(bleak.BleakScanner.find_device_by_filter).parameters


def test_only_the_right_watch_is_selected(monkeypatch):
    seen = []
    async def fake_find(matches, timeout):
        names = (("Headphones", None), (None, None), ("Redmi Watch 5", None), (None, "Redmi Watch 3 Active 1A2B"),
                 (None, None))  # the last one is recognised by its address
        found = [(SimpleNamespace(name=device, address=f"00:00:00:00:00:0{i}"),
                  SimpleNamespace(local_name=advertised, rssi=-90 + i * 5, service_uuids=[],
                                  service_data={ble.SERVICE: b""} if i == 4 else {}))
                 for i, (device, advertised) in enumerate(names)]
        return [matches(*item) for item in found]

    monkeypatch.setattr(ble.BleakScanner, "find_device_by_filter", fake_find)
    assert asyncio.run(ble.find_watch("Redmi Watch 3 Active", "00:00:00:00:00:04", 1, seen.append)) == [
        False, False, False, True, True]
    assert len(seen[-1]) == 5 and seen[-1][0]["address"] == "00:00:00:00:00:04", "strongest signal first"
    assert [item["address"] for item in seen[-1] if item["xiaomi"]] == ["00:00:00:00:00:04"]


def test_windows_bluetooth_address_layout(monkeypatch):
    """SOCKADDR_BTH is packed: family, 48-bit address in 8 bytes, service UUID, channel."""
    captured = {}

    class Connect:
        def __call__(self, handle, address, size):
            captured.update(address=address, size=size)
            return 0

    monkeypatch.setattr(classic.sys, "platform", "win32")
    monkeypatch.setattr(classic.ctypes, "WinDLL", lambda *a, **k: SimpleNamespace(connect=Connect()), raising=False)
    monkeypatch.setattr(classic.socket, "AF_BLUETOOTH", 32, raising=False)
    monkeypatch.setattr(classic.socket, "BTPROTO_RFCOMM", 3, raising=False)
    monkeypatch.setattr(classic.socket, "socket", lambda *a: SimpleNamespace(fileno=lambda: 5, close=lambda: None))
    classic._connect_socket("A1:B2:C3:D4:E5:F6")
    assert captured["size"] == 30
    family, address, service, channel = struct.unpack("<HQ16sL", captured["address"])
    assert (family, hex(address), channel) == (32, "0xa1b2c3d4e5f6", 0)
    assert service.hex() == "0111000000000010800000805f9b34fb"
