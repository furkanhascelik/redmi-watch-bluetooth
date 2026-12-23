"""Runs the whole app against software watches, including failures."""

import asyncio
import json
import socket
import struct
import threading
import time
import urllib.error
import urllib.request

import pytest

from watchapp.classic import ClassicLink, FramingV1, FramingV2
from watchapp.crypto import SessionCrypto
from watchapp.gatt import GattChannel
from watchapp.manager import WatchManager
from watchapp.server import AppServer
from watchapp.session import WatchSession, WrongAuthKey
from watchapp.simulator import DEMO_KEY, SimulatedFinder, SimulatedLink, SimulatedWatch
from watchapp.state import AppState


def wait_for(condition, timeout=5.0):
    end = time.monotonic() + timeout
    while time.monotonic() < end:
        if result := condition():
            return result
        time.sleep(0.01)
    raise AssertionError("condition was not met in time")


async def run_session(link, key=DEMO_KEY, seconds=0.4):
    readings = {}
    session = WatchSession(link, key, readings.update)
    try:
        await session.open()
        await session.authenticate()
        await session.start_data()
        await asyncio.sleep(seconds)
        await session.refresh_activity()
    finally:
        await session.close()
    return readings


# MTU 23 is the smallest BLE allows, so there every message has to be split.
@pytest.mark.parametrize("mtu", [23, 64, 185, 247, 517])
def test_ble_session_at_any_packet_size(mtu):
    watch = SimulatedWatch(interval=0.02)
    link = SimulatedLink(watch, mtu)
    readings = asyncio.run(run_session(link, seconds=0.6))
    assert readings["battery"] == 82 and readings["charging"] is False and readings["worn"] is True
    assert readings["steps"] > 3400 and 60 < readings["heart_rate"] < 100
    assert readings["firmware"] == "1.0.0-simulated"
    assert watch.received[:2] == [(1, 26), (1, 27)]
    assert watch.received[-1] == (8, 46), "live data must be switched off on disconnect"
    assert watch.seen_counters == list(range(1, len(watch.seen_counters) + 1)), "a counter was reused"


def test_auth_key_is_never_sent():
    link = SimulatedLink(SimulatedWatch(interval=0.02))
    asyncio.run(run_session(link))
    assert not any(DEMO_KEY in packet or DEMO_KEY.hex().encode() in packet for _, packet in link.packets)


def test_wrong_key():
    with pytest.raises(WrongAuthKey):
        asyncio.run(run_session(SimulatedLink(SimulatedWatch()), key=bytes(16)))


def test_connection_lost_during_authentication():
    class DeadWatch(SimulatedWatch):
        def handle(self, encrypted, body):
            link.closed.set()
            return []

    link = SimulatedLink(DeadWatch())
    started = time.monotonic()
    with pytest.raises(ConnectionError):
        asyncio.run(run_session(link))
    assert time.monotonic() - started < 2


def test_missing_chunk_is_requested_again(monkeypatch):
    monkeypatch.setattr(GattChannel, "RESEND_TIMEOUT", 0.05)
    written, received = [], []

    async def write(packet):
        written.append(packet)

    async def scenario():
        channel = GattChannel(write, lambda: 20, SessionCrypto(bytes(16)), received.append)
        await channel.handle_packet(b"\0\0\0\0" + struct.pack("<H", 3))
        await channel.handle_packet(b"\1\0AAA")
        await channel.handle_packet(b"\3\0CCC")
        await asyncio.sleep(0.1)
        await channel.handle_packet(b"\2\0BBB")

    asyncio.run(scenario())
    assert written == [b"\0\0\1\1", b"\0\0\1\5\2\0", b"\0\0\1\0"]
    assert received == [b"AAABBBCCC"]


def test_watch_can_ask_for_chunks_again():
    written = []

    async def scenario():
        async def write(packet):
            written.append(packet)
            loop = asyncio.get_running_loop()
            if packet[:3] == b"\0\0\0":
                loop.call_soon(asyncio.ensure_future, channel.handle_packet(b"\0\0\1\1"))
            elif len(written) == 4:  # all three chunks written: pretend chunk 2 was lost
                loop.call_soon(asyncio.ensure_future, channel.handle_packet(b"\0\0\1\5\2\0"))
            elif len(written) == 5:
                loop.call_soon(asyncio.ensure_future, channel.handle_packet(b"\0\0\1\0"))

        channel = GattChannel(write, lambda: 20, SessionCrypto(bytes(16)))
        await channel.send(b"x" * 18 + b"y" * 18 + b"z" * 4)

    asyncio.run(scenario())
    assert written[2] == written[4] == b"\2\0" + b"y" * 18


class ClassicWatch(threading.Thread):
    """The watch's end of a classic Bluetooth connection, on a socket pair."""

    def __init__(self, version):
        super().__init__(daemon=True)
        self.version, self.watch = version, SimulatedWatch()
        self.app_end, self.end = socket.socketpair()
        self.acks = 0

    def run(self):
        crypto = SessionCrypto(DEMO_KEY)
        framing, buffer = FramingV1(crypto), bytearray()
        while data := self.end.recv(7):  # small reads, so frames arrive in pieces
            buffer += data
            while item := framing.parse(buffer):
                kind, payload = item[:2]
                if kind == "version":
                    self.end.sendall(b"\xba\xdc\xfe\x00\x80\x06\x00\x00\x00\x00" + bytes([self.version, 0, 0]) + b"\xef")
                    if self.version == 2:
                        framing = FramingV2(crypto)
                elif kind == "session":
                    self.end.sendall(framing.packet(FramingV2.SESSION, 0, b"\x02"))
                elif kind == "other":
                    self.acks += 1
                elif kind == "message":
                    self.answer(framing, crypto, payload)

    def answer(self, framing, crypto, payload):
        encrypted = crypto.ready
        if encrypted and self.version == 2:
            # The simulator expects CCM, so wrap the already decrypted message for it.
            self.counter = getattr(self, "counter", 0) + 1
            from cryptography.hazmat.primitives.ciphers.aead import AESCCM
            nonce = self.watch.keys[36:40] + struct.pack("<II", 0, self.counter)
            payload = struct.pack("<H", self.counter) + AESCCM(self.watch.keys[16:32], 4).encrypt(nonce, payload, None)
        replies = self.watch.handle(encrypted, payload)
        if self.watch.live and not getattr(self, "sent_live", False):
            self.sent_live = True
            replies.append((True, self.watch.live_message()))
        channel = 1
        if self.watch.requested_file:
            channel = 3 if self.version == 1 else 5
            replies += [(True, part) for part in self.watch.file_parts()]
        for secret, message in replies:
            if self.version == 2:
                body = bytes([channel, 2]) + SessionCrypto._ctr(self.watch.keys[:16], message) if secret else b"\x01\x01" + message
                self.end.sendall(framing.packet(FramingV2.DATA, 0, body))
            else:
                body = self.watch.encrypt(message) if secret else message
                self.end.sendall(struct.pack("<3sBBHBBB", b"\xba\xdc\xfe", channel, 0x80, len(body) + 3, 2, 0,
                                             1 if secret else 2) + body + b"\xef")
        if len(self.watch.received) == 2:  # authentication finished
            crypto.ready = True
            crypto._rx_key = self.watch.keys[16:32]
            if self.version == 1:
                crypto.decrypt = lambda data: data  # the simulator decrypts by itself


@pytest.mark.parametrize("version", [1, 2])
def test_classic_session(version):
    watch = ClassicWatch(version)
    watch.start()
    readings = asyncio.run(run_session(ClassicLink("00:11:22:33:44:55", connect=lambda _: watch.app_end)))
    assert readings["battery"] == 82 and readings["steps"] >= 3412
    assert readings["firmware"] == "1.0.0-simulated"
    if version == 2:
        assert watch.acks >= 5


# -- connection manager ------------------------------------------------------

@pytest.fixture
def app(monkeypatch):
    monkeypatch.setattr(WatchManager, "CHECK_INTERVAL", 0.02)
    monkeypatch.setattr(WatchManager, "RETRY_DELAYS", (0.05,))
    monkeypatch.setattr(WatchManager, "SETTLE_TIME", 0.01)
    finder = SimulatedFinder(SimulatedWatch(interval=0.02))
    state = AppState(simulated=True)
    manager = WatchManager(state, finder)
    yield state, manager, finder
    manager.disconnect()


def test_reconnects_after_losing_the_watch(app):
    state, manager, finder = app
    manager.connect(DEMO_KEY)
    wait_for(lambda: state.snapshot()["values"].get("heart_rate"))
    for expected in (2, 3):
        manager._loop.call_soon_threadsafe(finder.links_made[-1].closed.set)
        wait_for(lambda: len(finder.links_made) == expected and state.snapshot()["phase"] == "live")
        wait_for(lambda: state.snapshot()["values"].get("heart_rate"))


@pytest.mark.parametrize("has_summary", [True, False])
def test_steps_come_from_the_activity_files(app, monkeypatch, has_summary):
    monkeypatch.setattr(WatchManager, "ACTIVITY_INTERVAL", 0.1)
    state, manager, finder = app
    finder.watch.has_summary = has_summary
    manager.connect(DEMO_KEY)
    wait_for(lambda: state.snapshot()["values"].get("steps", 0) >= 3412)
    finder.watch.steps = 5000
    wait_for(lambda: state.snapshot()["values"]["steps"] >= 5000)
    assert state.snapshot()["values"]["calories"] == (200 if has_summary else 14)
    assert (8, 5) not in finder.watch.received, "files must stay available for Mi Fitness"


def test_old_heart_rate_is_not_shown_after_disconnect(app):
    state, manager, _ = app
    manager.connect(DEMO_KEY)
    wait_for(lambda: state.snapshot()["values"].get("heart_rate"))
    manager.disconnect()
    snapshot = state.snapshot()
    assert snapshot["phase"] == "idle" and "heart_rate" not in snapshot["values"]


def test_live_data_is_restarted_when_it_stops(app, monkeypatch):
    monkeypatch.setattr(WatchManager, "LIVE_TIMEOUT", 0.1)
    state, manager, finder = app
    manager.connect(DEMO_KEY)
    wait_for(lambda: state.snapshot()["values"].get("heart_rate"))
    finder.watch.live = False
    wait_for(lambda: finder.watch.live)
    assert len(finder.links_made) == 1


def test_reconnects_when_the_watch_goes_silent(app, monkeypatch):
    monkeypatch.setattr(WatchManager, "SILENCE_TIMEOUT", 0.2)
    state, manager, finder = app
    manager.connect(DEMO_KEY)
    wait_for(lambda: state.snapshot()["phase"] == "live")
    finder.watch.interval = 60
    wait_for(lambda: len(finder.links_made) >= 2)


def test_wrong_key_stops_and_explains(app):
    state, manager, finder = app
    manager.connect(bytes(16))
    wait_for(lambda: state.snapshot()["phase"] == "failed")
    time.sleep(0.2)
    assert len(finder.links_made) == 1, "a wrong key must not be retried"
    assert "auth key" in state.snapshot()["message"]


def test_choosing_the_watch_when_it_is_not_recognised(monkeypatch):
    from watchapp import ble, classic
    from watchapp.manager import BluetoothFinder

    addresses = []

    async def find_nothing(name, address, timeout, on_seen):
        addresses.append(address)
        on_seen([{"address": "A1:B2:C3:D4:E5:F6", "name": "", "signal": -50, "xiaomi": True}])
        await asyncio.sleep(0.02)

    def refuse(self, address):
        raise OSError("refused")

    monkeypatch.setattr(ble, "find_watch", find_nothing)
    monkeypatch.setattr(ClassicLink.__init__, "__defaults__", (lambda address: refuse(None, address),))
    monkeypatch.setattr(classic, "paired_address", lambda name: None)
    monkeypatch.setattr(WatchManager, "RETRY_DELAYS", (0.05,))
    state = AppState()
    manager = WatchManager(state, BluetoothFinder("Redmi Watch 3 Active", state))
    manager.connect(DEMO_KEY)
    wait_for(lambda: any("Watch not found" in e["text"] for e in state.snapshot()["events"]))
    snapshot = wait_for(lambda: (s := state.snapshot())["searched"] and s)
    assert snapshot["nearby"][0]["address"] == "A1:B2:C3:D4:E5:F6"
    manager.finder.address = "A1:B2:C3:D4:E5:F6"
    wait_for(lambda: any("Connecting over Classic" in e["text"] for e in state.snapshot()["events"]))
    assert "A1:B2:C3:D4:E5:F6" in addresses
    manager.disconnect()


def test_screen_does_not_claim_a_connection_while_searching(monkeypatch):
    class BrokenThenSearching:
        async def links(self):
            link = SimulatedLink(SimulatedWatch())
            link.closed.set()  # breaks during authentication
            yield link
            await asyncio.sleep(1)

    state = AppState()
    manager = WatchManager(state, BrokenThenSearching())
    monkeypatch.setattr(WatchManager, "SETTLE_TIME", 0.01)
    manager.connect(DEMO_KEY)
    wait_for(lambda: any("Searching for the watch" in e["text"] for e in state.snapshot()["events"]))
    assert state.snapshot()["phase"] == "scanning" and state.snapshot()["link"] is None
    manager.disconnect()


# -- web server --------------------------------------------------------------

@pytest.fixture
def web(app):
    state, manager, _ = app
    server = AppServer(0, state, manager, simulated=True)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    base = f"http://127.0.0.1:{server.server_address[1]}"

    def call(path, data=None, headers=None):
        request = urllib.request.Request(base + path, data=data, headers=headers or {})
        with urllib.request.urlopen(request) as response:
            return response.read().decode()

    call.server = server
    yield call
    server.shutdown()
    server.server_close()


APP_HEADER = {"X-Watch-App": "1"}


def test_web_flow(web):
    assert "<title>" in web("/")
    web("/api/connect", b"{}", APP_HEADER)
    state = wait_for(lambda: (s := json.loads(web("/api/state")))["history"] and s)
    assert state["phase"] == "live" and state["simulated"] is True
    csv = web("/readings.csv").splitlines()
    assert csv[0] == "# simulated data" and csv[1] == "time,heart_rate_bpm,steps,calories_kcal"
    assert len(csv[2].split(",")) == 4
    web("/api/disconnect", b"", APP_HEADER)
    assert json.loads(web("/api/state"))["phase"] == "idle"


def test_other_websites_cannot_use_the_app(web):
    for path, data, headers in (("/api/connect", b"{}", {}), ("/api/state", None, {"Host": "evil.example"}),
                                ("/api/connect", b"{}", {**APP_HEADER, "Host": "evil.example"})):
        with pytest.raises(urllib.error.HTTPError) as error:
            web(path, data, headers)
        assert error.value.code == 403


def test_log_file_gives_key_and_address(web):
    log = f'{{"mac":"a1:b2:c3:d4:e5:f6","encryptKey":"{DEMO_KEY.hex()}"}}'.encode()
    assert json.loads(web("/api/find-key", log, APP_HEADER)) == {
        "keys": [{"key": DEMO_KEY.hex(), "address": "A1:B2:C3:D4:E5:F6"}]}
    web("/api/connect", b'{"address": "A1:B2:C3:D4:E5:F6"}', APP_HEADER)
    assert web.server.manager.finder.address == "A1:B2:C3:D4:E5:F6"
    with pytest.raises(urllib.error.HTTPError) as error:
        web("/api/connect", b'{"address": "nonsense"}', APP_HEADER)
    assert error.value.code == 400


def test_bad_key_is_explained(web):
    web.server.auth_key = None
    with pytest.raises(urllib.error.HTTPError) as error:
        web("/api/connect", b'{"auth_key": "123"}', APP_HEADER)
    assert error.value.code == 400 and "32 characters" in json.loads(error.value.read())["error"]
    assert json.loads(web("/api/state"))["has_key"] is False


def test_key_stays_in_memory(web, tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    web.server.auth_key = None
    web("/api/connect", json.dumps({"auth_key": DEMO_KEY.hex()}).encode(), APP_HEADER)
    assert json.loads(web("/api/state"))["has_key"] is True
    assert DEMO_KEY.hex() not in web("/api/state")
    web("/api/disconnect", b"", APP_HEADER)
    web("/api/connect", b"{}", APP_HEADER)  # reconnecting does not need the key again
    assert not list(tmp_path.iterdir())
