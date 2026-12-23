"""A software watch for trying the app and testing it without hardware.

It plays the watch's side of the protocol with its own packet handling, so the app
is exercised through every layer. Only the message codec and the key derivation are
shared with the app; the tests check those against independent references. The
readings are generated, and the app labels them as simulated.
"""

import asyncio
import hashlib
import hmac
import math
import random
import secrets
import struct
import time
import zlib

from cryptography.hazmat.primitives.ciphers.aead import AESCCM

from .crypto import derive_keys
from .gatt import GattChannel
from .protowire import decode, encode, submessage

DEMO_KEY = bytes.fromhex("000102030405060708090a0b0c0d0e0f")


class SimulatedWatch:
    def __init__(self, auth_key: bytes = DEMO_KEY, interval: float = 1.0):
        self.auth_key, self.interval = auth_key, interval
        self.steps, self.battery, self.tick = 3412, 82, 0
        self.live, self.has_summary = False, True
        self.requested_file = b""
        self.received: list[tuple[int, int]] = []
        self.seen_counters: list[int] = []

    def reset(self) -> None:
        self.live = False
        self.requested_file = b""
        self.keys = b""
        self.seen_counters = []

    def handle(self, encrypted: bool, body: bytes) -> list[tuple[bool, bytes]]:
        """Process one message. Returns the replies as (encrypted, bytes)."""
        if encrypted:
            counter, = struct.unpack_from("<H", body)
            self.seen_counters.append(counter)
            nonce = self.keys[36:40] + struct.pack("<II", 0, counter)
            body = AESCCM(self.keys[16:32], 4).decrypt(nonce, body[2:], None)
        fields = decode(body)
        command = fields[1], fields.get(2, 0)
        self.received.append(command)
        if command == (1, 26):
            self.app_nonce, self.nonce = submessage(fields, 3, 30)[1], secrets.token_bytes(16)
            self.keys = derive_keys(self.auth_key, self.app_nonce, self.nonce)
            proof = hmac.new(self.keys[:16], self.nonce + self.app_nonce, hashlib.sha256).digest()
            return [(False, encode((1, 1), (2, 26), (3, encode((31, encode((1, self.nonce), (2, proof)))))))]
        if command == (1, 27):
            step = submessage(fields, 3, 32)
            proof = hmac.new(self.keys[16:32], self.app_nonce + self.nonce, hashlib.sha256).digest()
            assert hmac.compare_digest(step[1], proof), "the app sent a wrong proof"
            AESCCM(self.keys[16:32], 4).decrypt(self.keys[36:40] + bytes(8), step[2], None)
            return [(False, encode((1, 1), (2, 27), (3, encode((33, encode((1, 1))))), (100, 0)))]
        assert encrypted, "the app sent an unencrypted command after authentication"
        if command == (2, 1):
            return [(True, encode((1, 2), (2, 1), (4, encode((2, encode((1, encode((1, self.battery), (2, 2)))))))))]
        if command == (2, 2):
            info = encode((1, "SIMULATED"), (2, "1.0.0-simulated"), (3, ""), (4, "simulated.watch"))
            return [(True, encode((1, 2), (2, 2), (4, encode((3, info)))))]
        if command == (2, 78):
            state = encode((1, 0), (2, self.battery), (3, 1), (4, 0))
            return [(True, encode((1, 2), (2, 78), (4, encode((48, state)))))]
        if command == (8, 1):
            return [(True, encode((1, 8), (2, 1), (10, encode((2, self.file_ids())))))]
        if command == (8, 3):
            self.requested_file = submessage(fields, 10)[2]
            return []
        if command == (8, 45):
            self.live = True
        elif command == (8, 46):
            self.live = False
        return []

    def file_ids(self) -> bytes:
        """Today's files: a summary (version 3) and minute-by-minute details (version 3)."""
        start = int(time.time()) // 60 * 60
        summary = struct.pack("<IbBB", start, 12, 3, 1) if self.has_summary else b""
        return summary + struct.pack("<IbBB", start, 12, 3, 0)

    def file_parts(self, size: int = 40) -> list[bytes]:
        """The requested file in numbered parts."""
        file_id, self.requested_file = self.requested_file, b""
        calories = self.steps // 25
        if file_id[6] == 1:
            body = bytes.fromhex("fff9f8") + struct.pack("<I21xH", self.steps, calories) + bytes(14)
        else:
            # Header: the first group holds the steps, the second the calories, the fifth the heart rate.
            body = bytes.fromhex("9a00c00000") + struct.pack("<HBB", self.steps, 14, 80)
        data = file_id + b"\0" + body
        data += struct.pack("<I", zlib.crc32(data))
        chunks = [data[i:i + size] for i in range(0, len(data), size)]
        return [struct.pack("<HH", len(chunks), n) + chunk for n, chunk in enumerate(chunks, 1)]

    def live_message(self) -> bytes:
        self.tick += 1
        self.steps += random.choice((0, 1, 2, 2))
        # The real sensor also needs a few seconds before it reports a value.
        bpm = 0 if self.tick < 4 else round(78 + 9 * math.sin(self.tick / 40) + random.uniform(-2, 2))
        # Like the real watch, the simulated one leaves steps and calories at 0 here.
        stats = encode((1, 0), (2, 0), (3, 0), (4, bpm))
        return encode((1, 8), (2, 47), (10, encode((39, stats))))

    def encrypt(self, message: bytes) -> bytes:
        return AESCCM(self.keys[:16], 4).encrypt(self.keys[32:36] + bytes(8), message, None)


class SimulatedLink:
    """Connects the app's BLE packet layer to a SimulatedWatch in memory."""

    name = "Simulated Bluetooth LE"

    def __init__(self, watch: SimulatedWatch, mtu: int = 247):
        self.watch, self.mtu = watch, mtu
        self.closed = asyncio.Event()
        self.packets: list[tuple[str, bytes]] = []
        self._tasks: list[asyncio.Task] = []
        self._app_acks: asyncio.Queue = asyncio.Queue()
        self._incoming: asyncio.Queue = asyncio.Queue()
        self._outgoing: asyncio.Queue = asyncio.Queue()
        self._chunks: list[bytes] = []
        self._chunk_count = 0

    async def open(self, crypto, on_message, on_data) -> None:
        await asyncio.sleep(0.01)
        self.watch.reset()
        limit = lambda: self.mtu - 3
        self._from_watch = GattChannel(self._app_wrote_to_read_side, limit, crypto, on_message)
        self._to_watch = GattChannel(self._app_wrote, limit, crypto, on_message)
        self._activity = GattChannel(self._app_wrote_to_read_side, limit, crypto, on_data)
        self._tasks = [asyncio.create_task(c) for c in (self._pump(), self._watch_sender(), self._live())]

    async def send(self, message: bytes, auth: bool = False) -> None:
        await self._to_watch.send(message)

    async def close(self) -> None:
        self.closed.set()
        for task in self._tasks:
            task.cancel()
        if self._tasks:
            for channel in (self._from_watch, self._to_watch, self._activity):
                channel.close()

    async def _pump(self) -> None:
        while True:
            channel, packet = await self._incoming.get()
            await channel.handle_packet(packet)

    def _notify(self, channel: GattChannel, packet: bytes) -> None:
        assert len(packet) <= self.mtu - 3, "packet larger than the MTU allows"
        self._incoming.put_nowait((channel, packet))

    async def _app_wrote(self, packet: bytes) -> None:
        """The watch receives a packet from the app."""
        if self.closed.is_set():
            raise ConnectionError("not connected")
        assert len(packet) <= self.mtu - 3, "packet larger than the MTU allows"
        self.packets.append(("app", packet))
        if packet[:2] != b"\0\0":
            assert struct.unpack_from("<H", packet)[0] == len(self._chunks) + 1
            self._chunks.append(packet[2:])
            if len(self._chunks) == self._chunk_count:
                self._notify(self._to_watch, b"\0\0\x01\x00")
                self._process(self._chunks_encrypted, b"".join(self._chunks))
        elif packet[2] == 0:
            self._chunks_encrypted, self._chunk_count = struct.unpack_from("<BH", packet, 3)
            self._chunks = []
            self._notify(self._to_watch, b"\0\0\x01\x01")
        elif packet[2] == 2:
            self._notify(self._to_watch, b"\0\0\x03\x00")
            self._process(packet[3] == 1, packet[4:])

    def _process(self, encrypted: bool, body: bytes) -> None:
        for reply in self.watch.handle(bool(encrypted), body):
            self._outgoing.put_nowait((self._from_watch, *reply))
        if self.watch.requested_file:
            for part in self.watch.file_parts():
                self._outgoing.put_nowait((self._activity, True, part))

    async def _app_wrote_to_read_side(self, packet: bytes) -> None:
        self._app_acks.put_nowait(packet)

    async def _watch_sender(self) -> None:
        while True:
            channel, encrypted, message = await self._outgoing.get()
            if encrypted:
                message = self.watch.encrypt(message)
            limit = self.mtu - 3
            if len(message) + 4 <= limit:
                self._notify(channel, b"\0\0\x02" + (b"\x01" if encrypted else b"\x02") + message)
                assert await self._app_acks.get() == b"\0\0\x03\x00"
                continue
            size = limit - 2
            chunks = [message[i:i + size] for i in range(0, len(message), size)]
            self._notify(channel, struct.pack("<HBBH", 0, 0, encrypted, len(chunks)))
            assert await self._app_acks.get() == b"\0\0\x01\x01"
            for number, chunk in enumerate(chunks, 1):
                self._notify(channel, struct.pack("<H", number) + chunk)
            assert await self._app_acks.get() == b"\0\0\x01\x00"

    async def _live(self) -> None:
        while True:
            await asyncio.sleep(self.watch.interval)
            if self.watch.live:
                self._outgoing.put_nowait((self._from_watch, True, self.watch.live_message()))


class SimulatedFinder:
    def __init__(self, watch: SimulatedWatch | None = None, mtu: int = 247):
        self.watch, self.mtu = watch or SimulatedWatch(), mtu
        self.links_made: list[SimulatedLink] = []
        self.address: str | None = None

    async def links(self):
        await asyncio.sleep(0.05)
        self.links_made.append(SimulatedLink(self.watch, self.mtu))
        yield self.links_made[-1]
