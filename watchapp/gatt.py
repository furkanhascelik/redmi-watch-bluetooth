"""Splits messages into Bluetooth LE packets and puts them back together.

One GATT write carries only MTU - 3 bytes, so the watch uses its own small
transport protocol. The first two bytes of each packet are a little-endian
number: 0 marks a control packet, 1..n is the number of a chunk.

    00 00 02 <enc> ...            single message (acknowledged with 00 00 03 00)
    00 00 00 <enc> <count:2>      start of a chunked message
    00 00 01 01                   ready for chunks
    <n:2> ...                     chunk n
    00 00 01 00                   all chunks received
    00 00 01 05 <n:2> ...         please resend these chunks
"""

import asyncio
import logging
import struct
from collections.abc import Awaitable, Callable

from .crypto import InvalidTag, SessionCrypto

log = logging.getLogger(__name__)

SINGLE_ACK = bytes.fromhex("00000300")
CHUNK_READY = bytes.fromhex("00000101")
CHUNK_DONE = bytes.fromhex("00000100")


class GattChannel:
    """The transport protocol on one characteristic (sending, receiving or both)."""

    ACK_TIMEOUT = 5.0
    RESEND_TIMEOUT = 5.0

    def __init__(self, write: Callable[[bytes], Awaitable[None]], max_write: Callable[[], int],
                 crypto: SessionCrypto, on_message: Callable[[bytes], None] | None = None):
        self._write, self._max_write = write, max_write
        self._crypto, self._on_message = crypto, on_message
        self._lock = asyncio.Lock()
        self._counter = 1  # 0 is used once, during authentication
        self._reply: asyncio.Future | None = None
        self._chunks: dict[int, bytes] = {}
        self._expected = 0
        self._chunks_encrypted = False
        self._resend_timer: asyncio.Task | None = None

    # -- sending ---------------------------------------------------------

    async def send(self, message: bytes) -> None:
        async with self._lock:
            limit = self._max_write()
            encrypted = self._crypto.ready
            prefix = b""
            if encrypted:
                if self._counter > 0xFFFF:
                    raise ConnectionError("packet counter used up, a new session is needed")
                message = self._crypto.encrypt(message, self._counter)
                prefix = struct.pack("<H", self._counter)
                self._counter += 1

            if len(message) + 6 <= limit:
                header = b"\0\0\x02" + (b"\x01" if encrypted else b"\x02")
                await self._exchange([header + prefix + message])
            else:
                await self._send_chunked(prefix + message, encrypted, limit - 2)

    async def _send_chunked(self, data: bytes, encrypted: bool, size: int) -> None:
        chunks = [data[i:i + size] for i in range(0, len(data), size)]
        packets = [struct.pack("<H", i) + chunk for i, chunk in enumerate(chunks, 1)]
        reply = await self._exchange([struct.pack("<HBBH", 0, 0, encrypted, len(chunks))])
        to_send = packets
        for _ in range(4):
            if reply is None or reply[0] == 2:
                raise ConnectionError("the watch refused a chunked message")
            if reply[0] == 0:
                return
            if reply[0] == 5:
                numbers = [n for (n,) in struct.iter_unpack("<H", reply[1:])]
                to_send = [packets[n - 1] for n in numbers if 1 <= n <= len(packets)]
            reply = await self._exchange(to_send)
        raise ConnectionError("chunked message was not completed")

    async def _exchange(self, packets: list[bytes]) -> bytes | None:
        """Write packets and wait for the watch to acknowledge them."""
        self._reply = asyncio.get_running_loop().create_future()
        try:
            for packet in packets:
                await self._write(packet)
            return await asyncio.wait_for(self._reply, self.ACK_TIMEOUT)
        except asyncio.TimeoutError:
            log.warning("no acknowledgement within %.0f s", self.ACK_TIMEOUT)
            return None
        finally:
            self._reply = None

    def _got_reply(self, value: bytes) -> None:
        if self._reply and not self._reply.done():
            self._reply.set_result(value)

    # -- receiving -------------------------------------------------------

    async def handle_packet(self, packet: bytes) -> None:
        """Process one notification from the watch."""
        if len(packet) < 3:
            log.warning("ignored a packet of %d bytes", len(packet))
            return
        number, = struct.unpack_from("<H", packet)
        if number:
            await self._handle_chunk(number, packet[2:])
            return
        kind, body = packet[2], packet[3:]
        if kind == 0 and len(body) >= 3:
            self._expected, = struct.unpack_from("<H", body, 1)
            self._chunks = {}
            self._chunks_encrypted = bool(body[0])
            await self._write(CHUNK_READY)
            self._arm_resend_timer()
        elif kind == 1 and body:
            self._got_reply(body)
        elif kind == 2 and body:
            await self._write(SINGLE_ACK)
            self._deliver(body[1:], encrypted=body[0] == 1)
        elif kind == 3 and body:
            if body[0]:
                log.warning("the watch rejected a message (code %d)", body[0])
            self._got_reply(body)
        else:
            log.warning("unknown packet kind %d", kind)

    async def _handle_chunk(self, number: int, data: bytes) -> None:
        if number > self._expected:
            log.warning("ignored unexpected chunk %d", number)
            return
        self._chunks[number] = data
        if len(self._chunks) < self._expected:
            self._arm_resend_timer()
            return
        self._cancel_resend_timer()
        message = b"".join(self._chunks[i] for i in range(1, self._expected + 1))
        self._chunks, self._expected = {}, 0
        await self._write(CHUNK_DONE)
        self._deliver(message, self._chunks_encrypted)

    def _deliver(self, message: bytes, encrypted: bool) -> None:
        if encrypted:
            try:
                message = self._crypto.decrypt(message)
            except InvalidTag:
                log.warning("dropped a message that failed the integrity check")
                return
        if self._on_message:
            self._on_message(message)

    def _arm_resend_timer(self) -> None:
        self._cancel_resend_timer()
        self._resend_timer = asyncio.create_task(self._request_missing())

    def _cancel_resend_timer(self) -> None:
        if self._resend_timer:
            self._resend_timer.cancel()
            self._resend_timer = None

    async def _request_missing(self) -> None:
        await asyncio.sleep(self.RESEND_TIMEOUT)
        missing = [n for n in range(1, self._expected + 1) if n not in self._chunks]
        missing = missing[:max(1, (self._max_write() - 4) // 2)]
        log.info("asking again for %d missing chunks", len(missing))
        await self._write(b"\0\0\x01\x05" + struct.pack(f"<{len(missing)}H", *missing))

    def close(self) -> None:
        self._cancel_resend_timer()
        if self._reply and not self._reply.done():
            self._reply.set_exception(ConnectionError("disconnected"))
