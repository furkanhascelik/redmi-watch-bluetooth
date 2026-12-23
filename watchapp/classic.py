"""Classic Bluetooth link to the watch (RFCOMM serial port).

Some firmware versions of the watch accept data connections only over classic
Bluetooth. The messages are the same as over BLE but the framing differs, and
there are two framing versions. The watch tells us which one it speaks.
"""

import asyncio
import ctypes
import logging
import re
import socket
import struct
import sys
import uuid
from collections.abc import Callable

from .crypto import InvalidTag, SessionCrypto

log = logging.getLogger(__name__)

SERIAL_PORT = uuid.UUID("00001101-0000-1000-8000-00805f9b34fb")
VERSION_REQUEST = bytes.fromhex("badcfe00c00300000000ef")


def crc16(data: bytes) -> int:
    """CRC-16/ARC."""
    crc = 0
    for byte in data:
        crc ^= byte
        for _ in range(8):
            crc = crc >> 1 ^ (0xA001 if crc & 1 else 0)
    return crc


class FramingV1:
    """ba dc fe | channel | flags | length:2 | opcode | serial | data type | payload | ef"""

    MAGIC = b"\xba\xdc\xfe"
    PLAIN, ENCRYPTED, AUTH = 0, 1, 2
    CHANNELS = {0: "version", 1: "message", 2: "message", 3: "activity"}

    def __init__(self, crypto: SessionCrypto):
        self.crypto = crypto
        self.serial = 0
        self.counter = 0

    def frame(self, message: bytes, auth: bool) -> bytes:
        if auth:
            payload, data_type = message, self.AUTH
        else:
            self.counter += 1
            if self.counter > 0xFFFF:
                raise ConnectionError("packet counter used up, a new session is needed")
            payload = struct.pack("<H", self.counter) + self.crypto.encrypt(message, self.counter)
            data_type = self.ENCRYPTED
        header = struct.pack("<3sBBHBBB", self.MAGIC, 2, 0x80, len(payload) + 3, 2, self.serial, data_type)
        self.serial = (self.serial + 1) & 0xFF
        return header + payload + b"\xef"

    def parse(self, buffer: bytearray):
        """Take one frame off the buffer. Returns (channel, payload) or None if incomplete."""
        while True:
            start = buffer.find(self.MAGIC)
            if start < 0:
                del buffer[:max(0, len(buffer) - 2)]
                return None
            del buffer[:start]
            if len(buffer) < 11:
                return None
            channel, _, length, _, _, data_type = struct.unpack_from("<BBHBBB", buffer, 3)
            size = length + 8
            if len(buffer) < size:
                return None
            if length < 3 or buffer[size - 1] != 0xEF:
                del buffer[:1]
                continue
            payload = bytes(buffer[10:size - 1])
            del buffer[:size]
            if data_type == self.ENCRYPTED and self.crypto.ready:
                payload = self.crypto.decrypt(payload)
            return self.CHANNELS.get(channel, "other"), payload


class FramingV2:
    """a5 a5 | type | sequence | length:2 | crc:2 | payload"""

    MAGIC = b"\xa5\xa5"
    ACK, SESSION, DATA = 1, 2, 3
    # Start session: version 1.0.0, 64512-byte packets, window of 32, 10 s timeout.
    SESSION_REQUEST = bytes.fromhex("01 010300010000 02020000fc 0302002000 04021027")

    def __init__(self, crypto: SessionCrypto):
        self.crypto = crypto
        self.sequence = 0

    def packet(self, type_: int, sequence: int, payload: bytes = b"") -> bytes:
        return struct.pack("<2sBBHH", self.MAGIC, type_, sequence, len(payload), crc16(payload)) + payload

    def session_request(self) -> bytes:
        return self.packet(self.SESSION, 0, self.SESSION_REQUEST)

    def frame(self, message: bytes, auth: bool) -> bytes:
        payload = b"\x01\x01" + message if auth else b"\x01\x02" + self.crypto.encrypt_v2(message)
        packet = self.packet(self.DATA, self.sequence, payload)
        self.sequence = (self.sequence + 1) & 0xFF
        return packet

    def parse(self, buffer: bytearray):
        """Take one packet off the buffer. Returns (kind, payload[, sequence]) or None."""
        while True:
            start = buffer.find(self.MAGIC)
            if start < 0:
                del buffer[:max(0, len(buffer) - 1)]
                return None
            del buffer[:start]
            if len(buffer) < 8:
                return None
            type_, sequence, length, crc = struct.unpack_from("<BBHH", buffer, 2)
            if type_ & 0x0F not in (self.ACK, self.SESSION, self.DATA):
                del buffer[:1]  # not a real packet start
                continue
            if len(buffer) < 8 + length:
                return None
            payload = bytes(buffer[8:8 + length])
            if crc16(payload) != crc:
                log.warning("dropped a packet with a wrong checksum")
                del buffer[:1]
                continue
            del buffer[:8 + length]
            type_ &= 0x0F
            if type_ == self.SESSION:
                return "session", payload, sequence
            if type_ != self.DATA or len(payload) < 2:
                return "other", payload, sequence
            channel, encrypted, body = payload[0] & 0x0F, payload[1] == 2, payload[2:]
            if encrypted:
                body = self.crypto.decrypt_v2(body)
            return {1: "message", 5: "activity"}.get(channel, "data"), body, sequence


def paired_address(name_prefix: str) -> str | None:
    """Look up a watch that is already paired in Windows settings."""
    if sys.platform != "win32":
        return None
    import winreg
    path = r"SYSTEM\CurrentControlSet\Services\BTHPORT\Parameters\Devices"
    try:
        with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, path) as devices:
            for index in range(winreg.QueryInfoKey(devices)[0]):
                address = winreg.EnumKey(devices, index)
                try:
                    with winreg.OpenKey(devices, address) as device:
                        raw = winreg.QueryValueEx(device, "Name")[0]
                except OSError:
                    continue
                name = bytes(raw).rstrip(b"\0").decode(errors="replace") if isinstance(raw, bytes) else str(raw)
                if name.lower().startswith(name_prefix.lower()) and re.fullmatch("[0-9a-fA-F]{12}", address):
                    return ":".join(re.findall("..", address)).upper()
    except OSError as error:
        log.info("could not read the paired devices: %s", error)
    return None


def _connect_socket(address: str) -> socket.socket:
    """Open an RFCOMM connection to the watch's serial port service."""
    sock = socket.socket(socket.AF_BLUETOOTH, socket.SOCK_STREAM, socket.BTPROTO_RFCOMM)
    try:
        if sys.platform == "win32":
            # Python cannot pass a service UUID, so call Winsock directly. Windows
            # then finds the right channel itself. SOCKADDR_BTH is 30 packed bytes.
            sockaddr = struct.pack("<HQ16sL", 32, int(address.replace(":", ""), 16), SERIAL_PORT.bytes_le, 0)
            winsock = ctypes.WinDLL("ws2_32", use_last_error=True)
            winsock.connect.argtypes = [ctypes.c_size_t, ctypes.c_char_p, ctypes.c_int]
            if winsock.connect(sock.fileno(), sockaddr, len(sockaddr)):
                raise OSError(None, "classic Bluetooth connection failed", None, ctypes.get_last_error())
        else:
            sock.connect((address, 1))
        return sock
    except BaseException:
        sock.close()
        raise


class ClassicLink:
    name = "Classic Bluetooth"
    VERSION_TIMEOUT = 5.0

    def __init__(self, address: str, connect: Callable[[str], socket.socket] = _connect_socket):
        self.address = address
        self.closed = asyncio.Event()
        self._connect = connect
        self._socket: socket.socket | None = None
        self._reader: asyncio.Task | None = None
        self._ready: asyncio.Future | None = None
        self._framing: FramingV1 | FramingV2 | None = None

    async def open(self, crypto: SessionCrypto, on_message: Callable[[bytes], None],
                   on_data: Callable[[bytes], None]) -> None:
        self._socket = await asyncio.to_thread(self._connect, self.address)
        self._crypto, self._handlers = crypto, {"message": on_message, "activity": on_data}
        self._framing = FramingV1(crypto)
        self._ready = asyncio.get_running_loop().create_future()
        self._reader = asyncio.create_task(self._read())
        await self._write(VERSION_REQUEST)
        try:
            await asyncio.wait_for(asyncio.shield(self._ready), self.VERSION_TIMEOUT)
        except asyncio.TimeoutError:
            if isinstance(self._framing, FramingV2):
                raise ConnectionError("the watch did not start a session") from None
            log.info("no version reply, continuing with framing version 1")
        log.info("connected, %s", type(self._framing).__name__)

    async def _write(self, data: bytes) -> None:
        await asyncio.to_thread(self._socket.sendall, data)

    async def _read(self) -> None:
        buffer = bytearray()
        try:
            while data := await asyncio.to_thread(self._socket.recv, 4096):
                buffer += data
                await self._process(buffer)
        except OSError as error:
            log.info("connection ended: %s", error)
        finally:
            self.closed.set()

    async def _process(self, buffer: bytearray) -> None:
        while True:
            try:
                item = self._framing.parse(buffer)
            except InvalidTag:
                log.warning("dropped a message that failed the integrity check")
                continue
            if item is None:
                return
            kind, payload = item[0], item[1]
            if kind == "version":
                if payload and payload[0] >= 2:
                    self._framing = FramingV2(self._crypto)
                    await self._write(self._framing.session_request())
                else:
                    self._set_ready()
            elif kind == "session":
                self._set_ready()
            elif kind in ("message", "activity", "data"):
                if isinstance(self._framing, FramingV2):
                    await self._write(self._framing.packet(FramingV2.ACK, item[2]))
                if kind in self._handlers:
                    try:
                        self._handlers[kind](payload)
                    except Exception:
                        log.exception("could not handle a message")

    def _set_ready(self) -> None:
        if not self._ready.done():
            self._ready.set_result(None)

    async def send(self, message: bytes, auth: bool = False) -> None:
        await self._write(self._framing.frame(message, auth))

    async def close(self) -> None:
        if self._socket:
            try:
                self._socket.shutdown(socket.SHUT_RDWR)  # wakes up the blocked reader
            except OSError:
                pass
            self._socket.close()
        self.closed.set()
