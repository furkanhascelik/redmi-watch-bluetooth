"""One authenticated conversation with the watch, over any kind of link."""

import asyncio
import logging
import time
from collections.abc import Callable

from . import activity
from . import messages as m
from .crypto import SessionCrypto
from .protowire import WireError

log = logging.getLogger(__name__)


class WrongAuthKey(Exception):
    """The watch does not share the auth key that was entered."""


class WatchSession:
    REPLY_TIMEOUT = 8.0
    FILE_TIMEOUT = 10.0

    def __init__(self, link, auth_key: bytes, on_reading: Callable[[dict], None]):
        self.link = link
        self.crypto = SessionCrypto(auth_key)
        self._on_reading = on_reading
        self._waiting: dict[tuple[int, int], asyncio.Future] = {}
        self._assembler = activity.FileAssembler()
        self._file: asyncio.Future | None = None
        self._seen: set[tuple[int, int]] = set()

    async def open(self) -> None:
        await self.link.open(self.crypto, self._handle, self._handle_data)

    async def authenticate(self) -> None:
        reply = await self._ask(m.auth_nonce(self.crypto.app_nonce), m.AUTH_NONCE)
        proof = self.crypto.accept_watch_nonce(*m.parse_watch_nonce(reply))
        if proof is None:
            raise WrongAuthKey("The watch did not recognise this auth key.")
        await self._ask(m.auth_confirm(proof, self.crypto.encrypt(m.client_info(), 0)), m.AUTH_CONFIRM)

    async def start_data(self) -> None:
        """Ask for the current values and switch on live updates."""
        for type_, subtype in ((m.SYSTEM, m.SYS_DEVICE_INFO), (m.SYSTEM, m.SYS_BATTERY),
                               (m.SYSTEM, m.SYS_STATE_GET), (m.HEALTH, m.HEALTH_REALTIME_START)):
            await self.link.send(m.request(type_, subtype))

    async def request_battery(self) -> None:
        await self.link.send(m.request(m.SYSTEM, m.SYS_BATTERY))

    async def restart_live_data(self) -> None:
        await self.link.send(m.request(m.HEALTH, m.HEALTH_REALTIME_START))

    async def refresh_activity(self) -> None:
        """Read today's step and calorie totals from the files on the watch.

        The daily summary has the totals. The larger minute-by-minute file is only
        read when there is no usable summary.
        """
        reply = await self._ask(m.activity_files_today(), m.HEALTH_FILES_TODAY, m.HEALTH)
        available = [file for file in activity.parse_file_list(m.parse_file_ids(reply)) if file.is_daily]
        for detail in (activity.SUMMARY, activity.DETAILS):
            files = {file: await self._read_file(file) for file in available if file.detail == detail}
            totals = activity.todays_totals({file: data for file, data in files.items() if data}, time.time())
            if totals:
                self._on_reading(totals)
                return

    async def _read_file(self, file: activity.FileId) -> bytes | None:
        self._file = asyncio.get_running_loop().create_future()
        try:
            await self.link.send(m.activity_file(file.raw))
            data = await asyncio.wait_for(self._file, self.FILE_TIMEOUT)
        except asyncio.TimeoutError:
            log.warning("activity file of kind %d version %d did not arrive", file.detail, file.version)
            return None
        finally:
            self._file = None
        return data if data.startswith(file.raw) else None

    def _handle_data(self, part: bytes) -> None:
        data = self._assembler.add(part)
        if data and self._file and not self._file.done():
            self._file.set_result(data)

    async def close(self) -> None:
        if self.crypto.ready and not self.link.closed.is_set():
            try:  # let the watch switch its heart-rate sensor back to normal
                await asyncio.wait_for(self.link.send(m.request(m.HEALTH, m.HEALTH_REALTIME_STOP)), 3)
            except Exception as error:
                log.info("could not stop live data: %s", error)
        await self.link.close()

    async def _ask(self, message: bytes, reply_subtype: int, reply_type: int = m.AUTH) -> m.Command:
        """Send a message and wait for the reply or a disconnect."""
        reply = asyncio.get_running_loop().create_future()
        self._waiting[reply_type, reply_subtype] = reply
        sending = asyncio.create_task(self.link.send(message, auth=reply_type == m.AUTH))
        lost = asyncio.create_task(self.link.closed.wait())
        try:
            pending = {reply, sending, lost}
            deadline = asyncio.get_running_loop().time() + self.REPLY_TIMEOUT
            while not reply.done():
                left = deadline - asyncio.get_running_loop().time()
                done, pending = await asyncio.wait(pending, timeout=left, return_when=asyncio.FIRST_COMPLETED)
                if sending in done:
                    sending.result()  # raises if sending failed
                if lost in done and not reply.done():
                    raise ConnectionError("the watch closed the connection")
                if not done:
                    raise ConnectionError("the watch did not answer")
            return reply.result()
        finally:
            sending.cancel()
            lost.cancel()
            self._waiting.pop((reply_type, reply_subtype), None)

    def _handle(self, data: bytes) -> None:
        try:
            command = m.Command.parse(data)
            kind = command.type, command.subtype
            if kind not in self._seen:  # live data arrives every second, so log each kind once
                self._seen.add(kind)
                log.debug("first message of type %d subtype %d (%d bytes)", *kind, len(data))
            if kind == (m.AUTH, m.AUTH_CONFIRM):
                self.crypto.ready = True  # everything after this message is encrypted
            waiting = self._waiting.get(kind)
            if waiting and not waiting.done():
                waiting.set_result(command)
                return
            reading = m.parse_reading(command)
        except (WireError, TypeError, AttributeError) as error:
            log.warning("could not read a message: %s", error)
            return
        if reading:
            self._on_reading(reading)
