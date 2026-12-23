"""Keeps the watch connected: find, connect, authenticate, stream, reconnect."""

import asyncio
import logging
import threading
import time

from .session import WatchSession, WrongAuthKey
from .state import AppState

log = logging.getLogger(__name__)

NOT_FOUND = ("Watch not found. Turn off Bluetooth in your phone's settings, keep the watch next to "
             "this computer and wake its screen.")


class BluetoothFinder:
    """Yields links to try, one after the other.

    A watch whose address is known is called directly over classic Bluetooth, because
    it may not announce itself. After that the app searches with Bluetooth LE.
    """

    SCAN_SECONDS = 15

    def __init__(self, name_prefix: str, state: AppState):
        self.name_prefix, self.state = name_prefix, state
        self.address: str | None = None  # known when the user entered it or the logs contain it

    async def links(self):
        from . import ble, classic
        address = self.address or classic.paired_address(self.name_prefix)
        log.info("known address: %s", "yes" if address else "no")
        if address:
            yield classic.ClassicLink(address)
        device = await ble.find_watch(self.name_prefix, address, self.SCAN_SECONDS, self.state.set_nearby)
        if device:
            yield ble.BleLink(device)


class WatchManager:
    LIVE_TIMEOUT = 20      # restart live updates when none arrive for this long
    SILENCE_TIMEOUT = 75   # reconnect when nothing at all arrives for this long
    BATTERY_INTERVAL = 60
    ACTIVITY_INTERVAL = 30
    SETTLE_TIME = 1.5      # the watch needs a moment between two connections
    CHECK_INTERVAL = 2.0
    RETRY_DELAYS = (2, 4, 8, 15, 30)

    def __init__(self, state: AppState, finder):
        self.state, self.finder = state, finder
        self._task: asyncio.Task | None = None
        self._last_any = self._last_live = 0.0
        self._loop = asyncio.new_event_loop()
        threading.Thread(target=self._run_loop, name="bluetooth", daemon=True).start()

    def _run_loop(self) -> None:
        asyncio.set_event_loop(self._loop)
        self._loop.run_forever()

    # -- called from other threads ---------------------------------------

    def connect(self, auth_key: bytes) -> None:
        self._call(self._restart(auth_key))

    def disconnect(self) -> None:
        self._call(self._stop())
        self.state.set_phase("idle", "Disconnected.")

    def _call(self, coroutine) -> None:
        asyncio.run_coroutine_threadsafe(coroutine, self._loop).result(timeout=20)

    # -- on the Bluetooth thread -----------------------------------------

    async def _restart(self, auth_key: bytes) -> None:
        await self._stop()
        self._task = asyncio.create_task(self._keep_connected(auth_key))

    async def _stop(self) -> None:
        if self._task:
            self._task.cancel()
            await asyncio.gather(self._task, return_exceptions=True)
            self._task = None
            await asyncio.sleep(self.SETTLE_TIME)

    async def _keep_connected(self, auth_key: bytes) -> None:
        failures = 0
        while True:
            self.state.set_phase("scanning", "Looking for the watch.")
            problem = NOT_FOUND
            try:
                async for link in self.finder.links():
                    session = WatchSession(link, auth_key, self._on_reading)
                    was_live = False
                    try:
                        await self._start(session)
                        failures, was_live = 0, True
                        await self._stream(session)
                    except WrongAuthKey as error:
                        self.state.set_phase("failed", f"{error} Check the key and connect again.", error=True)
                        return
                    except Exception as error:
                        log.warning("%s: %s: %s", link.name, type(error).__name__, error)
                        problem = f"{link.name}: {error or type(error).__name__}"
                    finally:
                        await session.close()
                    if was_live:
                        break  # this link works, so return to it instead of trying another one
                    self.state.set_phase("scanning", f"{problem.rstrip('.')}. Searching for the watch.")
            except Exception as error:  # for example: Bluetooth is switched off
                log.exception("search failed")
                problem = f"Bluetooth problem: {error or type(error).__name__}"
            if problem == NOT_FOUND:
                delay = self.RETRY_DELAYS[0]  # searching already takes a while, so start again soon
            else:
                delay = self.RETRY_DELAYS[min(failures, len(self.RETRY_DELAYS) - 1)]
                failures += 1
            self.state.set_phase("waiting", f"{problem.rstrip('.')}. Trying again in {delay} s.", error=True)
            await asyncio.sleep(delay)

    async def _start(self, session: WatchSession) -> None:
        link = session.link.name
        self.state.set_phase("connecting", f"Connecting over {link}.", link=link)
        await session.open()
        self.state.set_phase("authenticating", "Checking the auth key.", link=link)
        await session.authenticate()
        self.state.set_phase("live", "Authenticated. Receiving data from the watch.", link=link)
        self._last_any = self._last_live = time.monotonic()
        await session.start_data()

    async def _stream(self, session: WatchSession) -> None:
        battery_at = time.monotonic()
        activity_at = float("-inf")
        while True:
            try:
                await asyncio.wait_for(session.link.closed.wait(), self.CHECK_INTERVAL)
                raise ConnectionError("connection lost")
            except asyncio.TimeoutError:
                pass
            now = time.monotonic()
            if now - self._last_any > self.SILENCE_TIMEOUT:
                raise ConnectionError("the watch stopped answering")
            if now - self._last_live > self.LIVE_TIMEOUT:
                self._last_live = now
                await session.restart_live_data()
            if now - battery_at > self.BATTERY_INTERVAL:
                battery_at = now
                await session.request_battery()
            if now - activity_at > self.ACTIVITY_INTERVAL:
                activity_at = now
                try:
                    await session.refresh_activity()
                except ConnectionError as error:  # steps are optional, a broken link is noticed above
                    log.warning("could not read today's steps: %s", error)

    def _on_reading(self, reading: dict) -> None:
        self._last_any = time.monotonic()
        if "heart_rate" in reading:
            self._last_live = self._last_any
        self.state.add_reading(reading)
