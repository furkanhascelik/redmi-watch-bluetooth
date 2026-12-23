"""Bluetooth Low Energy link to the watch (GATT), built on the Bleak library."""

import asyncio
import logging
from collections.abc import Callable

from bleak import BleakClient, BleakScanner
from bleak.backends.device import BLEDevice
from bleak.exc import BleakError

from .crypto import SessionCrypto
from .gatt import GattChannel

log = logging.getLogger(__name__)


def _uuid(short: int) -> str:
    return f"0000{short:04x}-0000-1000-8000-00805f9b34fb"


SERVICE = _uuid(0xFE95)       # Xiaomi's registered service
CHAR_FROM_WATCH = _uuid(0x51)  # the watch sends messages here
CHAR_TO_WATCH = _uuid(0x52)    # we send messages here
CHAR_ACTIVITY = _uuid(0x53)    # the watch sends activity files here


async def find_watch(name_prefix: str, address: str | None, timeout: float,
                     on_seen: Callable[[list[dict]], None]) -> BLEDevice | None:
    """Scan until the watch shows up, recognised by its name or its address.

    `on_seen` receives every device in range, strongest signal first, so the user
    can pick the watch when it does not announce its name.
    """
    seen: dict[str, dict] = {}

    def matches(device, advertisement) -> bool:
        known = seen.get(device.address, {})
        name = advertisement.local_name or device.name or known.get("name") or ""
        xiaomi = SERVICE in advertisement.service_uuids or SERVICE in advertisement.service_data
        seen[device.address] = {"address": device.address, "name": name, "signal": advertisement.rssi,
                                "xiaomi": xiaomi or known.get("xiaomi", False)}
        on_seen(sorted(seen.values(), key=lambda item: -item["signal"]))
        same_address = address is not None and device.address.upper() == address.upper()
        return same_address or name.lower().startswith(name_prefix.lower())

    found = await BleakScanner.find_device_by_filter(matches, timeout=timeout)
    log.info("scan: %s, %d devices in range", "watch found" if found else "watch not found", len(seen))
    for item in seen.values():
        log.debug("  %(address)s %(signal)s dBm xiaomi=%(xiaomi)s %(name)r", item)
    return found


class BleLink:
    name = "Bluetooth LE"

    def __init__(self, device: BLEDevice):
        self.device = device
        self.closed = asyncio.Event()
        self._client: BleakClient | None = None
        self._incoming: asyncio.Queue = asyncio.Queue()
        self._worker: asyncio.Task | None = None
        self._from_watch: GattChannel | None = None
        self._to_watch: GattChannel | None = None
        self._activity: GattChannel | None = None

    async def open(self, crypto: SessionCrypto, on_message: Callable[[bytes], None],
                   on_data: Callable[[bytes], None]) -> None:
        loop = asyncio.get_running_loop()
        self._client = BleakClient(
            self.device, timeout=20,
            disconnected_callback=lambda _: loop.call_soon_threadsafe(self.closed.set))
        await self._client.connect()
        if not self._client.services.get_characteristic(CHAR_TO_WATCH):
            raise BleakError("this device does not offer the Xiaomi watch service")

        self._from_watch = GattChannel(self._writer(CHAR_FROM_WATCH), self._max_write, crypto, on_message)
        self._to_watch = GattChannel(self._writer(CHAR_TO_WATCH), self._max_write, crypto, on_message)
        if self._client.services.get_characteristic(CHAR_ACTIVITY):
            self._activity = GattChannel(self._writer(CHAR_ACTIVITY), self._max_write, crypto, on_data)
        self._worker = asyncio.create_task(self._process_incoming())
        try:
            await self._subscribe()
        except (BleakError, OSError) as error:
            # Some firmware only talks to paired computers.
            log.info("subscribing failed (%s), pairing with the watch", error)
            await self._client.pair()
            await self._subscribe()

        # The larger packet size is agreed shortly after connecting.
        for _ in range(10):
            if self._client.mtu_size > 23:
                break
            await asyncio.sleep(0.1)
        log.info("connected, MTU %d", self._client.mtu_size)

    async def _subscribe(self) -> None:
        for uuid, channel in ((CHAR_TO_WATCH, self._to_watch), (CHAR_FROM_WATCH, self._from_watch),
                              (CHAR_ACTIVITY, self._activity)):
            if channel is None:
                continue
            await self._client.start_notify(
                uuid, lambda _, data, channel=channel: self._incoming.put_nowait((channel, bytes(data))))

    def _max_write(self) -> int:
        return min(self._client.mtu_size - 3, 244)

    def _writer(self, uuid: str):
        characteristic = self._client.services.get_characteristic(uuid)
        if characteristic is None:
            raise BleakError(f"characteristic {uuid} is missing")
        with_response = "write-without-response" not in characteristic.properties

        async def write(data: bytes) -> None:
            await self._client.write_gatt_char(characteristic, data, response=with_response)
        return write

    async def _process_incoming(self) -> None:
        """Handle notifications one at a time so replies stay in order."""
        while True:
            channel, packet = await self._incoming.get()
            try:
                await channel.handle_packet(packet)
            except (BleakError, OSError) as error:
                log.warning("could not answer the watch: %s", error)
            except Exception:
                log.exception("could not handle a packet")

    async def send(self, message: bytes, auth: bool = False) -> None:
        await self._to_watch.send(message)

    async def close(self) -> None:
        if self._worker:
            self._worker.cancel()
        for channel in (self._from_watch, self._to_watch, self._activity):
            if channel:
                channel.close()
        if self._client:
            try:
                await self._client.disconnect()
            except (BleakError, OSError) as error:
                log.info("disconnect: %s", error)
        self.closed.set()
