"""Reads today's steps and calories from the activity files stored on the watch.

The live data of some watches contains only the heart rate. The step count is then
available from the files the watch keeps for each day. The app only reads them. It
does not confirm them as received, so Mi Fitness can still collect them.
"""

import logging
import struct
import zlib
from dataclasses import dataclass
from datetime import datetime

log = logging.getLogger(__name__)

DAILY, DETAILS, SUMMARY = 0, 0, 1


@dataclass(frozen=True)
class FileId:
    raw: bytes
    timestamp: int
    version: int
    sport: bool
    subtype: int
    detail: int

    SIZE = 7

    @classmethod
    def parse(cls, raw: bytes) -> "FileId":
        timestamp, _, version, flags = struct.unpack("<IbBB", raw)
        return cls(raw, timestamp, version, bool(flags >> 7), flags >> 2 & 0x1F, flags & 3)

    @property
    def is_daily(self) -> bool:
        return not self.sport and self.subtype == DAILY and self.detail in (DETAILS, SUMMARY)


def parse_file_list(data: bytes) -> list[FileId]:
    ids = [FileId.parse(data[i:i + FileId.SIZE]) for i in range(0, len(data) - FileId.SIZE + 1, FileId.SIZE)]
    return [file for file in ids if file.timestamp]


class FileAssembler:
    """Joins the numbered parts of a file and checks its CRC-32."""

    def __init__(self):
        self._parts: list[bytes] = []

    def add(self, part: bytes) -> bytes | None:
        """Returns the finished file, or None while parts are missing."""
        if len(part) < 4:
            return None
        total, number = struct.unpack_from("<HH", part)
        if number == 1:
            self._parts = []
        if number != len(self._parts) + 1:
            log.warning("activity part %d of %d arrived out of order", number, total)
            self._parts = []
            return None
        self._parts.append(part[4:])
        if number < total:
            return None
        data, self._parts = b"".join(self._parts), []
        if len(data) < 13 or zlib.crc32(data[:-4]) != struct.unpack("<I", data[-4:])[0]:
            log.warning("dropped an activity file with a wrong checksum")
            return None
        return data


class _Groups:
    """Reads one record. A header nibble per group says whether the group is present."""

    def __init__(self, header: bytes, data: bytes, position: int):
        self.nibbles = [nibble for byte in header for nibble in (byte >> 4, byte & 15)]
        self.data, self.position, self.index = data, position, -1

    def next(self, size: int) -> tuple[int, int]:
        """Returns (header nibble, value); the nibble is 0 when the group is absent."""
        self.index += 1
        nibble = self.nibbles[self.index] if self.index < len(self.nibbles) else 0
        if not nibble & 8:
            return 0, 0
        value = int.from_bytes(self.data[self.position:self.position + size], "little")
        self.position += size
        if self.position > len(self.data):
            raise ValueError("activity record is cut off")
        return nibble, value


def parse_details(file: FileId, data: bytes) -> list[tuple[int, int, int]]:
    """Minute-by-minute records as (timestamp, steps, calories)."""
    header_size = {1: 4, 2: 4, 3: 5, 4: 6}.get(file.version)
    if header_size is None:
        raise ValueError(f"unknown details version {file.version}")
    header, body = data[8:8 + header_size], data[8 + header_size:-4]
    records, position = [], 0
    while position < len(body):
        groups = _Groups(header, body, position)
        nibble, value = groups.next(2)
        extra = nibble & 2 and value >> 14 & 1
        steps = value & 0x3FFF if nibble & 1 else 0
        nibble, value = groups.next(1)
        calories = value & 0x3F if nibble & 2 else 0
        for size in (1, 2, 1, 1, 2):  # activity, distance, heart rate, energy, unknown
            groups.next(size)
        if file.version >= 3:
            groups.next(1)  # blood oxygen
            groups.next(1)  # stress
        if extra:
            groups.next(1)
        if file.version >= 4:
            groups.next(2)
            groups.next(2)
        if groups.position == position:
            raise ValueError("activity record is empty")
        position = groups.position
        records.append((file.timestamp + 60 * len(records), steps, calories))
    return records


def parse_summary(file: FileId, data: bytes) -> tuple[int, int]:
    """Totals for the day as (steps, calories)."""
    header_size = {3: 3, 5: 4}.get(file.version)  # the Redmi Watch 3 Active uses version 3
    if header_size is None:
        raise ValueError(f"unknown summary version {file.version}")
    # Between the two values: heart rate (rest, highest, lowest, average), stress and standing hours.
    steps, calories = struct.unpack_from("<I21xH", data, 8 + header_size)
    return steps, calories


def start_of_day(now: float) -> float:
    return datetime.fromtimestamp(now).replace(hour=0, minute=0, second=0, microsecond=0).timestamp()


def todays_totals(files: dict[FileId, bytes], now: float) -> dict:
    """Combine the files that belong to today into {'steps': ..., 'calories': ...}."""
    midnight = start_of_day(now)
    minutes: dict[int, tuple[int, int]] = {}
    summary: tuple[int, int] | None = None
    readable = False
    for file, data in files.items():
        try:
            if file.detail == SUMMARY:
                totals = parse_summary(file, data)
                if file.timestamp >= midnight:
                    summary = totals
            else:
                records = parse_details(file, data)
                readable = True
                minutes.update({t: (steps, kcal) for t, steps, kcal in records if t >= midnight})
        except (ValueError, struct.error) as error:
            log.warning("could not read an activity file: %s", error)
    if not readable and summary is None:
        return {}
    steps = sum(value[0] for value in minutes.values())
    calories = sum(value[1] for value in minutes.values())
    if summary and summary[0] >= steps:
        return {"steps": summary[0], "calories": summary[1]}
    return {"steps": steps, "calories": calories}
