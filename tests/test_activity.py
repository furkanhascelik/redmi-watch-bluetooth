"""Reading the activity files of the watch."""

import struct
import time
import zlib
from datetime import datetime

import pytest

from watchapp.activity import FileAssembler, FileId, parse_details, parse_file_list, todays_totals

NOW = datetime(2026, 12, 23, 12, 0).timestamp()
MIDNIGHT = datetime(2026, 12, 23).timestamp()


def make_file(start, version=2, detail=0, header="9000c000", body=b""):
    raw = struct.pack("<IbBB", int(start), 12, version, detail)
    data = raw + b"\0" + bytes.fromhex(header) + body
    return FileId.parse(raw), data + struct.pack("<I", zlib.crc32(data))


def test_file_ids():
    daily, summary, sleep, workout = parse_file_list(
        b"".join(struct.pack("<IbBB", 1, 12, 3, flags) for flags in (0, 1, 8 << 2, 1 << 7 | 8 << 2 | 1)) + bytes(7))
    assert daily.is_daily and summary.is_daily and not sleep.is_daily and not workout.is_daily
    assert workout.sport and workout.subtype == 8 and workout.version == 3


def test_only_minutes_of_today_count():
    minutes = b"".join(struct.pack("<HB", steps, 70) for steps in (100, 100, 20, 30))
    file, data = make_file(MIDNIGHT - 120, body=minutes)
    assert todays_totals({file: data}, NOW) == {"steps": 50, "calories": 0}


def test_overlapping_files_are_not_counted_twice():
    first = make_file(MIDNIGHT, body=struct.pack("<HBHB", 10, 70, 20, 70))
    second = make_file(MIDNIGHT + 60, body=struct.pack("<HBHB", 20, 70, 30, 70))
    assert todays_totals(dict([first, second]), NOW)["steps"] == 60


def test_all_groups_and_the_optional_one():
    # Every group present; the first record has the optional group, the second does not.
    group = bytes(1 + 2 + 1 + 1 + 2 + 1 + 1)
    file, data = make_file(MIDNIGHT, version=3, header="ffffffffff",
                           body=struct.pack("<HB", 1 << 14 | 25, 3) + group + b"\xff" + struct.pack("<HB", 15, 4) + group)
    assert [record[1:] for record in parse_details(file, data)] == [(25, 3), (15, 4)]


@pytest.mark.parametrize("version, header", [(3, "fff9f8"), (5, "ffffffff")])
def test_summary_of_today_is_used(version, header):
    body = (struct.pack("<IHB", 4321, 210, 84) + struct.pack("<BBIBIB", 70, 120, int(MIDNIGHT) + 9, 60, int(MIDNIGHT) + 5, 80)
            + b"\x20\x30\x10" + b"\0\x03\0" + struct.pack("<H", 210) + bytes(14))
    file, data = make_file(MIDNIGHT, version=version, detail=1, header=header, body=body)
    assert todays_totals({file: data}, NOW) == {"steps": 4321, "calories": 210}
    old, old_data = make_file(MIDNIGHT - 86400, version=version, detail=1, header=header, body=body)
    assert todays_totals({old: old_data}, NOW) == {}


@pytest.mark.parametrize("version, header, body", [(9, "9000c000", b"abc"), (2, "00000000", b"abc"), (2, "9000c000", b"ab")])
def test_unreadable_files_do_not_invent_values(version, header, body):
    file, data = make_file(MIDNIGHT, version=version, header=header, body=body)
    assert todays_totals({file: data}, time.time()) == {}


def test_parts_are_joined_and_checked():
    _, data = make_file(MIDNIGHT, body=bytes(range(30)))
    parts = [struct.pack("<HH", 3, n + 1) + data[n * 16:(n + 1) * 16] for n in range(3)]
    assembler = FileAssembler()
    assert [assembler.add(part) for part in parts] == [None, None, data]
    assert assembler.add(parts[1]) is None, "a missing first part is noticed"
    damaged = [parts[0], parts[1][:-1] + b"X", parts[2]]
    assert [assembler.add(part) for part in damaged] == [None, None, None]
