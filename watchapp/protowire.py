"""A small Protocol Buffers (proto2) wire-format codec.

The watch exchanges Protocol Buffers messages. We only need a handful of fields,
so instead of generated classes this module encodes and decodes the raw wire
format: every field is a tag (field number + wire type) followed by its value.
"""

import struct

VARINT, FIXED64, LENGTH, FIXED32 = 0, 1, 2, 5


class WireError(ValueError):
    """The bytes are not a valid Protocol Buffers message."""


def _varint(value: int) -> bytes:
    out = bytearray()
    while True:
        byte = value & 0x7F
        value >>= 7
        if value:
            out.append(byte | 0x80)
        else:
            out.append(byte)
            return bytes(out)


def encode(*fields: tuple) -> bytes:
    """Encode (field_number, value) pairs. int, float, str and bytes are supported."""
    out = bytearray()
    for number, value in fields:
        if isinstance(value, int):
            out += _varint(number << 3 | VARINT) + _varint(value)
        elif isinstance(value, float):
            out += _varint(number << 3 | FIXED32) + struct.pack("<f", value)
        else:
            raw = value.encode() if isinstance(value, str) else bytes(value)
            out += _varint(number << 3 | LENGTH) + _varint(len(raw)) + raw
    return bytes(out)


def _read_varint(data: bytes, pos: int) -> tuple[int, int]:
    result = shift = 0
    while True:
        if pos >= len(data) or shift > 63:
            raise WireError("bad varint")
        byte = data[pos]
        pos += 1
        result |= (byte & 0x7F) << shift
        if not byte & 0x80:
            return result, pos
        shift += 7


def decode(data: bytes) -> dict:
    """Decode a message into {field_number: value}. A repeated field keeps its last value."""
    fields, pos = {}, 0
    while pos < len(data):
        tag, pos = _read_varint(data, pos)
        number, wire_type = tag >> 3, tag & 7
        if number == 0:
            raise WireError("field number 0")
        if wire_type == VARINT:
            value, pos = _read_varint(data, pos)
        elif wire_type in (LENGTH, FIXED32, FIXED64):
            if wire_type == LENGTH:
                size, pos = _read_varint(data, pos)
            else:
                size = 4 if wire_type == FIXED32 else 8
            if pos + size > len(data):
                raise WireError("field is longer than the message")
            value, pos = data[pos:pos + size], pos + size
        else:
            raise WireError(f"unsupported wire type {wire_type}")
        fields[number] = value
    return fields


def submessage(fields: dict, *path: int) -> dict:
    """Follow nested message fields; returns {} when any step is missing."""
    for number in path:
        raw = fields.get(number)
        if not isinstance(raw, bytes):
            return {}
        fields = decode(raw)
    return fields
