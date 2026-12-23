"""Messages the app sends to the watch and the readings it gets back.

Every message is a `Command` with a type (which service), a subtype (which
operation) and one nested message that carries the data.
"""

from dataclasses import dataclass

from .protowire import decode, encode, submessage

# Command types
AUTH, SYSTEM, HEALTH = 1, 2, 8

# Subtypes
AUTH_NONCE, AUTH_CONFIRM = 26, 27
HEALTH_FILES_TODAY, HEALTH_FILE_REQUEST = 1, 3
SYS_BATTERY, SYS_DEVICE_INFO, SYS_STATE_GET, SYS_STATE_EVENT = 1, 2, 78, 79
HEALTH_REALTIME_START, HEALTH_REALTIME_STOP, HEALTH_REALTIME_EVENT = 45, 46, 47


@dataclass
class Command:
    type: int
    subtype: int
    fields: dict

    @classmethod
    def parse(cls, data: bytes) -> "Command":
        fields = decode(data)
        return cls(fields.get(1, 0), fields.get(2, 0), fields)


def request(type_: int, subtype: int) -> bytes:
    """A command without data, e.g. 'send me the battery level'."""
    return encode((1, type_), (2, subtype))


def activity_files_today() -> bytes:
    return encode((1, HEALTH), (2, HEALTH_FILES_TODAY), (10, encode((5, encode((1, 0))))))


def activity_file(file_id: bytes) -> bytes:
    return encode((1, HEALTH), (2, HEALTH_FILE_REQUEST), (10, encode((2, file_id))))


def parse_file_ids(command: Command) -> bytes:
    return submessage(command.fields, 10).get(2, b"")


def auth_nonce(phone_nonce: bytes) -> bytes:
    auth = encode((30, encode((1, phone_nonce))))
    return encode((1, AUTH), (2, AUTH_NONCE), (3, auth))


def auth_confirm(proof: bytes, encrypted_info: bytes) -> bytes:
    auth = encode((32, encode((1, proof), (2, encrypted_info))))
    return encode((1, AUTH), (2, AUTH_CONFIRM), (3, auth))


def client_info() -> bytes:
    """Describes this app to the watch during authentication."""
    return encode((1, 0), (2, 33.0), (3, "Redmi Watch BLE"), (4, 224), (5, "EN"))


def parse_watch_nonce(command: Command) -> tuple[bytes, bytes]:
    fields = submessage(command.fields, 3, 31)
    return fields.get(1, b""), fields.get(2, b"")


def parse_reading(command: Command) -> dict:
    """Turn a command from the watch into a flat dict of readings (may be empty)."""
    key = (command.type, command.subtype)
    out = {}
    if key == (SYSTEM, SYS_BATTERY):
        battery = submessage(command.fields, 4, 2, 1)
        out["battery"] = battery.get(1)
        if battery.get(2) in (1, 2, 3):
            out["charging"] = battery[2] == 1
    elif key == (SYSTEM, SYS_DEVICE_INFO):
        info = submessage(command.fields, 4, 3)
        # Field 1 is the serial number. It identifies the owner's watch, so it is ignored.
        out["firmware"] = info.get(2, b"").decode(errors="replace") or None
        out["model"] = info.get(4, b"").decode(errors="replace") or None
    elif key == (SYSTEM, SYS_STATE_GET):
        state = submessage(command.fields, 4, 48)
        if 1 in state:
            out["charging"] = bool(state[1])
        out["battery"] = state.get(2)
        if 3 in state:
            out["worn"] = bool(state[3])
    elif key == (SYSTEM, SYS_STATE_EVENT):
        state = submessage(command.fields, 4, 49)
        if state.get(1) in (1, 2):
            out["charging"] = state[1] == 1
        if state.get(2) in (1, 2):
            out["worn"] = state[2] == 1
    elif key == (HEALTH, HEALTH_REALTIME_EVENT):
        stats = submessage(command.fields, 10, 39)
        if stats:
            out["heart_rate"] = stats.get(4, 0)
            if stats.get(1):  # some watches always send 0 here, see activity.py
                out["steps"] = stats[1]
                out["calories"] = stats.get(2, 0)
    return {name: value for name, value in out.items() if value is not None}
