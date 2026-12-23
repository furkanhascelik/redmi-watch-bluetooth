"""Byte-for-byte checks against an independent implementation.

The expected values were produced by Gadgetbridge's own packet classes, its key
derivation and its xiaomi.proto schema, not by this project's code.
"""

import pytest

from watchapp import messages as m
from watchapp.classic import VERSION_REQUEST, FramingV1, FramingV2
from watchapp.crypto import (
    InvalidTag,
    SessionCrypto,
    derive_keys,
    find_auth_keys,
    find_watch_address,
    parse_address,
    parse_auth_key,
)
from watchapp.protowire import WireError, decode, encode


def seq(start, count):
    return bytes(range(start, start + count))


class PlainCrypto(SessionCrypto):
    """Leaves CCM data unchanged so only the framing is compared."""

    def __init__(self):
        super().__init__(bytes(16))
        self.ready = True
        self._tx_key = self._rx_key = seq(100, 16)

    def encrypt(self, data, counter):
        return data

    decrypt = staticmethod(lambda data: data)


def test_key_derivation():
    assert derive_keys(seq(0, 16), seq(32, 16), seq(64, 16)).hex() == (
        "bf7d786962bac07d95f27b7262e98662a663286500577e743b84c1337bb41b35"
        "7fee39ad677424912406dbc08d1f5e265391559ff0b4cab17586199d7805a2ea")


def test_ctr_encryption():
    assert PlainCrypto().encrypt_v2(seq(0, 40)).hex() == (
        "ce000286b96c0b9281334cc12653f67251f13c818d7f318ab0f0e24a8b709b9518e42df79a33a779")


def test_outgoing_messages():
    assert m.auth_nonce(seq(0, 16)).hex() == "0801101a1a15f201120a10000102030405060708090a0b0c0d0e0f"
    assert m.auth_confirm(seq(0, 32), seq(0, 20)).hex() == (
        "0801101b1a3b8202380a20000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f"
        "1214000102030405060708090a0b0c0d0e0f10111213")
    assert m.client_info().hex() == "080015000004421a0f5265646d6920576174636820424c4520e0012a02454e"
    assert m.request(m.HEALTH, m.HEALTH_REALTIME_START).hex() == "0808102d"
    assert m.activity_files_today().hex() == "0808100152042a020800"
    assert m.activity_file(seq(1, 7)).hex() == "080810035209120701020304050607"
    assert m.parse_file_ids(m.Command.parse(bytes.fromhex("080810015210120e0102030405060708090a0b0c0d0e"))) == seq(1, 14)


def test_watch_nonce():
    command = m.Command.parse(bytes.fromhex(
        "0801101a1a37fa01340a10000102030405060708090a0b0c0d0e0f"
        "1220000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f"))
    assert m.parse_watch_nonce(command) == (seq(0, 16), seq(0, 32))


@pytest.mark.parametrize("raw, expected", [
    ("08021001220c120a0a08085710021a020802", {"battery": 87, "charging": False}),
    ("0802100222251a230a0931323334352f4142431205312e322e331a00220d7265646d692e77617463682e78",
     {"firmware": "1.2.3", "model": "redmi.watch.x"}),
    ("0802104e220b8203080800103718012000", {"charging": False, "battery": 55, "worn": True}),
    ("0802104f22078a030408011002", {"charging": True, "worn": False}),
    ("0808102f5211ba020e08b96010c1021804204828003006",
     {"steps": 12345, "calories": 321, "heart_rate": 72}),
    ("0808102f5209ba020608001000204b", {"heart_rate": 75}),
    ("08041063", {}),
])
def test_readings(raw, expected):
    assert m.parse_reading(m.Command.parse(bytes.fromhex(raw))) == expected


def test_damaged_messages_are_rejected():
    for raw in ("0a05aabb", "08", "ffffffffffffffffffffff", "0b", "00"):
        with pytest.raises(WireError):
            decode(bytes.fromhex(raw))


def test_large_numbers_round_trip():
    assert decode(encode((1, 2**32 - 1), (100, "ü"))) == {1: 2**32 - 1, 100: "ü".encode()}


def test_classic_v1_frames():
    framing = FramingV1(PlainCrypto())
    assert VERSION_REQUEST.hex() == "badcfe00c00300000000ef"
    assert framing.frame(seq(1, 30), auth=True).hex() == (
        "badcfe028021000200020102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1eef")
    assert framing.frame(seq(1, 8), auth=False).hex() == "badcfe02800d0002010101000102030405060708ef"


def test_classic_v2_packets():
    framing = FramingV2(PlainCrypto())
    assert framing.session_request().hex() == "a5a50200150086cb0101030001000002020000fc030200200004021027"
    assert framing.frame(seq(1, 30), auth=True).hex() == (
        "a5a5030020008b0701010102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e")
    assert framing.frame(seq(1, 8), auth=False).hex() == "a5a503010a00d82c0102cf030381b86f0a9d"
    assert framing.packet(FramingV2.ACK, 7).hex() == "a5a5010700000000"


@pytest.mark.parametrize("framing, frame, body", [
    (FramingV1(PlainCrypto()), "badcfe018009000200020304050607ffef", "0304050607ff"),
    (FramingV2(PlainCrypto()), FramingV2(PlainCrypto()).packet(3, 0, b"\1\1\3\4\xff").hex(), "0304ff"),
])
def test_classic_reassembly(framing, frame, body):
    """Frames may arrive in pieces, back to back and with noise in between."""
    frame, buffer, found = bytes.fromhex(frame), bytearray(), []
    for byte in b"\0noise" + frame + b"\xba\xa5" + frame + frame:
        buffer.append(byte)
        while item := framing.parse(buffer):
            found.append(item[:2])
    assert found == [("message", bytes.fromhex(body))] * 3


def test_corrupted_v2_packet_is_dropped():
    framing = FramingV2(PlainCrypto())
    good = framing.packet(FramingV2.DATA, 0, b"\1\1ok")
    bad = good[:-1] + b"X"
    buffer = bytearray(bad + good)
    assert framing.parse(buffer)[:2] == ("message", b"ok")
    assert framing.parse(buffer) is None


def test_tampered_message_is_detected():
    app, watch = SessionCrypto(bytes(16)), SessionCrypto(bytes(16))
    app._tx_key = watch._rx_key = seq(0, 16)
    app._tx_iv = watch._rx_iv = seq(0, 4)
    sealed = app.encrypt(b"hello", 0)
    assert watch.decrypt(sealed) == b"hello"
    with pytest.raises(InvalidTag):
        watch.decrypt(bytes([sealed[0] ^ 1]) + sealed[1:])


def test_auth_key_formats():
    key = "00112233445566778899aabbccddeeff"
    for text in (key, "0x" + key, key.upper(), f"  {key}\n", " ".join(key[i:i + 2] for i in range(0, 32, 2))):
        assert parse_auth_key(text).hex() == key
    for text in ("", None, key[:-1], key + "0", "g" * 32):
        with pytest.raises(ValueError):
            parse_auth_key(text)


def test_finding_keys_in_logs():
    old, new, token = "a" * 32, "0123456789abcdef" * 2, "b" * 32
    log = (f'12:00 device {{"encryptKey":"{old}","mac":"AA:BB"}}\n12:01 token={token}\n'
           f'12:02 authKey: 0x{new}, ok\n12:03 {{\\"encryptKey\\":\\"{new.upper()}\\"}}\n'
           f'12:04 encryptKey={"c" * 64}\n12:05 sha {"d" * 32}')
    assert find_auth_keys(log) == [new, old, token]
    assert find_auth_keys("nothing here") == []


def test_finding_the_watch_address_in_logs():
    key = "0123456789abcdef" * 2
    near = f'{{"mac":"a1:b2:c3:d4:e5:f6","did":"x","encryptKey":"{key}"}}'
    assert find_watch_address("phone 11:22:33:44:55:66 " + "." * 500 + near, key) == "A1:B2:C3:D4:E5:F6"
    assert find_watch_address(f"02:00:00:00:00:00 {key}", key) is None
    far = "11:22:33:44:55:66 A1-B2-C3-D4-E5-F6 a1:b2:c3:d4:e5:f6" + "." * 5000 + key
    assert find_watch_address(far, key) == "A1:B2:C3:D4:E5:F6", "most frequent address"
    assert find_watch_address("hash 11:22:33:44:55:66:77:88 " + key, key) is None


def test_address_formats():
    for text in ("a1:b2:c3:d4:e5:f6", "A1-B2-C3-D4-E5-F6", " a1b2c3d4e5f6 "):
        assert parse_address(text) == "A1:B2:C3:D4:E5:F6"
    for text in ("", None, "A1:B2:C3:D4:E5", "A1:B2:C3:D4:E5:G6"):
        with pytest.raises(ValueError):
            parse_address(text)
