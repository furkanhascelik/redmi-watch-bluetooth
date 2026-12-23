"""Mutual authentication and encryption for one connection.

1. App and watch each send 16 random bytes (a nonce).
2. Both derive the same session keys from those nonces and the 16-byte auth key.
3. Each side proves it knows the keys by sending an HMAC of the nonces.

The auth key itself is never transmitted, and new nonces give new keys every time.
"""

import hashlib
import hmac
import re
import secrets
import struct
from collections import Counter

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.ciphers.aead import AESCCM

__all__ = ["InvalidTag", "SessionCrypto", "derive_keys", "find_auth_keys", "find_watch_address", "parse_address",
           "parse_auth_key"]


def _hmac(key: bytes, data: bytes) -> bytes:
    return hmac.new(key, data, hashlib.sha256).digest()


def parse_auth_key(text: str) -> bytes:
    """Accepts 32 hex digits, with or without 0x, spaces or colons."""
    cleaned = re.sub(r"[\s:\-]", "", text or "").lower().removeprefix("0x")
    if not re.fullmatch(r"[0-9a-f]{32}", cleaned):
        raise ValueError("The auth key must be 32 characters long and contain only 0-9 and a-f.")
    return bytes.fromhex(cleaned)


def find_auth_keys(text: str) -> list[str]:
    """Find auth keys in Mi Fitness log text. Newest first, best field names first."""
    pattern = r"(encryptKey|authKey|huamiAuthKey|token)[^0-9A-Za-z]{1,8}(?:0x)?([0-9a-f]{32})(?![0-9a-z])"
    named, tokens = [], []
    for field, key in re.findall(pattern, text, re.IGNORECASE):
        (tokens if field.lower() == "token" else named).append(key.lower())
    return list(dict.fromkeys(named[::-1] + tokens[::-1]))


def parse_address(text: str) -> str:
    """Accepts a Bluetooth address written with colons, dashes, spaces or nothing in between."""
    digits = re.sub(r"[\s:\-]", "", text or "").upper()
    if not re.fullmatch(r"[0-9A-F]{12}", digits):
        raise ValueError("A Bluetooth address looks like A1:B2:C3:D4:E5:F6.")
    return ":".join(re.findall("..", digits))


def find_watch_address(text: str, auth_key: str) -> str | None:
    """Find the watch's Bluetooth address in the logs.

    The address logged right next to the auth key is the best match. Without one,
    the most frequent address is used, because these logs are about the watch.
    """
    pattern = r"(?<![0-9A-F:\-])(?:[0-9A-F]{2}([:\-]))(?:[0-9A-F]{2}\1){4}[0-9A-F]{2}(?![0-9A-F:\-])"
    found = [(match.start(), parse_address(match[0])) for match in re.finditer(pattern, text, re.IGNORECASE)]
    found = [item for item in found
             if item[1] not in ("00:00:00:00:00:00", "02:00:00:00:00:00", "FF:FF:FF:FF:FF:FF")]
    if not found:
        return None
    keys = [match.start() for match in re.finditer(auth_key, text, re.IGNORECASE)]
    distance, address = min((abs(position - key), address) for position, address in found for key in keys or [0])
    if keys and distance < 1500:
        return address
    return Counter(address for _, address in found).most_common(1)[0][0]


def derive_keys(auth_key: bytes, app_nonce: bytes, watch_nonce: bytes) -> bytes:
    """HKDF-SHA256 that yields 64 bytes of key material."""
    root = _hmac(app_nonce + watch_nonce, auth_key)
    output = block = b""
    for counter in (1, 2):
        block = _hmac(root, block + b"miwear-auth" + bytes([counter]))
        output += block
    return output


class SessionCrypto:
    def __init__(self, auth_key: bytes, app_nonce: bytes | None = None):
        self.auth_key = auth_key
        self.app_nonce = app_nonce or secrets.token_bytes(16)
        self.ready = False  # becomes True once the watch accepted our proof
        self._rx_key = self._tx_key = self._rx_iv = self._tx_iv = b""

    def accept_watch_nonce(self, watch_nonce: bytes, watch_proof: bytes) -> bytes | None:
        """Verify the watch and return our own proof, or None if the auth key is wrong."""
        material = derive_keys(self.auth_key, self.app_nonce, watch_nonce)
        self._rx_key, self._tx_key = material[:16], material[16:32]
        self._rx_iv, self._tx_iv = material[32:36], material[36:40]
        expected = _hmac(self._rx_key, watch_nonce + self.app_nonce)
        if not hmac.compare_digest(expected, watch_proof):
            return None
        return _hmac(self._tx_key, self.app_nonce + watch_nonce)

    # BLE and classic v1 use AES-CCM with a 4-byte tag, so tampering is detected.
    def encrypt(self, data: bytes, counter: int) -> bytes:
        return AESCCM(self._tx_key, 4).encrypt(self._tx_iv + struct.pack("<II", 0, counter), data, None)

    def decrypt(self, data: bytes) -> bytes:
        return AESCCM(self._rx_key, 4).decrypt(self._rx_iv + bytes(8), data, None)

    # Classic v2 uses AES-CTR (the protocol fixes the IV to the key itself).
    def encrypt_v2(self, data: bytes) -> bytes:
        return self._ctr(self._tx_key, data)

    def decrypt_v2(self, data: bytes) -> bytes:
        return self._ctr(self._rx_key, data)

    @staticmethod
    def _ctr(key: bytes, data: bytes) -> bytes:
        cipher = Cipher(algorithms.AES(key), modes.CTR(key)).encryptor()
        return cipher.update(data) + cipher.finalize()
