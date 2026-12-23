# Protocol

What the app and the watch send each other. Numbers with several bytes are little-endian.

## Bluetooth LE service

| Item | UUID | Use |
| --- | --- | --- |
| Service | `0xFE95` | Registered to Xiaomi |
| Characteristic | `0x0051` | Watch to app |
| Characteristic | `0x0052` | App to watch |

Both characteristics notify, because acknowledgements travel in the opposite direction to the data.

## Packets

One packet carries at most MTU - 3 bytes. A message that fits is sent whole. A larger one is split.

| Bytes | Meaning |
| --- | --- |
| `00 00 02 02 ...` | Single message, not encrypted (only during authentication) |
| `00 00 02 01 ...` | Single message, encrypted |
| `00 00 03 00` | Message received |
| `00 00 00 e nn nn` | Start of a message in *n* chunks, *e* = encrypted |
| `00 00 01 01` | Ready for the chunks |
| `nn nn ...` | Chunk number *n*, counting from 1 |
| `00 00 01 00` | All chunks received |
| `00 00 01 05 nn nn ...` | Send these chunks again |

This is a stop-and-wait protocol: the next message is sent only after the previous one is acknowledged.

## Authentication and encryption

The app and the watch share a 16-byte auth key, which is never sent.

1. The app sends 16 random bytes, nonce A.
2. The watch answers with nonce B and `HMAC(watch key, B + A)`.
3. The app sends `HMAC(app key, A + B)` and a short encrypted description of itself.
4. The watch accepts.

HKDF-SHA256 turns the auth key and both nonces into the session keys: 16 bytes for each direction and 4 bytes of
initialisation vector for each direction. Because the nonces are random, every connection has different keys.

Messages are encrypted with AES-128-CCM. A 4-byte tag reveals any change to the data. The app numbers its messages
and uses the number in the encryption, so no two messages from the app are encrypted the same way.

## Messages

Messages are Protocol Buffers. Each one has a type (field 1), a subtype (field 2) and a body.

| Type, subtype | Direction | Content |
| --- | --- | --- |
| 1, 26 | Both | Nonces |
| 1, 27 | Both | Proof and result |
| 2, 1 | Both | Battery level and charging state |
| 2, 2 | Both | Firmware version and model |
| 2, 78 and 2, 79 | Both, watch | Charging and wear state |
| 8, 45 and 8, 46 | App | Start and stop live data |
| 8, 47 | Watch | Heart rate, and on some watches steps and calories |
| 8, 1 | Both | List of today's activity files |
| 8, 3 | App | Request for one activity file |

### Activity files

Files arrive on their own channel (classic Bluetooth) or characteristic `0x0053` (Bluetooth LE) in numbered parts. Each
part starts with the number of parts and its own number, 2 bytes each. The file ends with a CRC-32.

Each file starts with a 7-byte name: start time, time zone, version and kind. The app uses the daily summary. In
version 3, which our watch sends, the steps are the 4 bytes at position 11 and the calories the 2 bytes at position 36.
Other watches may send only minute-by-minute details, and the app then adds up the minutes since midnight.

The watch does not always list the files again after 30 seconds, so the step count can be up to about a minute old.
The app does not confirm the files as received, so Mi Fitness can still collect them.

### Example

The live data message `08 08 10 2f 52 11 ba 02 0e 08 b9 60 10 c1 02 18 04 20 48 28 00 30 06` means:

| Bytes | Meaning |
| --- | --- |
| `08 08` | Type 8, health |
| `10 2f` | Subtype 47, live data |
| `52 11 ba 02 0e` | Health body (17 bytes) with live data (14 bytes) |
| `08 b9 60` | Steps: 12345 |
| `10 c1 02` | Calories: 321 |
| `18 04` | Not used by the app |
| `20 48` | Heart rate: 72 |
| `28 00` | Not used by the app |
| `30 06` | Hours with standing: 6 |

## Classic Bluetooth

This is the link our watch uses. The same messages travel over the serial port profile (RFCOMM) with different framing. The app asks for the version
first and then uses the matching frame. Our watch speaks version 1.

RFCOMM already delivers bytes reliably and in order, so version 1 needs no chunks or acknowledgements of its own. It is
a stream without message boundaries, though, so each frame carries a start marker, its length and an end marker.

| Version | Frame | Encryption |
| --- | --- | --- |
| 1 | `ba dc fe`, channel, flags, length, opcode, serial, data type, payload, `ef` | AES-CCM |
| 2 | `a5 a5`, type, sequence, length, CRC-16, payload | AES-CTR |
