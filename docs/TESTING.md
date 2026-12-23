# Testing

## Automated tests

Run them with `python -m pytest`. They need no watch and no Bluetooth adapter.

| Area | What is checked |
| --- | --- |
| Protocol | Key derivation, AES-CTR, classic framing and every message used match reference bytes produced by Gadgetbridge's own code and message definitions |
| Packet sizes | A full session works with an MTU of 23, 64, 185, 247 and 517 bytes |
| Lost data | Missing chunks are requested again, in both directions |
| Damaged data | Changed ciphertext, wrong checksums and invalid messages are rejected |
| Security | The auth key is never sent, packet counters are never reused, a wrong key stops the app |
| Connection | Reconnects after a lost link and after a silent link, restarts live data |
| Activity files | Only minutes of today are counted, none twice. Damaged or unknown files give no value instead of a wrong one |
| Classic Bluetooth | A full session works with both framing versions |
| Page and server | Connect, disconnect, CSV export, clear message for a bad key, no access from other websites |

The simulated watch and the app were written together, so a misunderstanding of the protocol could be in both. The
reference bytes from Gadgetbridge reduce that risk. Only the test with the real watch removes it.

## Test with the real watch

Status: **done**.

| # | Step | Expected result | Result |
| --- | --- | --- | --- |
| 1 | Start the app, connect with the auth key | All four connection steps show Done or Working | Passed |
| 2 | Compare the battery level with the watch | Same value | Passed |
| 3 | Compare the steps with the watch | Same value, up to a minute late | Passed |
| 4 | Wear the watch and compare the heart rate | Within a few beats of the watch | Passed |
| 5 | Walk 20 steps | The step count rises within about a minute | Passed |
| 6 | Take the watch off | On your wrist changes to No | Not supported by this watch. The app hides the field |
| 7 | Carry the watch out of range and return | The app reconnects by itself | Passed |
| 8 | Enter a wrong auth key | The app reports the wrong key and stops | Passed |
| 9 | Disconnect and save the CSV file | The file contains the readings | Passed |

### Problems found with the real watch

| Problem | Cause | Solution |
| --- | --- | --- |
| The app could not find the watch | The watch does not announce itself over Bluetooth LE | Call it by its address over classic Bluetooth |
| Steps and calories stayed at 0 | The live data of this watch always contains 0 for both | Read them from the daily summary file |
| The wear state stayed empty | The watch answers this request with an error | Hide the field when the watch does not report it |
| A wrong key looked like a connection at first | The message said "Connected" while the key was being checked | Say "Checking the auth key" and allow the watch a pause between connections |

| Detail | Value |
| --- | --- |
| Date | 23 December 2026 |
| Watch model and firmware | M2235W1, 2.7.92 |
| Connection type | Classic Bluetooth (RFCOMM), framing version 1 |
| App version | 1.2.0 to 1.4.0 |
