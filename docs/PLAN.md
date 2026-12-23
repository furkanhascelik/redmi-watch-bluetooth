# Plan

## Goal

An application on a Windows computer that connects to a Redmi Watch 3 Active over Bluetooth, reads information
from it and shows that information while it changes.

## Requirements

| Assignment step | What the app must do |
| --- | --- |
| 1. Plan | Describe how the connection is established and supported (this document) |
| 2. Bluetooth connection | Find the watch, connect, authenticate, recover from a lost connection |
| 3. Retrieve information | Read heart rate, steps, calories, battery and wear state, and show them |
| 4. Test | Confirm that connecting and reading work ([TESTING.md](TESTING.md)) |
| 5. Share | Publish the project on GitHub |

## Decisions

| Decision | Reason |
| --- | --- |
| Two Bluetooth links | Bluetooth LE is the usual link for small sensor readings, but some firmware versions of this watch family accept data only over classic Bluetooth. Our watch turned out to need classic Bluetooth |
| Known address first | A watch that does not announce itself can still be called over classic Bluetooth by its address. Without an address the app searches with Bluetooth LE |
| Steps from activity files | The live data of our watch always reports 0 steps, so the app reads the daily summary file that the watch keeps |
| Python with the Bleak library | Bleak uses the Bluetooth support built into Windows, so no driver is needed |
| Page in the browser | No extra user interface package is needed |
| Read-only | The app never changes settings on the watch |

## Establishing the connection

This is the Bluetooth LE path. Over classic Bluetooth the app calls the watch by its address and opens a serial port
connection (RFCOMM). Everything from the first nonce onwards is the same.

```mermaid
sequenceDiagram
    participant App
    participant Watch
    Watch-->>App: Advertisement with its name
    App->>Watch: Connect, discover services
    App->>Watch: Subscribe to notifications (0x0051, 0x0052)
    Note over App,Watch: The MTU is agreed (largest packet)
    App->>Watch: Random nonce A
    Watch->>App: Random nonce B and proof that it knows the auth key
    Note over App: Derive session keys, check the proof
    App->>Watch: Own proof
    Watch->>App: Accepted
    Note over App,Watch: From here on every message is encrypted
    App->>Watch: Request device info, battery, wear state
    App->>Watch: Request today's summary file (repeated every 30 s)
    App->>Watch: Start live data
    loop While connected
        Watch->>App: Heart rate
    end
```

## Supporting the connection

```mermaid
stateDiagram-v2
    [*] --> Scanning
    Scanning --> Connecting: watch found
    Scanning --> Waiting: not found in 15 s
    Connecting --> Authenticating: link open
    Connecting --> Waiting: error
    Authenticating --> Live: keys match
    Authenticating --> Failed: wrong auth key
    Authenticating --> Waiting: no answer in 8 s
    Live --> Waiting: link lost or silent for 75 s
    Waiting --> Scanning: after 2 s, longer after repeated errors
    Failed --> [*]
```

- **Lost link:** the app searches again, and waits longer after each failure so it does not drain the battery.
- **Unrecognised watch:** if no device announces the expected name, the app lists the Bluetooth devices in range
  and the user picks the watch.
- **Silent watch:** a link can stay open while nothing arrives. If live data stops for 20 seconds the app asks for
  it again. If nothing at all arrives for 75 seconds it reconnects.
- **Wrong auth key:** trying again cannot help, so the app stops and says so.
- **Lost chunk:** the app asks for exactly the missing part of a message.
- **Disconnect:** the app switches live data off first, so the watch's sensor returns to normal.
- **Old values:** the heart rate disappears when the connection ends, so an old value never looks current.

## Risks

| Risk | Answer |
| --- | --- |
| The protocol is not documented by Xiaomi | Follow Gadgetbridge and compare our bytes with its output |
| The auth key is hard to obtain | The app can search Mi Fitness log files for it |
| Firmware differences | Two Bluetooth links and two classic framing versions are supported |
| No watch at hand while developing or grading | Demo mode with a simulated watch |
