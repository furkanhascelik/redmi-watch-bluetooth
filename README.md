# Redmi Watch Bluetooth

A Windows app that connects to a **Redmi Watch 3 Active** over Bluetooth and shows live data from it:
heart rate, steps, active calories and battery level.

Coursework for CSE 317 Data Communication and Computer Networks.

![The app showing live data from a Redmi Watch 3 Active](docs/screenshot.png)

*Real data from a Redmi Watch 3 Active, received over classic Bluetooth.*

## Features

- Finds the watch, connects, authenticates and streams data without any other software
- Reconnects by itself when the watch goes out of range
- Works over Bluetooth LE and classic Bluetooth, and tries both. The watch used for testing answered over classic
  Bluetooth
- Checks the integrity of encrypted messages (over Bluetooth LE and classic framing version 1)
- Saves the readings as a CSV file
- Has a demo mode for trying the app without a watch

## Run it

You need Windows 10 or 11, Bluetooth, and [Python 3.10 or newer](https://www.python.org/downloads/).

1. Download or clone this repository.
2. Double-click `start.bat`. The first start installs two packages and takes about a minute.
3. The app opens in your browser at `http://127.0.0.1:8317`.

To try it without a watch, double-click `start-demo.bat` instead.

## Connect your watch

1. **Pair the watch with the Mi Fitness app** on your phone. This creates the watch's auth key.
   Do not unpair it afterwards, because that makes the key invalid.
2. **Get the auth key.** On Android it can often be found in the Mi Fitness logs. Connect the phone by USB, open
   `Android/data/com.xiaomi.wearable/files/log` and copy the `.log` files to the computer.
   Then choose **Find key in Mi Fitness logs** in the app. The Gadgetbridge project
   [describes other ways](https://gadgetbridge.org/basics/pairing/huami-xiaomi-server/).
3. **Turn off Bluetooth in the phone's settings.** The watch talks to one device at a time.
4. Choose **Connect with this key** and wear the watch. If the app does not recognise the watch, pick it from
   the list of devices in range, or enter its Bluetooth address (on the watch: Settings, About).

The auth key is a secret. The app keeps it in memory only and never writes it to a file or to the log.

## How it works

| Layer | File | Job |
| --- | --- | --- |
| Page | `watchapp/web/index.html` | Shows the data |
| Local server | `watchapp/server.py` | Serves the page to this computer only |
| Connection manager | `watchapp/manager.py` | Finds the watch, watches the connection, reconnects |
| Session | `watchapp/session.py` | Authenticates and requests data |
| Messages | `watchapp/messages.py`, `protowire.py` | Encodes and decodes Protocol Buffers |
| Security | `watchapp/crypto.py` | Derives session keys, encrypts and decrypts |
| Packets | `watchapp/gatt.py` | Splits messages to fit the MTU, acknowledges, asks for lost chunks |
| Bluetooth | `watchapp/ble.py`, `classic.py` | Talks to the Bluetooth adapter |

- [docs/PLAN.md](docs/PLAN.md): how the app establishes and supports the connection
- [docs/PROTOCOL.md](docs/PROTOCOL.md): what is sent over the air
- [docs/TESTING.md](docs/TESTING.md): what was tested and how

## Run the tests

```
pip install -r requirements-dev.txt
python -m pytest
```

## Credits and license

The watch's protocol is not published by Xiaomi. This app relies on the work of the
[Gadgetbridge](https://codeberg.org/Freeyourgadget/Gadgetbridge) project, which documented it in its source code.
The app is licensed under the GNU AGPL v3, like Gadgetbridge. See [LICENSE](LICENSE).

Developed with the help of an AI assistant (Claude), as the assignment allows.
This project is not affiliated with Xiaomi.
