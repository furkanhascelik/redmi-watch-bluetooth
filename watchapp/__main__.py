"""Start the app:  python -m watchapp  [--demo]"""

import argparse
import logging
import logging.handlers
import time
import webbrowser

from . import __version__, logfile
from .manager import BluetoothFinder, WatchManager
from .server import AppServer
from .simulator import SimulatedFinder
from .state import AppState


def main() -> None:
    parser = argparse.ArgumentParser(prog="watchapp", description=__doc__)
    parser.add_argument("--demo", action="store_true", help="use a simulated watch instead of Bluetooth")
    parser.add_argument("--name", default="Redmi Watch 3 Active", help="start of the watch's Bluetooth name")
    parser.add_argument("--port", type=int, default=8317)
    parser.add_argument("--no-browser", action="store_true", help="do not open the page automatically")
    args = parser.parse_args()

    log_file = logfile.path()
    handler = logging.handlers.RotatingFileHandler(log_file, maxBytes=1_000_000, backupCount=1, encoding="utf-8")
    logging.basicConfig(handlers=[handler], format="%(asctime)s %(levelname)s %(name)s: %(message)s")
    logging.getLogger("watchapp").setLevel(logging.DEBUG)
    logging.getLogger("watchapp").info("version %s started, demo=%s", __version__, args.demo)

    state = AppState(simulated=args.demo)
    manager = WatchManager(state, SimulatedFinder() if args.demo else BluetoothFinder(args.name, state))
    for port in range(args.port, args.port + 10):
        try:
            server = AppServer(port, state, manager, args.demo)
            break
        except OSError:
            continue
    else:
        raise SystemExit("No free port found. Close other copies of the app and try again.")

    url = f"http://127.0.0.1:{port}/"
    print(f"Redmi Watch Bluetooth is running at {url}")
    print(f"Log file: {log_file}")
    print("Keep this window open. Press Ctrl+C to stop.")
    if not args.no_browser:
        webbrowser.open(url)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("Stopping.")
    finally:
        manager.disconnect()
        time.sleep(0.2)


if __name__ == "__main__":
    main()
