"""Local web server for the app's page. Only this computer can reach it."""

import json
import logging
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from importlib.resources import files

from .crypto import find_auth_keys, find_watch_address, parse_address, parse_auth_key
from .manager import WatchManager
from .simulator import DEMO_KEY
from .state import AppState

log = logging.getLogger(__name__)
MAX_UPLOAD = 200 * 1024 * 1024


class Handler(BaseHTTPRequestHandler):
    server: "AppServer"

    def do_GET(self) -> None:
        if not self._is_local():
            return
        if self.path == "/":
            self._reply(200, "text/html; charset=utf-8", files(__package__).joinpath("web/index.html").read_bytes())
        elif self.path == "/api/state":
            state = self.server.state.snapshot()
            state["has_key"] = self.server.auth_key is not None
            self._json(200, state)
        elif self.path == "/readings.csv":
            self._reply(200, "text/csv; charset=utf-8", self.server.state.csv().encode(),
                        {"Content-Disposition": 'attachment; filename="readings.csv"'})
        else:
            self._json(404, {"error": "Not found."})

    def do_POST(self) -> None:
        # Other websites cannot set this header without permission, so they cannot use the app.
        if not self._is_local() or self.headers.get("X-Watch-App") != "1":
            return self._json(403, {"error": "Forbidden."})
        length = int(self.headers.get("Content-Length") or 0)
        if length > MAX_UPLOAD:
            self.close_connection = True
            return self._json(413, {"error": "This file is larger than 200 MB."})
        body = self.rfile.read(length)
        try:
            if self.path == "/api/connect":
                options = json.loads(body or b"{}")
                self._connect(options.get("auth_key"), options.get("address"))
            elif self.path == "/api/disconnect":
                self.server.manager.disconnect()
            elif self.path == "/api/find-key":
                text = body.decode(errors="ignore")
                return self._json(200, {"keys": [{"key": key, "address": find_watch_address(text, key)}
                                                 for key in find_auth_keys(text)]})
            else:
                return self._json(404, {"error": "Not found."})
        except ValueError as error:
            return self._json(400, {"error": str(error)})
        except Exception as error:
            log.exception("request failed")
            return self._json(500, {"error": f"Something went wrong: {error or type(error).__name__}"})
        self._json(200, {})

    def _connect(self, entered: str | None, address: str | None) -> None:
        address = parse_address(address) if address else None
        # The key is only kept in memory. It is a secret, so it is never written to disk.
        if entered or self.server.auth_key is None:
            self.server.auth_key = parse_auth_key(entered)
        if address:
            self.server.manager.finder.address = address
        self.server.manager.connect(self.server.auth_key)

    def _is_local(self) -> bool:
        """Reject requests made through another host name (DNS rebinding)."""
        if (self.headers.get("Host") or "").rsplit(":", 1)[0] in ("127.0.0.1", "localhost"):
            return True
        self._json(403, {"error": "Forbidden."})
        return False

    def _json(self, status: int, data: dict) -> None:
        self._reply(status, "application/json", json.dumps(data).encode())

    def _reply(self, status: int, content_type: str, body: bytes, headers: dict | None = None) -> None:
        self.send_response(status)
        for name, value in {"Content-Type": content_type, "Content-Length": str(len(body)),
                            "Cache-Control": "no-store", **(headers or {})}.items():
            self.send_header(name, value)
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *args) -> None:
        pass


class AppServer(ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = False

    def __init__(self, port: int, state: AppState, manager: WatchManager, simulated: bool):
        super().__init__(("127.0.0.1", port), Handler)
        self.state, self.manager = state, manager
        self.auth_key: bytes | None = DEMO_KEY if simulated else None
