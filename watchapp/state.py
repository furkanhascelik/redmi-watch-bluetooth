"""What the app currently knows. Written by the Bluetooth thread, read by the web page."""

import threading
import time
from collections import deque

HISTORY = 7200  # readings kept for the chart and the CSV file (about two hours)


class AppState:
    def __init__(self, simulated: bool = False):
        self._lock = threading.Lock()
        self._simulated = simulated
        self._phase = "idle"
        self._message = "Not connected."
        self._error = False
        self._link: str | None = None
        self._values: dict = {}
        self._updated: float | None = None
        self._readings = 0
        self._history: deque = deque(maxlen=HISTORY)
        self._events: deque = deque(maxlen=60)
        self._nearby: list[dict] = []
        self._searched = False  # a full search ended without finding the watch

    def set_phase(self, phase: str, message: str, error: bool = False, link: str | None = None) -> None:
        with self._lock:
            if (phase, message) != (self._phase, self._message):
                self._events.appendleft({"time": time.time(), "text": message, "error": error})
            self._phase, self._message, self._error = phase, message, error
            if phase == "waiting":
                self._searched = True
            elif phase not in ("scanning", "waiting"):
                self._searched = False
            if phase != "live":
                # Never show an old heart rate as if it were current.
                self._values.pop("heart_rate", None)
            self._link = link if link or phase in ("connecting", "authenticating", "live") else None

    def set_nearby(self, devices: list[dict]) -> None:
        with self._lock:
            self._nearby = devices[:12]

    def add_reading(self, reading: dict) -> None:
        with self._lock:
            now = time.time()
            self._values.update(reading)
            self._updated = now
            self._readings += 1
            if "heart_rate" in reading:
                self._history.append((now, reading["heart_rate"], self._values.get("steps", ""),
                                      self._values.get("calories", "")))

    def snapshot(self, window: float = 300) -> dict:
        with self._lock:
            start = time.time() - window
            return {
                "now": time.time(), "simulated": self._simulated, "phase": self._phase,
                "message": self._message, "error": self._error, "link": self._link,
                "values": dict(self._values), "updated": self._updated, "readings": self._readings,
                "history": [[t, bpm] for t, bpm, _, _ in self._history if t >= start and bpm > 0],
                "nearby": self._nearby, "searched": self._searched,
                "events": list(self._events)[:12],
            }

    def csv(self) -> str:
        with self._lock:
            rows = list(self._history)
        note = "# simulated data\n" if self._simulated else ""
        lines = [f"{time.strftime('%Y-%m-%d %H:%M:%S', time.localtime(t))},{bpm or ''},{steps},{kcal}"
                 for t, bpm, steps, kcal in rows]
        return note + "time,heart_rate_bpm,steps,calories_kcal\n" + "\n".join(lines) + "\n"
