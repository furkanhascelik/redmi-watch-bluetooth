"""Where the app keeps its log: in the user's profile, outside the repository."""

import os
from pathlib import Path


def path() -> Path:
    base = os.environ.get("LOCALAPPDATA") or os.environ.get("XDG_STATE_HOME") or Path.home() / ".local/state"
    folder = Path(base) / "RedmiWatchBLE"
    folder.mkdir(parents=True, exist_ok=True)
    return folder / "app.log"
