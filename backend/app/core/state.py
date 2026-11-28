"""Persists scan progress to state.json so `resume` can pick up after a crash."""
from __future__ import annotations

import json
from pathlib import Path


class StateManager:
    def __init__(self, state_file: Path):
        self.state_file = state_file

    def save(self, data: dict):
        tmp = self.state_file.with_suffix(".tmp")
        tmp.write_text(json.dumps(data, indent=2))
        tmp.replace(self.state_file)  # atomic on POSIX, avoids truncated file on crash

    def load(self) -> dict:
        try:
            return json.loads(self.state_file.read_text())
        except (FileNotFoundError, json.JSONDecodeError):
            return {"completed": [], "failed": [], "results": {}}
