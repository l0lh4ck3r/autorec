"""Creates the on-disk directory for a single scan's raw tool output."""
from __future__ import annotations

import re
from datetime import datetime
from pathlib import Path

_SAFE = re.compile(r"[^a-zA-Z0-9._-]+")


def _slug(target: str) -> str:
    return _SAFE.sub("_", target).strip("_") or "target"


class Workspace:
    def __init__(self, base_dir: str = "output"):
        self.base_dir = Path(base_dir)

    def create(self, target: str, scan_id: int) -> Path:
        timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
        # scan_id keeps two scans started in the same second from sharing state.json
        path = self.base_dir / f"{_slug(target)}_{timestamp}_s{scan_id}"
        path.mkdir(parents=True, exist_ok=True)
        path.chmod(0o700)  # raw tool output and downloaded code can hold secrets
        return path
