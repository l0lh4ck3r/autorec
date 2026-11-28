"""Per-scan context object passed to every module's run()."""
from __future__ import annotations

from pathlib import Path
from typing import Any

from app.core.program import Program, load_program
from app.correlation.engine import CorrelationEngine


class ScanContext:
    def __init__(
        self,
        *,
        target: str,
        profile: str,
        workspace: Path,
        repository,
        eventbus,
        scan_id: int,
        program: Program | None = None,
        options: dict | None = None,
    ):
        self.target = target
        self.profile = profile
        self.workspace = workspace
        self.repository = repository
        self.eventbus = eventbus
        self.scan_id = scan_id
        self.program = program or load_program(target)
        # Per-scan launch options (see app/scan_options.py): depth, extensions, keywords, ...
        self.options: dict[str, Any] = options or {}
        # One per scan so URL dedup spans every module (gau + waybackurls overlap).
        self.correlation = CorrelationEngine(repository)

        # Free-form bag modules can use to pass data to later modules
        # (e.g. js_analysis reads URLs that gau/waybackurls wrote here).
        self.data: dict[str, Any] = {}

        # module -> reason, for tools that were missing, timed out or failed.
        # Any entry makes the scan "partial" instead of "completed".
        self.degraded: dict[str, str] = {}

    async def degrade(self, module: str, reason: str):
        self.degraded.setdefault(module, reason)
        await self.eventbus.publish("module_warning", {"module": module, "message": reason})

    def workdir_for(self, module_name: str) -> Path:
        d = self.workspace / module_name
        d.mkdir(parents=True, exist_ok=True)
        return d
