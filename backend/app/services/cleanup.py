"""
Removes scans: one at a time (the dashboard's Delete) or, when
AUTOREC_RETENTION_DAYS is set, every finished scan older than that. A scan's
output folder can hold downloaded code and dumped repositories, so it goes too.
"""
from __future__ import annotations

import logging
import os
import shutil
from datetime import datetime, timedelta, timezone
from pathlib import Path

from app.services import scan_service

log = logging.getLogger("autorec.cleanup")


def retention_days() -> int | None:
    """None (the default, and for anything that isn't a positive number): keep everything."""
    value = os.environ.get("AUTOREC_RETENTION_DAYS", "").strip()
    if value.isdigit() and int(value) > 0:
        return int(value)
    if value and value != "0":
        log.warning("AUTOREC_RETENTION_DAYS=%r is not a number of days; keeping all scans", value)
    return None


def _remove_workspace(workspace: str | None):
    if not workspace:
        return
    path = Path(workspace).resolve()
    # only ever a direct child of the output folder: the path comes from the database
    if path.parent != Path(scan_service.OUTPUT_DIR).resolve() or not path.is_dir():
        return
    try:
        shutil.rmtree(path)
    except OSError as exc:
        log.warning("could not remove %s: %s", path, exc)


async def delete_scan(repository, scan_id: int) -> bool:
    """False when the scan is running or queued (stop it first) or doesn't exist."""
    scan = await repository.get_scan(scan_id)
    # the row goes first, in one statement, so a resume can't claim a folder being removed
    if not scan or not await repository.delete_finished_scan(scan_id):
        return False
    _remove_workspace(scan["workspace"])
    return True


async def purge_old(repository, days: int, now: datetime | None = None) -> list[int]:
    cutoff = ((now or datetime.now(timezone.utc)) - timedelta(days=days)).isoformat()
    return [i for i in await repository.expired_scan_ids(cutoff) if await delete_scan(repository, i)]
