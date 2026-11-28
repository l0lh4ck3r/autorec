"""
Re-scans targets on a timer. A program file with `rescan_hours: N` gets a
new scan (profile `rescan_profile`, default quick) once its last scan is N
hours old. Runs inside the API process, checks once a minute, and runs one
scheduled scan at a time.

shortcut: one loop per API process. Running uvicorn with several workers
would start duplicate scans; keep one worker or move this to its own process.
"""
from __future__ import annotations

import asyncio
import json
import logging
from datetime import datetime, timedelta, timezone
from pathlib import Path

import yaml

from app.core.program import PROGRAMS_DIR, Program, load_program
from app.security import MAX_RUNNING_SCANS
from app.services import cleanup
from app.services.scan_service import run_scan, spawn, validate_target

log = logging.getLogger("autorec.scheduler")
TICK_SECONDS = 60


def _programs(programs_dir: Path | None):
    for path in sorted((programs_dir or PROGRAMS_DIR).glob("*.yaml")):
        try:
            validate_target(path.stem)
            yield load_program(path.stem, path.parent)
        except (ValueError, yaml.YAMLError) as exc:
            log.warning("skipping program file %s: %s", path.name, exc)


def _is_due(last, hours: int, now: datetime) -> bool:
    if last and last["status"] == "running":
        return False
    return not last or datetime.fromisoformat(last["started_at"]) + timedelta(hours=hours) <= now


async def due_programs(repository, programs_dir: Path | None = None,
                       now: datetime | None = None) -> list[Program]:
    now = now or datetime.now(timezone.utc)
    return [p for p in _programs(programs_dir) if p.rescan_hours
            and _is_due(await repository.get_last_scan(p.target), p.rescan_hours, now)]


async def due_cve_watch(repository, programs_dir: Path | None = None,
                        now: datetime | None = None) -> list[Program]:
    """Programs whose cve_watch_hours have passed. Never while a full scan runs."""
    now = now or datetime.now(timezone.utc)
    due = []
    for p in _programs(programs_dir):
        if not p.cve_watch_hours:
            continue
        full = await repository.get_last_scan(p.target)
        if full and full["status"] == "running":
            continue
        if _is_due(await repository.get_last_scan(p.target, profile="cve_watch"), p.cve_watch_hours, now):
            due.append(p)
    return due


async def schedules(repository, programs_dir: Path | None = None) -> list[dict]:
    """Every timed scan the program files set up (rescan_hours, cve_watch_hours),
    with the last run and when the next one is due, for the Monitoring page."""
    out = []
    for p in _programs(programs_dir):
        for kind, hours, profile in (("rescan", p.rescan_hours, p.rescan_profile),
                                     ("cve_watch", p.cve_watch_hours, "cve_watch")):
            if not hours:
                continue
            last = await repository.get_last_scan(p.target, profile="cve_watch" if kind == "cve_watch" else None)
            next_due = (datetime.fromisoformat(last["started_at"]) + timedelta(hours=hours)).isoformat() if last else None
            out.append({"target": p.target, "kind": kind, "profile": profile, "hours": hours,
                        "last_scan": {k: last[k] for k in ("id", "status", "started_at")} if last else None,
                        "next_due": next_due})
    return out


async def run_due(repository, programs_dir: Path | None = None) -> list[int]:
    started = []
    jobs = [(p, p.rescan_profile) for p in await due_programs(repository, programs_dir)]
    jobs += [(p, "cve_watch") for p in await due_cve_watch(repository, programs_dir)]
    for program, profile in jobs:
        scan_id = await repository.create_scan_if_capacity(program.target, profile, MAX_RUNNING_SCANS)
        if scan_id is None:
            log.info("at the %s running-scan cap; %s waits for the next tick", MAX_RUNNING_SCANS, program.target)
            break
        log.info("scheduled scan #%s for %s (%s)", scan_id, program.target, profile)
        started.append(scan_id)
        await run_scan(scan_id=scan_id, target=program.target, profile=profile, repository=repository)
    return started


async def queue_monitored(repository, now: datetime | None = None) -> list[int]:
    """Re-run monitored scans (options.monitor_hours) whose interval has passed."""
    now = now or datetime.now(timezone.utc)
    queued = []
    for scan in await repository.monitored_scans():
        hours = json.loads(scan["options"])["monitor_hours"]
        if scan["status"] in ("running", "queued"):
            continue
        if datetime.fromisoformat(scan["started_at"]) + timedelta(hours=hours) <= now:
            queued.append(await repository.copy_scan(scan["id"]))
    return queued


async def start_queued(repository) -> list[int]:
    """Start queued scans (bulk, rescans, monitoring) while there is room under the cap."""
    started = []
    while scan := await repository.claim_queued(MAX_RUNNING_SCANS):
        log.info("starting queued scan #%s for %s (%s)", scan["id"], scan["target"], scan["profile"])
        spawn(run_scan(scan_id=scan["id"], target=scan["target"], profile=scan["profile"],
                       repository=repository))
        started.append(scan["id"])
    return started


async def scheduler_loop(repository, tick: int = TICK_SECONDS):
    scheduled: asyncio.Task | None = None
    keep_days = cleanup.retention_days()
    while True:
        try:
            if keep_days and (removed := await cleanup.purge_old(repository, keep_days)):
                log.info("removed %s scan(s) older than %s days: %s", len(removed), keep_days, removed)
            await queue_monitored(repository)
            await start_queued(repository)
            # still one scheduled scan at a time, but never holding up this loop
            if scheduled is None or scheduled.done():
                scheduled = spawn(run_due(repository))
        except Exception:  # noqa: BLE001 - the loop must survive a bad tick
            log.exception("scheduler tick failed")
        await asyncio.sleep(tick)
