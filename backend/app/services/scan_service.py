"""
Orchestrates a single scan run: builds the ScanContext, wires the EventBus
to (a) persist events to the DB and (b) broadcast them over WebSocket, runs
the Engine, and marks the scan complete/failed in the database.

Designed to be launched with spawn() so the POST /scans call
returns immediately with a scan_id while the scan runs.
"""
from __future__ import annotations

import asyncio
import contextlib
import ipaddress
import json
import logging
import os
import re
from pathlib import Path

from app.core.context import ScanContext
from app.core.engine import Engine
from app.core.program import load_program
from app.db.repository import Repository
from app.core.eventbus import EventBus
from app.core.workspace import Workspace
from urllib.parse import urlsplit
from app.registry import apply_timeouts, load_modules
from app.services.notifier import notify_scan
from app.services.trackers import file_issues
from app.ws_manager import ws_manager

OUTPUT_DIR = os.environ.get("AUTOREC_OUTPUT_DIR", "output")
log = logging.getLogger("autorec.scan")

# Reject obviously-invalid targets early instead of handing garbage to
# subfinder/gau/etc (cheap sanity check, not exhaustive validation).
# A real hostname with at least one dot. Rejects "*" (scope would become
# everything), a leading "-" (parsed as an option by tools) and bare TLDs.
_LABEL = r"(?!-)[a-z0-9-]{1,63}(?<!-)"
_TARGET_RE = re.compile(rf"^(?=.{{1,253}}$){_LABEL}(?:\.{_LABEL})+$")


def _public_host(host: str) -> bool:
    """A name or public IP. Internal addresses and names still need an explicit
    program entry, as for domain scans (the browser extension may send intranet URLs)."""
    try:
        return ipaddress.ip_address(host.strip("[]")).is_global
    except ValueError:
        return "." in host and not host.endswith((".local", ".internal", ".lan", ".corp", ".localdomain"))


def _is_ip(value: str) -> bool:
    try:
        ipaddress.ip_address(value)
    except ValueError:
        return False
    return True


def validate_target(target: str) -> str:
    target = target.strip().lower().rstrip(".")
    # a name never ends in a number: "1.1" or "168.1.1" is part of an address
    if not target or not _TARGET_RE.match(target) or (target.rsplit(".", 1)[-1].isdigit() and not _is_ip(target)):
        raise ValueError(
            "Invalid target. Use a bare domain (e.g. example.com), no scheme/path."
        )
    return target


def check_program_allows(program, modules):
    active = [m.name for m in modules if m.active]
    if active and not program.active_allowed:
        raise ValueError(
            f"program for {program.target} forbids active testing, but this profile runs "
            f"active module(s) {active}. Use the passive profile."
        )


def scan_status(outcome: dict, degraded: dict | None = None) -> str:
    if outcome.get("stalled"):
        return "stalled"
    return "partial" if outcome["failed"] or degraded else "completed"


# A rate limit is per tool run, so two scans of one program would send twice the rate.
# shortcut: held in this process; finding validation and a CLI scan beside the API aren't covered.
_program_locks: dict[str, asyncio.Lock] = {}


@contextlib.asynccontextmanager
async def _program_turn(program, modules, eventbus):
    if not program.rate_limit or not any(m.active for m in modules):
        yield
        return
    lock = _program_locks.setdefault(program.target, asyncio.Lock())
    if lock.locked():
        await eventbus.publish("module_warning", {
            "module": "scan", "message": f"waiting: another scan of {program.target} is using its rate limit"})
    async with lock:
        yield


# scan_id -> the task doing that scan's work, so POST /scans/{id}/stop can cancel it.
_tasks: dict[int, asyncio.Task] = {}
_stop_requested: set[int] = set()
STOPPED_MESSAGE = "stopped by you; Resume scan continues from the last finished module"


def request_stop(scan_id: int) -> bool:
    """Cancel a running scan's work. False when this process isn't running it
    (queued, or orphaned by a restart): the caller then marks the row itself."""
    task = _tasks.get(scan_id)
    if not task or task.done():
        return False
    _stop_requested.add(scan_id)
    task.cancel()
    return True


_spawned: set[asyncio.Task] = set()  # keeps background tasks referenced until they finish


def _finished(task: asyncio.Task):
    _spawned.discard(task)
    if not task.cancelled() and task.exception():
        log.error("background task failed", exc_info=task.exception())


def spawn(coro) -> asyncio.Task:
    """Run in the background, alongside other scans. Not FastAPI BackgroundTasks:
    those run one after another, so the rest of a bulk launch just waited."""
    task = asyncio.create_task(coro)
    _spawned.add(task)
    task.add_done_callback(_finished)
    return task


async def shutdown():
    """Cancel all background work and wait, so it is recorded before the DB closes."""
    tasks = list(_spawned)
    for task in tasks:
        task.cancel()
    await asyncio.gather(*tasks, return_exceptions=True)


async def run_scan(*, scan_id: int, **kw):
    """Runs the scan in its own task. Stopping cancels only that task, never
    the caller's (the scheduler loop, or other background tasks of the same
    request); cancelling the caller (server shutdown) still cancels it."""
    task = asyncio.create_task(_run_scan(scan_id=scan_id, **kw))
    _tasks[scan_id] = task
    try:
        return await task
    except asyncio.CancelledError:
        if scan_id not in _stop_requested:
            raise
        # stopped before the task ran its first line, so _run_scan couldn't record it
        await kw["repository"].complete_scan(scan_id, status="stopped", error=STOPPED_MESSAGE)
    finally:
        if _tasks.get(scan_id) is task:
            del _tasks[scan_id]
        _stop_requested.discard(scan_id)


async def _run_scan(*, scan_id: int, target: str, profile: str, repository, max_concurrency: int = 4,
                    workspace: str | None = None):
    eventbus = EventBus(keep_history=False)  # events go to the DB; no in-memory copy per scan

    async def persist_and_broadcast(record: dict):
        # Tool stdout is live-only: storing one committed row per line made big
        # targets (50k gau URLs) write ~100k rows and fsyncs. The data itself is
        # kept in the urls/assets tables and the workspace files.
        if record["event"] != "tool_output":
            await repository.add_event(scan_id, record["event"], record["payload"])
        await ws_manager.broadcast(scan_id, record)

    eventbus.subscribe("*", persist_and_broadcast)

    # Modules that failed outright (raised, or hit the engine's time limit). They make
    # the scan "partial" too, so they go in the error column with the tool warnings;
    # otherwise a partial scan shows no reason.
    module_errors: dict[str, str] = {}

    async def remember_failure(record: dict):
        p = record["payload"]
        module_errors[p.get("module", "?")] = f"failed: {p.get('error') or 'error'}"
    eventbus.subscribe("module_failed", remember_failure)

    try:
        row = await repository.get_scan(scan_id)
        if row["status"] != "running":
            return  # stopped between being launched and getting to run
        # Resume reuses the old workspace so the engine finds its state.json.
        # Inside the try: a full disk here used to leave the scan "running" forever.
        if workspace:
            workspace = Path(workspace)
        else:
            workspace = Workspace(base_dir=OUTPUT_DIR).create(target, scan_id)
            await repository.set_workspace(scan_id, str(workspace))
        program = load_program(target)
        modules = load_modules(profile)
        # Intrusive modules (XSS/SQLi/fuzzing) inject attack payloads, so they stay off
        # unless the program file opts in. They're leaf modules (nothing depends on them),
        # so dropping them never stalls the engine.
        if not program.intrusive_allowed:
            dropped = [m.name for m in modules if m.intrusive]
            modules = [m for m in modules if not m.intrusive]
            if dropped:
                await eventbus.publish("modules_skipped", {
                    "modules": dropped,
                    "reason": "intrusive testing off (set intrusive_allowed: true in the program file)"})
        # the program file wins over the profile: it knows how big this target is
        apply_timeouts(modules, program.timeouts, f"program file for {target}")
        check_program_allows(program, modules)

        options = json.loads(row["options"]) if row["options"] else {}
        # Authenticated scans: per-scan headers go out with every request, like program headers.
        program.headers.update(options.get("headers") or {})
        if profile == "url_scan":
            # The hosts you named are in scope for this scan; the program's out_of_scope still wins.
            hosts = {(urlsplit(r["content"]).hostname or "").lower()
                     for r in await repository.get_inputs(scan_id, "url")}
            # Internal names/addresses still need an explicit program entry (as for domain scans).
            program.in_scope += sorted(h for h in hosts if _public_host(h))

        context = ScanContext(
            target=target, profile=profile, workspace=workspace,
            repository=Repository(repository.db, scope=program.allows),
            eventbus=eventbus, scan_id=scan_id, program=program, options=options,
        )
        # With a rate limit, one active module at a time keeps it scan-wide.
        engine = Engine(modules, max_concurrency=max_concurrency,
                        serialize_active=bool(program.rate_limit))
        async with _program_turn(program, modules, eventbus):
            outcome = await engine.run(context)

        # degraded tools are reported in the error column so the reason is visible
        problems = {**context.degraded, **module_errors}
        degraded = "; ".join(f"{m}: {r}" for m, r in problems.items()) or None
        status = scan_status(outcome, context.degraded)
        await repository.complete_scan(scan_id, status=status, error=degraded)
        if status == "completed":
            await repository.drop_unneeded_headers(scan_id)
        await notify_scan(repository, scan_id, program, eventbus)  # never raises
        await file_issues(repository, scan_id, program, eventbus)  # never raises
    except asyncio.CancelledError:
        if scan_id in _stop_requested:  # the Stop button: a normal end, nothing to propagate
            await asyncio.shield(repository.complete_scan(scan_id, status="stopped", error=STOPPED_MESSAGE))
            await ws_manager.broadcast(scan_id, {"event": "scan_stopped", "payload": {}})
            return
        # Server shutdown: record it instead of leaving the row "running", then let it propagate.
        await asyncio.shield(repository.complete_scan(
            scan_id, status="failed", error="cancelled: server stopped (resume the scan to continue)"))
        raise
    except Exception as exc:  # noqa: BLE001
        log.exception("scan %s failed", scan_id)
        await repository.complete_scan(scan_id, status="failed", error=str(exc))
        await ws_manager.broadcast(scan_id, {"event": "scan_error", "payload": {"error": str(exc)}})
