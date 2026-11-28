from __future__ import annotations

import json

from fastapi import APIRouter, HTTPException, Query, Request

from app.db.repository import Repository
from app.registry import load_profiles
from app.security import MAX_RUNNING_SCANS
from app.scan_options import (CODE_TARGET, MAX_URLS, group_urls, parse_code, parse_lines, parse_options,
                              parse_url, split_bulk)
from app.services.scan_service import STOPPED_MESSAGE, request_stop, run_scan, spawn, validate_target
from app.services import findings_view
from app.services.cleanup import delete_scan
from app.services.report import draft_report
from app.services.validator import validate_finding

router = APIRouter(tags=["scans"])


def _repo(request: Request) -> Repository:
    return Repository(request.app.state.db)


@router.get("/profiles")
async def get_profiles():
    return load_profiles()


def public_scan(row) -> dict:
    """A scan row for API output. Per-scan header values (often auth tokens) are masked."""
    scan = dict(row)
    options = json.loads(scan.get("options") or "null") or {}
    if options.get("headers"):
        options["headers"] = {k: "••••" for k in options["headers"]}
    scan["options"] = options
    return scan


def _mode_profiles(mode: str) -> set[str]:
    return {k for k, v in load_profiles().items() if (v.get("mode") or "domain") == mode}


async def _launch(repo, target: str, profile: str, options: dict,
                  inputs: list[tuple[str, str, str]] = (), queue: bool = False) -> tuple[int, bool]:
    """Start a scan now, or queue it when the running cap is reached and queue=True.
    inputs: (kind, name, content). Returns (scan_id, started)."""
    scan_id = await repo.create_scan_if_capacity(target, profile, MAX_RUNNING_SCANS, options)
    started = scan_id is not None
    if not started:
        if not queue:
            raise HTTPException(status_code=429, detail=f"{MAX_RUNNING_SCANS} scans already running; try again later")
        scan_id = await repo.create_queued_scan(target, profile, options)
    for kind in {k for k, _, _ in inputs}:
        await repo.add_inputs(scan_id, kind, [(n, c) for k, n, c in inputs if k == kind])
    if started:
        spawn(run_scan(scan_id=scan_id, target=target, profile=profile, repository=repo))
    return scan_id, started


@router.post("/scans", status_code=201)
async def create_scan(request: Request, body: dict):
    """mode: domain (default) | url | code | bulk."""
    mode = body.get("mode") or "domain"
    try:
        options = parse_options(body.get("options"))
        repo = _repo(request)

        if mode == "domain":
            target = validate_target(body.get("target", ""))
            profile = body.get("profile", "quick")
            if profile not in _mode_profiles("domain"):
                raise ValueError(f"unknown profile '{profile}'")
            scan_id, _ = await _launch(repo, target, profile, options)
            return {"scan_id": scan_id, "target": target, "profile": profile, "status": "running"}

        if mode == "code":
            files = parse_code(body.get("code"))
            scan_id, started = await _launch(repo, CODE_TARGET, "code_scan", options,
                                              [("code", n, c) for n, c in files], queue=True)
            return {"scan_id": scan_id, "scans": [scan_id], "status": "running" if started else "queued"}

        if mode == "url":
            urls = [parse_url(u) for u in parse_lines(body.get("urls") or "")]
            if not urls or len(urls) > MAX_URLS:
                raise ValueError(f"give between 1 and {MAX_URLS} URLs")
            domains, profile = [], None
        elif mode == "bulk":
            domains, urls = split_bulk(parse_lines(body.get("lines") or ""))
            domains = sorted({validate_target(d) for d in domains})
            profile = body.get("profile", "quick")
            if domains and profile not in _mode_profiles("domain"):
                raise ValueError(f"unknown profile '{profile}'")
            if not domains and not urls:
                raise ValueError("bulk scan needs at least one domain or URL")
        else:
            raise ValueError(f"unknown mode '{mode}'; use domain, url, code or bulk")
        # Everything is validated before the first scan starts, so a 422 never
        # leaves half a bulk launch running.
        url_groups = []
        for target, group in sorted(group_urls(urls).items()):
            try:
                url_groups.append((validate_target(target), group))
            except ValueError as exc:
                raise ValueError(f"{group[0]}: {exc}") from exc
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc

    launched = []
    for domain in domains:
        launched.append(await _launch(repo, domain, profile, options, queue=True))
    for target, group in url_groups:
        launched.append(await _launch(repo, target, "url_scan", options,
                                      [("url", "", u) for u in group], queue=True))
    ids = [i for i, _ in launched]
    return {"scan_id": ids[0], "scans": ids, "queued": [i for i, started in launched if not started],
            "status": "running" if launched[0][1] else "queued"}


def _need_headers(scan):
    """A re-run without the headers would silently scan as a logged-out user."""
    removed = (json.loads(scan["options"] or "null") or {}).get("headers_removed")
    if removed:
        raise HTTPException(status_code=409, detail=f"the custom headers ({', '.join(removed)}) were removed when "
                                                    "this scan completed; start a new scan with them")


@router.delete("/scans/{scan_id}")
async def delete(request: Request, scan_id: int):
    """Removes a finished scan, its results and its output folder."""
    repo, scan = await _get_scan_or_404(request, scan_id)
    if not await delete_scan(repo, scan_id):
        raise HTTPException(status_code=409, detail="stop the scan before you delete it")
    return {"deleted": scan_id}


@router.post("/scans/{scan_id}/rescan", status_code=201)
async def rescan(request: Request, scan_id: int):
    """Run a scan again with the same target, profile, options and inputs."""
    repo, scan = await _get_scan_or_404(request, scan_id)
    _need_headers(scan)
    new_id = await repo.copy_scan(scan_id)
    started = await repo.claim_scan(new_id, MAX_RUNNING_SCANS)
    if started:
        spawn(run_scan(scan_id=new_id, target=scan["target"], profile=scan["profile"], repository=repo))
    return {"scan_id": new_id, "status": "running" if started else "queued"}


@router.post("/scans/{scan_id}/monitor")
async def monitor(request: Request, scan_id: int, body: dict):
    """Re-run this scan every `hours` (0 switches monitoring off). Applies to the
    newest run of this scan's chain (itself and its rescans), which monitoring follows."""
    repo, scan = await _get_scan_or_404(request, scan_id)
    hours = body.get("hours") or 0
    if hours:
        try:
            hours = parse_options({"monitor_hours": hours})["monitor_hours"]
        except ValueError as exc:
            raise HTTPException(status_code=422, detail=str(exc)) from exc
    newest = await repo.latest_in_chain(scan)
    if hours:
        _need_headers(newest)
    await repo.set_monitor(newest["id"], hours or None)
    if not hours and newest["status"] == "completed":
        await repo.drop_headers(newest["id"])  # monitoring was the only reason to keep them
    return {"scan_id": newest["id"], "monitor_hours": hours or None}


@router.get("/schedules")
async def program_schedules(request: Request):
    """Timed scans from program files (rescan_hours / cve_watch_hours)."""
    from app.services.scheduler import schedules
    return await schedules(_repo(request))


@router.get("/monitors")
async def monitors(request: Request):
    return [public_scan(r) for r in await _repo(request).monitored_scans()]


@router.get("/scans")
async def list_scans(request: Request, limit: int = 50, counts: bool = False):
    """counts=true adds each scan's URL count and finding counts by severity (lower-case keys)."""
    repo = _repo(request)
    rows = [public_scan(r) for r in await repo.list_scans(limit=min(max(limit, 1), 500))]
    if counts:
        extra = await repo.scan_counts([r["id"] for r in rows])
        rows = [{**r, **extra[r["id"]]} for r in rows]
    return rows


async def _get_scan_or_404(request: Request, scan_id: int):
    repo = _repo(request)
    scan = await repo.get_scan(scan_id)
    if not scan:
        raise HTTPException(status_code=404, detail="scan not found")
    return repo, scan


@router.get("/scans/{scan_id}")
async def get_scan(request: Request, scan_id: int):
    repo, scan = await _get_scan_or_404(request, scan_id)
    summary = await repo.get_summary(scan_id)
    return {**public_scan(scan), "summary": summary}


@router.post("/scans/{scan_id}/stop")
async def stop_scan(request: Request, scan_id: int):
    """Stop a running or queued scan. Its tools are killed; finished modules are
    kept, so Resume continues from there."""
    repo, scan = await _get_scan_or_404(request, scan_id)
    if scan["status"] not in ("running", "queued"):
        raise HTTPException(status_code=409, detail=f"scan is {scan['status']}, not running")
    if not request_stop(scan_id):
        # queued, or left "running" by a restart: nothing to cancel, just record it
        await repo.complete_scan(scan_id, status="stopped", error=STOPPED_MESSAGE)
    return {"scan_id": scan_id, "status": "stopping"}


@router.post("/scans/{scan_id}/resume")
async def resume_scan(request: Request, scan_id: int):
    repo, scan = await _get_scan_or_404(request, scan_id)
    if scan["status"] in ("running", "queued"):
        raise HTTPException(status_code=409, detail=f"scan is already {scan['status']}")
    if not scan["workspace"]:
        raise HTTPException(status_code=409, detail="scan predates resume support; start a new scan")
    if not await repo.claim_for_resume(scan_id, MAX_RUNNING_SCANS):
        current = await repo.get_scan(scan_id)
        if current["status"] == "running":
            raise HTTPException(status_code=409, detail="scan is already running")
        raise HTTPException(status_code=429, detail=f"{MAX_RUNNING_SCANS} scans already running; try again later")
    spawn(run_scan(scan_id=scan_id, target=scan["target"], profile=scan["profile"],
                   repository=repo, workspace=scan["workspace"]))
    return {"scan_id": scan_id, "status": "running", "resumed": True}


@router.get("/scans/{scan_id}/assets")
async def get_assets(request: Request, scan_id: int):
    repo, scan = await _get_scan_or_404(request, scan_id)
    # new = not in this target's previous finished scan (all False on a baseline scan)
    previous = await repo.get_previous_scan(scan["target"], scan_id, scan["profile"])
    old = ({(r["asset_type"], r["asset_value"]) for r in await repo.get_assets(previous["id"])}
           if previous else None)
    return [
        {**dict(r), "new": old is not None and (r["asset_type"], r["asset_value"]) not in old}
        for r in await repo.get_assets(scan_id)
    ]


@router.get("/scans/{scan_id}/urls")
async def get_urls(request: Request, scan_id: int):
    repo, _ = await _get_scan_or_404(request, scan_id)
    return [dict(r) for r in await repo.get_urls(scan_id)]


@router.get("/scans/{scan_id}/technologies")
async def get_technologies(request: Request, scan_id: int):
    repo, _ = await _get_scan_or_404(request, scan_id)
    return [dict(r) for r in await repo.get_technologies(scan_id)]


@router.get("/scans/{scan_id}/parameters")
async def get_parameters(request: Request, scan_id: int):
    repo, _ = await _get_scan_or_404(request, scan_id)
    return [dict(r) for r in await repo.get_parameters(scan_id)]


@router.get("/scans/{scan_id}/screenshots")
async def get_screenshots(request: Request, scan_id: int):
    repo, _ = await _get_scan_or_404(request, scan_id)
    return [dict(r) for r in await repo.get_screenshots(scan_id)]


@router.get("/scans/{scan_id}/findings")
async def get_findings(request: Request, scan_id: int):
    repo, _ = await _get_scan_or_404(request, scan_id)
    return [dict(r) for r in await repo.get_findings(scan_id)]


@router.get("/scans/{scan_id}/triage")
async def get_triage(request: Request, scan_id: int, limit: int = 10):
    """Top findings by score, one per title (so 40 'Admin portal' hits don't
    crowd out everything else), with how many similar ones were folded in."""
    repo, _ = await _get_scan_or_404(request, scan_id)
    groups: dict[str, dict] = {}
    for r in await repo.get_findings(scan_id):  # already ordered by score desc
        if r["triage"]:
            continue  # you already decided about this one
        if r["title"] in groups:
            groups[r["title"]]["similar"] += 1
        else:
            groups[r["title"]] = {**dict(r), "similar": 0}
    return list(groups.values())[: max(1, min(limit, 100))]


TRIAGE_STATUSES = ("false_positive", "duplicate", "reported")
FINDING_STATUSES = ("open", "resolved", "dismissed", *TRIAGE_STATUSES)


@router.get("/findings")
async def all_findings(request: Request, status: str | None = None, severity: str | None = None,
                       category: str | None = None, target: str | None = Query(None, max_length=200),
                       q: str | None = Query(None, max_length=200), limit: int = Query(500, ge=1, le=5000)):
    """One row per issue across every scan, with first/last seen and open/resolved status."""
    if status and status not in FINDING_STATUSES:
        raise HTTPException(status_code=422, detail=f"status must be one of {', '.join(FINDING_STATUSES)}")
    severity = severity and severity.capitalize()
    if severity and severity not in findings_view.SEVERITIES:
        raise HTTPException(status_code=422, detail=f"severity must be one of {', '.join(findings_view.SEVERITIES)}")
    if category and category not in (*findings_view.CATEGORIES, "Other"):
        raise HTTPException(status_code=422, detail="unknown category")
    rows = [g for g in await findings_view.grouped(_repo(request))
            if findings_view.matches(g, status, severity, category, target, q)]
    return {"total": len(rows), "rows": rows[:limit]}


@router.get("/overview")
async def overview(request: Request, days: int = Query(30, ge=1, le=365)):
    """Numbers for the Overview page: open findings, what's new, what got fixed, which targets need you."""
    repo = _repo(request)
    scans = [dict(s) for s in await repo.list_scans(limit=500)]
    return findings_view.overview(await findings_view.grouped(repo), scans, days)


@router.post("/findings/{finding_id}/triage")
async def set_triage(request: Request, finding_id: int, body: dict):
    """Records your decision; it applies to the same finding in every scan of the target."""
    status = body.get("status")
    if status is not None and status not in TRIAGE_STATUSES:
        raise HTTPException(status_code=422, detail=f"status must be one of {', '.join(TRIAGE_STATUSES)} or null")
    if not await _repo(request).set_triage(finding_id, status):
        raise HTTPException(status_code=404, detail="finding not found")
    return {"finding_id": finding_id, "triage": status}


@router.get("/findings/{finding_id}/report")
async def report(request: Request, finding_id: int):
    """Markdown report draft. Only for findings the validator confirmed."""
    repo = _repo(request)
    finding = await repo.get_finding(finding_id)
    if not finding:
        raise HTTPException(status_code=404, detail="finding not found")
    if finding["validation"] != "confirmed":
        raise HTTPException(status_code=409, detail="validate the finding first; drafts are only for confirmed findings")
    return {"finding_id": finding_id, "markdown": draft_report(dict(finding))}


@router.post("/findings/{finding_id}/validate")
async def validate(request: Request, finding_id: int):
    """Re-check one finding against the live target (sends real requests)."""
    try:
        return await validate_finding(_repo(request), finding_id)
    except LookupError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    except ValueError as exc:  # bad program file
        raise HTTPException(status_code=422, detail=str(exc)) from exc


@router.get("/scans/{scan_id}/favicons")
async def get_favicons(request: Request, scan_id: int):
    """Live hosts grouped by favicon hash: a group is usually one app. The shodan
    query finds the target's other hosts serving the same favicon."""
    repo, _ = await _get_scan_or_404(request, scan_id)
    return [{"favicon": r["favicon"], "hosts": r["hosts"], "urls": r["urls"].split(" "),
             "shodan": f"http.favicon.hash:{r['favicon']}"} for r in await repo.favicon_groups(scan_id)]


@router.get("/scans/{scan_id}/events")
async def get_events(request: Request, scan_id: int,
                     after_id: int = Query(0, ge=0), limit: int = Query(1000, ge=1, le=5000)):
    """Paginated: pass the last id you got as after_id for the next page."""
    repo, _ = await _get_scan_or_404(request, scan_id)
    return [dict(r) for r in await repo.get_events(scan_id, after_id, limit)]


@router.get("/scans/{scan_id}/diff")
async def diff_scans(request: Request, scan_id: int, against: int):
    repo, _ = await _get_scan_or_404(request, scan_id)
    other = await repo.get_scan(against)
    if not other:
        raise HTTPException(status_code=404, detail=f"comparison scan {against} not found")

    return {
        "new_assets": await repo.diff_assets(against, scan_id),
        "new_urls": await repo.diff_urls(against, scan_id),
        "new_technologies": await repo.diff_technologies(against, scan_id),
    }
