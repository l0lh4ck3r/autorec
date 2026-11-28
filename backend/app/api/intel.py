"""
JS intel (recon categories), reverse search, export and custom
secret rules. Read endpoints are GET; changes are POST/DELETE and need the
client header like every other state-changing call.
"""
from __future__ import annotations

import csv
import io
import json
import re
import sys

from fastapi import APIRouter, HTTPException, Query, Request
from fastapi.responses import Response

from app.db.repository import Repository
from app.core.toolrunner import ToolRunner
from app.js_intel import CATEGORIES
from app.modules.js_analysis_module import RULE_RUNNER

router = APIRouter(tags=["intel"])
SEVERITIES = ("Critical", "High", "Medium", "Low")
# Patterns like (a+)+ or (\w*)* backtrack exponentially on near-matches; one bad
# custom rule would pin a CPU on every scan, so they are refused up front.
_NESTED_QUANTIFIER = re.compile(r"\([^)]*[+*|][^)]*\)\s*[+*{]")  # (a+)+ and (a|aa)+


def _repo(request: Request) -> Repository:
    return Repository(request.app.state.db)


async def _scan_or_404(repo: Repository, scan_id: int):
    scan = await repo.get_scan(scan_id)
    if not scan:
        raise HTTPException(status_code=404, detail="scan not found")
    return scan


def _category(category: str) -> str:
    if category not in CATEGORIES:
        raise HTTPException(status_code=404, detail=f"unknown category '{category}'")
    return category


@router.get("/scans/{scan_id}/intel")
async def intel_counts(request: Request, scan_id: int):
    """{category: distinct values} for every category, zeros included."""
    repo = _repo(request)
    await _scan_or_404(repo, scan_id)
    counts = await repo.intel_counts(scan_id)
    return {c: counts.get(c, 0) for c in CATEGORIES}


@router.get("/scans/{scan_id}/intel/{category}")
async def intel_rows(request: Request, scan_id: int, category: str, q: str = Query("", max_length=200),
                     offset: int = Query(0, ge=0), limit: int = Query(200, ge=1, le=1000)):
    repo = _repo(request)
    await _scan_or_404(repo, scan_id)
    total, rows = await repo.get_intel(scan_id, _category(category), q, offset, limit)
    return {"category": category, "total": total, "offset": offset, "rows": rows}


@router.get("/search")
async def reverse_search(request: Request, q: str = Query(..., min_length=2, max_length=200),
                         category: str | None = None, scan_id: int | None = None,
                         limit: int = Query(200, ge=1, le=1000)):
    """Which file (in which scan) exposed a value: an API path, a key prefix, a domain..."""
    if category:
        _category(category)
    rows = await _repo(request).search_intel(q, category, scan_id, limit)
    return [dict(r) for r in rows]


# ---------------- export ----------------

def _csv_safe(value) -> str:
    """Spreadsheet apps run cells starting with = + - @ as formulas; target data is untrusted."""
    text = "" if value is None else str(value)
    return "'" + text if text[:1] in ("=", "+", "-", "@", "\t", "\r") else text


@router.get("/scans/{scan_id}/export")
async def export(request: Request, scan_id: int, kind: str = Query("findings"),
                 category: str | None = None, format: str = Query("csv")):
    repo = _repo(request)
    scan = await _scan_or_404(repo, scan_id)
    if format not in ("csv", "json"):
        raise HTTPException(status_code=422, detail="format must be csv or json")

    if kind == "intel":
        cats = [_category(category)] if category else list(CATEGORIES)
        rows = []
        for c in cats:
            _, items = await repo.get_intel(scan_id, c, limit=100000)
            rows += [{"category": c, "value": r["value"], "files": r["files"],
                      "found_in": " | ".join(r["sources"])} for r in items]
    elif kind == "findings":
        rows = [{k: r[k] for k in ("severity", "score", "title", "evidence", "source", "cve", "validation",
                                   "triage", "created_at")} for r in await repo.get_findings(scan_id)]
    elif kind == "urls":
        rows = [{k: r[k] for k in ("url", "source", "status_code", "content_type")} for r in await repo.get_urls(scan_id)]
    elif kind == "assets":
        rows = [{k: r[k] for k in ("asset_type", "asset_value", "first_seen")} for r in await repo.get_assets(scan_id)]
    else:
        raise HTTPException(status_code=422, detail="kind must be intel, findings, urls or assets")

    name = f"autorec-{scan['target']}-{scan_id}-{kind}{'-' + category if category else ''}.{format}"
    headers = {"Content-Disposition": f'attachment; filename="{name}"'}
    if format == "json":
        return Response(json.dumps(rows, indent=2), media_type="application/json", headers=headers)
    buf = io.StringIO()
    if rows:
        writer = csv.DictWriter(buf, fieldnames=list(rows[0]))
        writer.writeheader()
        writer.writerows({k: _csv_safe(v) for k, v in r.items()} for r in rows)
    return Response(buf.getvalue(), media_type="text/csv", headers=headers)


# ---------------- custom secret rules ----------------

def validate_rule(body: dict) -> tuple[str, str, str]:
    name = str(body.get("name") or "").strip()
    pattern = str(body.get("pattern") or "")
    severity = str(body.get("severity") or "High").capitalize()
    if not 1 <= len(name) <= 60 or not re.fullmatch(r"[\w .()/-]+", name):
        raise ValueError("name: 1-60 letters, digits, spaces or . ( ) / -")
    if not 3 <= len(pattern) <= 300:
        raise ValueError("pattern must be 3-300 characters")
    try:
        compiled = re.compile(pattern)
    except re.error as exc:
        raise ValueError(f"pattern is not a valid regular expression: {exc}") from exc
    if _NESTED_QUANTIFIER.search(pattern):
        raise ValueError("pattern repeats a group that itself repeats or has alternatives, like (a+)+ or (a|aa)+, "
                         "which can hang a scan; simplify it")
    if compiled.match(""):
        raise ValueError("pattern matches empty text, so it would match everywhere")
    if severity not in SEVERITIES:
        raise ValueError(f"severity must be one of {', '.join(SEVERITIES)}")
    return name, pattern, severity


@router.get("/rules")
async def list_rules(request: Request):
    return [dict(r) for r in await _repo(request).list_rules()]


@router.post("/rules", status_code=201)
async def add_rule(request: Request, body: dict):
    try:
        name, pattern, severity = validate_rule(body)
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc
    rule_id = await _repo(request).add_rule(name, pattern, severity)
    return {"id": rule_id, "name": name, "pattern": pattern, "severity": severity, "enabled": 1}


@router.post("/rules/test")
async def test_rule(body: dict):
    """Try a pattern on sample text before saving it."""
    try:
        _, pattern, _ = validate_rule({**body, "name": "test"})
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc
    sample = str(body.get("sample") or "")[:20000]
    # Same isolated runner as scans: a slow pattern is killed instead of freezing the API.
    result = await ToolRunner.run([sys.executable, RULE_RUNNER], timeout=3,
                                  stdin=json.dumps({"rules": [["test", pattern]], "sample": sample}))
    if result.timed_out:
        raise HTTPException(status_code=422, detail="pattern took too long on the sample; simplify it")
    return {"matches": [json.loads(line)["match"] for line in result.stdout_lines if line.startswith("{")]}


@router.post("/rules/{rule_id}")
async def toggle_rule(request: Request, rule_id: int, body: dict):
    if not await _repo(request).set_rule_enabled(rule_id, bool(body.get("enabled"))):
        raise HTTPException(status_code=404, detail="rule not found")
    return {"id": rule_id, "enabled": int(bool(body.get("enabled")))}


@router.delete("/rules/{rule_id}")
async def delete_rule(request: Request, rule_id: int):
    if not await _repo(request).delete_rule(rule_id):
        raise HTTPException(status_code=404, detail="rule not found")
    return {"deleted": rule_id}
