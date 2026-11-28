"""
MCP server: lets Claude Code (or any MCP client) drive AutoRec - start scans,
read results, and validate findings before reporting them.

It's a thin client over the running REST API (AUTOREC_API_URL, default
http://127.0.0.1:8000), so scans still go through the API's scheduler,
alerts, scope rules and live dashboard.

    claude mcp add autorec -- /path/to/backend/.venv/bin/python -m app.mcp_server

(run from backend/, or set the client's cwd there). The `triage_scan` prompt
walks the model through rank -> validate -> report-only-what-reproduces.
"""
from __future__ import annotations

import os

import httpx
from mcp.server.fastmcp import FastMCP
from mcp.types import ToolAnnotations

API = os.environ.get("AUTOREC_API_URL", "http://127.0.0.1:8000").rstrip("/") + "/api"

mcp = FastMCP(
    "autorec",
    instructions=(
        "AutoRec runs recon scans for authorized bug bounty / security testing. "
        "Only start scans or validate findings for targets the user says they are authorized to test. "
        "Report only findings that validate_finding marks 'confirmed'; never submit reports or contact anyone."
    ),
)

READ = ToolAnnotations(readOnlyHint=True, openWorldHint=False)
ACTIVE = ToolAnnotations(readOnlyHint=False, destructiveHint=False, openWorldHint=True)


def _headers() -> dict:
    token = os.environ.get("AUTOREC_API_TOKEN", "").strip()
    return {"X-AutoRec-Client": "mcp", **({"Authorization": f"Bearer {token}"} if token else {})}


async def _api(method: str, path: str, **kw):
    async with httpx.AsyncClient(timeout=120) as client:
        try:
            resp = await client.request(method, API + path, headers=_headers(), **kw)
        except httpx.ConnectError as exc:
            raise RuntimeError(f"AutoRec API not reachable at {API} - is the backend running?") from exc
    if resp.status_code >= 400:
        try:
            detail = resp.json().get("detail", resp.text)
        except ValueError:
            detail = resp.text
        raise RuntimeError(f"AutoRec API {resp.status_code}: {detail}")
    return resp.json()


@mcp.tool(annotations=READ)
async def list_profiles() -> dict:
    """Scan profiles (quick, deep, passive) and the modules each runs."""
    return await _api("GET", "/profiles")


@mcp.tool(annotations=ACTIVE)
async def start_scan(target: str, profile: str = "quick") -> dict:
    """Start a scan of a bare domain (e.g. example.com). Sends traffic to the target
    unless profile is 'passive'. Only for targets the user is authorized to test.
    Scope, rate limit and headers come from the target's program file."""
    return await _api("POST", "/scans", json={"target": target, "profile": profile})


@mcp.tool(annotations=READ)
async def list_scans(limit: int = 20) -> list:
    """Recent scans, newest first: id, target, profile, status, timestamps."""
    return await _api("GET", "/scans", params={"limit": limit})


@mcp.tool(annotations=READ)
async def get_scan(scan_id: int) -> dict:
    """One scan's status (running | completed | partial | stalled | failed), error, and result counts."""
    return await _api("GET", f"/scans/{scan_id}")


@mcp.tool(annotations=READ)
async def get_triage(scan_id: int, limit: int = 10) -> list:
    """Top findings by risk score, one per title, with a count of similar ones.
    Score 100 = KEV-listed CVE or verified live secret. Start triage here."""
    return await _api("GET", f"/scans/{scan_id}/triage", params={"limit": limit})


@mcp.tool(annotations=READ)
async def get_findings(scan_id: int, min_score: int = 0, limit: int = 50) -> list:
    """All findings for a scan at or above min_score, highest first."""
    rows = await _api("GET", f"/scans/{scan_id}/findings")
    return [r for r in rows if r["score"] >= min_score][:limit]


@mcp.tool(annotations=READ)
async def get_new_assets(scan_id: int) -> list:
    """Assets (hosts, ports, services...) not present in this target's previous scan."""
    return [a for a in await _api("GET", f"/scans/{scan_id}/assets") if a.get("new")]


@mcp.tool(annotations=READ)
async def get_favicon_groups(scan_id: int) -> list:
    """Live hosts grouped by favicon hash (same hash = usually the same app), with a
    Shodan query for finding more of the target's hosts."""
    return await _api("GET", f"/scans/{scan_id}/favicons")


@mcp.tool(annotations=ACTIVE)
async def validate_finding(finding_id: int) -> dict:
    """Re-check one finding against the live target (1-2 requests, within the
    program's scope and rate limit). Verdict: confirmed | not_reproduced | unverifiable."""
    return await _api("POST", f"/findings/{finding_id}/validate")


@mcp.tool(annotations=READ)
async def draft_report(finding_id: int) -> dict:
    """Markdown report draft for a CONFIRMED finding (validate it first). Impact is
    left for you to write; nothing is submitted anywhere."""
    return await _api("GET", f"/findings/{finding_id}/report")


@mcp.tool(annotations=ACTIVE)
async def resume_scan(scan_id: int) -> dict:
    """Re-run the modules an interrupted or partial scan didn't finish."""
    return await _api("POST", f"/scans/{scan_id}/resume")


@mcp.tool(annotations=ACTIVE)
async def scan_urls(urls: list[str]) -> dict:
    """URL scan: analyse specific pages or JS files (and the scripts each page loads)
    for endpoints, secrets, GraphQL, npm packages, cloud assets and more. URLs are
    grouped into one scan per program. Only for targets the user is authorized to test."""
    return await _api("POST", "/scans", json={"mode": "url", "urls": urls})


@mcp.tool(annotations=ACTIVE)
async def scan_code(name: str, content: str) -> dict:
    """Code scan: analyse pasted source (JS, JSON, config) for secrets and intel.
    Nothing is sent to any target; npm/RDAP lookups check what the code references."""
    return await _api("POST", "/scans", json={"mode": "code", "code": [{"name": name, "content": content}]})


@mcp.tool(annotations=READ)
async def get_js_intel(scan_id: int, category: str = "", query: str = "", limit: int = 100) -> dict:
    """What a scan's JavaScript exposed. Without a category: counts per category
    (endpoints, gql_queries, gql_mutations, npm_packages, emails, cloud_assets, domains,
    internal, guids, social_urls, port_urls, file_urls, params, pii, headers, keywords,
    custom). With one: its values and the files they were found in."""
    if not category:
        return await _api("GET", f"/scans/{scan_id}/intel")
    return await _api("GET", f"/scans/{scan_id}/intel/{category}", params={"q": query, "limit": limit})


@mcp.tool(annotations=READ)
async def reverse_search(query: str, category: str = "", limit: int = 50) -> list:
    """Find which file, in which scan, exposed a value (an API path, a domain, a
    package name, a key prefix). Searches every scan, newest first."""
    params = {"q": query, "limit": limit}
    if category:
        params["category"] = category
    return await _api("GET", "/search", params=params)


@mcp.prompt()
def triage_scan(scan_id: int) -> str:
    """Rank a scan's findings, validate the top ones, and write a short report."""
    return f"""Triage AutoRec scan #{scan_id}.

1. Call get_scan({scan_id}). If it is still running, tell me and stop.
2. Call get_triage({scan_id}, limit=10).
3. Call validate_finding on each of those findings, one at a time.
4. Write a short report:
   - "Look at these first": only findings with verdict "confirmed", highest score first.
     For each: title, the URL, why it matters (KEV / EPSS / verified secret if present),
     and the next manual step to confirm impact.
   - "Need a manual look": "unverifiable" findings, one line each with the reason.
   - "Dropped": count of "not_reproduced" findings, with their titles.
5. For each confirmed finding I pick, call draft_report and show me the draft.
6. Do not invent findings, do not test anything beyond these validation calls,
   and do not submit reports or contact anyone. I decide what to report."""


if __name__ == "__main__":
    mcp.run()
