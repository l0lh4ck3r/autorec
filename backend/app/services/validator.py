"""
Re-checks one finding against the live target, so an AI (or a human) only
reports what still reproduces. Verdicts:
  confirmed       - the issue is there right now
  not_reproduced  - checked, and it isn't (gone, 404, soft-404, header fixed)
  unverifiable    - can't be checked automatically (no live URL, out of
                    scope, program forbids active testing, tool missing)

Each check is one or two requests, sent with the program's headers, rate
limit and scope - the same rules as a scan.
"""
from __future__ import annotations

import asyncio
import json
import re
import secrets
from urllib.parse import urlsplit

import httpx

from app.core.program import Program, load_program
from app.core.toolrunner import ToolNotFound, ToolRunner
from app.modules.api_discovery import INTROSPECTION
from app.modules.common import get_capped
from app.modules.nuclei_module import nuclei_error

URL_RE = re.compile(r"https?://[^\s|·<>\"'\]\[]+")
NOT_LIVE = {"eol", "asn_discovery", "wayback_diff", "apk_discovery", "github_dorker", "js_monitor"}
PROBE_ORIGIN = "https://autorec-validate.invalid"
MAX_BODY = 2 * 1024 * 1024  # enough to compare pages / find a key; caps hostile responses


def _v(verdict: str, note: str) -> dict:
    return {"verdict": verdict, "note": note}


async def validate_finding(repo, finding_id: int, programs_dir=None) -> dict:
    finding = await repo.get_finding(finding_id)
    if not finding:
        raise LookupError(f"finding {finding_id} not found")
    scan = await repo.get_scan(finding["scan_id"])
    program = load_program(scan["target"], programs_dir)
    result = await check(dict(finding), program)
    await repo.set_validation(finding_id, result["verdict"], result["note"])
    return {"finding_id": finding_id, "title": finding["title"], **result}


async def check(f: dict, program: Program) -> dict:
    if f["source"] in NOT_LIVE:
        return _v("unverifiable", "not tied to a live URL; review manually")
    if f["source"] == "git_dumper" and f.get("title", "").startswith("Secret in dumped"):
        return _v("unverifiable", "the secret came from the downloaded repository; review it there")
    match = URL_RE.search(f["evidence"] or "")
    if not match:
        return _v("unverifiable", "no URL in the evidence")
    url = match.group(0).rstrip(".,)")
    if not program.allows(url):
        return _v("unverifiable", "URL is out of scope for this program")
    if not program.active_allowed:
        return _v("unverifiable", "program forbids active testing")
    if await program.internal_hosts([urlsplit(url).hostname or ""]):
        return _v("unverifiable", "host resolves to an internal address")

    if f["source"] == "nuclei":
        return await _nuclei(f, url, program)

    async with httpx.AsyncClient(verify=False, timeout=15, follow_redirects=False,
                                 headers=program.http_headers()) as client:
        async def get(u, **kw):
            await program.throttle()
            return await get_capped(client, u, MAX_BODY, **kw)

        try:
            if f["source"] == "graphql":
                return await _graphql(get, url)
            if f["source"] == "cors_checker":
                return await _cors(get, url)
            if f["source"] == "trufflehog":
                return await _secret_still_there(get, url, f["evidence"])
            if f["source"] == "git_dumper":
                return await _git_head(get, url)
            if f["source"] == "cloud_bucket_enum":
                return await _same_status(get, url, f["evidence"])
            return await _still_served(get, url)
        except (httpx.HTTPError, asyncio.TimeoutError) as exc:
            return _v("not_reproduced", f"request failed: {type(exc).__name__}")


async def _git_head(get, url: str) -> dict:
    """The check that found it: many servers refuse the folder but serve the files."""
    resp = await get(url.rstrip("/") + "/HEAD")
    if resp.status_code == 200 and resp.content.lstrip().startswith(b"ref:"):
        return _v("confirmed", ".git/HEAD is still served")
    return _v("not_reproduced", f".git/HEAD no longer answers like a repository (HTTP {resp.status_code})")


async def _still_served(get, url: str) -> dict:
    resp = await get(url)
    if resp.status_code != 200:
        return _v("not_reproduced", f"HTTP {resp.status_code} now")
    parts = urlsplit(url)
    baseline = await get(f"{parts.scheme}://{parts.netloc}/autorec-{secrets.token_hex(6)}")
    if baseline.status_code == 200 and abs(len(baseline.content) - len(resp.content)) <= max(64, len(resp.content) * 0.05):
        return _v("not_reproduced", "server answers 200 with the same page for any path (soft 404)")
    return _v("confirmed", f"HTTP 200, {len(resp.content)} bytes, differs from a random path")


async def _graphql(get, url: str) -> dict:
    resp = await get(url, method="POST", json=INTROSPECTION)
    try:
        data = json.loads(resp.content)
    except ValueError:
        return _v("not_reproduced", f"HTTP {resp.status_code}, not a GraphQL answer")
    if isinstance(data, dict) and (data.get("data") or {}).get("__schema"):
        return _v("confirmed", "introspection still answers")
    return _v("not_reproduced", "introspection no longer answers")


async def _cors(get, url: str) -> dict:
    resp = await get(url, headers={"Origin": PROBE_ORIGIN})
    acao = resp.headers.get("access-control-allow-origin", "")
    creds = resp.headers.get("access-control-allow-credentials", "").lower() == "true"
    if acao == PROBE_ORIGIN:
        return _v("confirmed", f"reflects an arbitrary Origin (credentials={creds})")
    return _v("not_reproduced", f"ACAO is now {acao or 'absent'}")


async def _secret_still_there(get, url: str, evidence: str) -> dict:
    redacted = evidence.rsplit("·", 1)[-1].strip()
    if "…" not in redacted:
        return _v("unverifiable", "secret too short to match from its redacted form")
    prefix, suffix = redacted.split("…", 1)
    resp = await get(url)
    if resp.status_code != 200:
        return _v("not_reproduced", f"file now returns HTTP {resp.status_code}")
    if re.search(re.escape(prefix) + r"[^\s\"'`]{0,500}?" + re.escape(suffix), resp.text):
        return _v("confirmed", "the key is still in the served file")
    return _v("not_reproduced", "the key is no longer in the served file")


async def _same_status(get, url: str, evidence: str) -> dict:
    recorded = re.search(r"\(HTTP (\d+)\)", evidence)
    resp = await get(url)
    if recorded and resp.status_code == int(recorded.group(1)):
        return _v("confirmed", f"still HTTP {resp.status_code}")
    return _v("not_reproduced", f"now HTTP {resp.status_code}")


async def _nuclei(f: dict, url: str, program: Program) -> dict:
    if not f.get("template"):
        return _v("unverifiable", "no template id stored (finding predates validation support)")
    argv = ["nuclei", "-u", url, "-id", f["template"], "-jsonl", "-silent",
            *program.rate_args("-rl"), *program.nuclei_header_args()]
    try:
        result = await ToolRunner.run(argv, timeout=120)
    except ToolNotFound:
        return _v("unverifiable", "nuclei not installed")
    error = nuclei_error(result)
    if error:
        return _v("unverifiable", f"nuclei could not run: {error}")
    for line in result.stdout_lines:
        try:
            json.loads(line)
            return _v("confirmed", f"template {f['template']} matched again")
        except json.JSONDecodeError:
            continue
    return _v("not_reproduced", f"template {f['template']} no longer matches")
