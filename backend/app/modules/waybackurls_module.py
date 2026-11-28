"""
Pulls archived URLs for the target and its subdomains from the Wayback
Machine CDX API.

Replaces the `waybackurls` Go tool, which printed nothing when archive.org
answered 429 Too Many Requests, so a rate-limited scan looked exactly like a
target with no history. Here 429 and 5xx answers are retried with backoff
(honouring Retry-After); if the archive still refuses, the module fails
visibly instead of reporting 0 URLs. Only the target domain is sent to
archive.org, never the program's researcher headers.
"""
from __future__ import annotations

import asyncio

import httpx

from app.core.module import ReconModule
from app.core.program import USER_AGENT

CDX_URL = "https://web.archive.org/cdx/search/cdx"
MAX_URLS = 50000          # huge targets (example.com) have millions; cap the pull
RETRIES = 3
RETRY_STATUSES = {429, 500, 502, 503, 504}


class ArchiveUnavailable(Exception):
    pass


def _retry_after(resp) -> float | None:
    try:
        return float(resp.headers.get("retry-after", ""))
    except (AttributeError, ValueError):
        return None


async def fetch_archive_urls(client, target: str, max_urls: int = MAX_URLS,
                             retries: int | None = None, sleep=asyncio.sleep) -> list[str]:
    retries = RETRIES if retries is None else retries  # read at call time, so it can be tuned
    params = {"url": target, "matchType": "domain", "fl": "original",
              "collapse": "urlkey", "limit": max_urls}
    error = "no response"
    for attempt in range(retries + 1):
        resp = None
        try:
            resp = await client.get(CDX_URL, params=params)
        except httpx.TransportError as exc:
            error = type(exc).__name__
        else:
            if resp.status_code == 200:
                return [line.strip() for line in resp.text.splitlines() if line.strip()]
            error = f"HTTP {resp.status_code}"
            if resp.status_code not in RETRY_STATUSES:
                break
        if attempt < retries:
            await sleep(min(_retry_after(resp) or 10 * 2 ** attempt, 60))
    raise ArchiveUnavailable(
        f"Wayback Machine unavailable ({error}) after {attempt + 1} attempt(s); "
        "archived URLs were NOT collected. Resume the scan later to retry."
    )


class WaybackUrlsModule(ReconModule):
    name = "waybackurls"
    dependencies = ["subfinder"]
    timeout = 300

    async def run(self, context):
        output_file = context.workdir_for("urls") / "waybackurls.txt"

        async with httpx.AsyncClient(timeout=120, headers={"User-Agent": USER_AGENT}) as client:
            raw = await fetch_archive_urls(client, context.target)
        output_file.write_text("\n".join(raw))

        urls = context.program.filter(raw)
        if urls:
            await context.repository.add_urls(context.scan_id, urls, source="waybackurls")
        for url in urls:
            await context.correlation.analyze_url(context.scan_id, url)

        return {"collected": len(urls), "capped": len(raw) >= MAX_URLS}
