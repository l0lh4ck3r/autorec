"""
Entry modules for URL scans and code scans.

input_urls: the URLs you gave. Pages (not files) are fetched once: their HTML
  is kept for analysis (inline scripts), their response headers are recorded,
  and the <script src> files they load are queued for the javascript module.
code_input: the code you pasted or uploaded, written where the javascript
  module analyses downloaded files. No network.
"""
from __future__ import annotations

import json
import re
from urllib.parse import urljoin, urlsplit

import httpx

from app.core.module import ReconModule
from app.modules.common import get_capped

_SCRIPT_SRC = re.compile(r"""<script\b[^>]*?\bsrc\s*=\s*["']([^"'>]+)["']""", re.IGNORECASE)
_FILE_EXT = re.compile(r"\.(?:js|mjs|map|json|txt|xml|css|png|jpe?g|gif|svg|ico|woff2?)(?:\?|$)", re.IGNORECASE)
_COOKIE_HEADERS = {"set-cookie", "cookie"}


def _merge_labels(js_dir, labels: dict[str, str]):
    path = js_dir / "labels.json"
    current = json.loads(path.read_text()) if path.exists() else {}
    current.update(labels)
    path.write_text(json.dumps(current))


MAX_REDIRECTS = 3


async def fetch_in_scope(client, context, url: str, max_bytes: int):
    """GET that follows redirects itself, re-checking scope and internal addresses
    at every hop. httpx's follow_redirects would go wherever a page points (cloud
    metadata, localhost, out-of-scope hosts) with the scan's headers attached.
    Returns (final_url, response), or (url, None) when a hop isn't allowed."""
    for _ in range(MAX_REDIRECTS + 1):
        await context.program.throttle()
        resp = await get_capped(client, url, max_bytes)
        location = resp.headers.get("location")
        if resp.status_code not in (301, 302, 303, 307, 308) or not location:
            return url, resp
        nxt = urljoin(url, location)
        host = urlsplit(nxt).hostname or ""
        if (not nxt.startswith(("http://", "https://")) or not context.program.allows(nxt)
                or await context.program.internal_hosts([host])):
            await context.eventbus.publish("module_warning", {
                "module": "input_urls", "message": f"{url} redirects out of scope ({host or nxt[:60]}); not followed"})
            return url, None
        url = nxt
    await context.eventbus.publish("module_warning", {"module": "input_urls", "message": f"{url}: too many redirects"})
    return url, None


def script_urls(html: str, page_url: str) -> list[str]:
    out = []
    for src in _SCRIPT_SRC.findall(html):
        url = urljoin(page_url, src.strip())
        if url.startswith(("http://", "https://")):
            out.append(url)
    return out


class InputUrlsModule(ReconModule):
    name = "input_urls"
    timeout = 180
    active = True
    max_pages = 50
    max_page_bytes = 3 * 1024 * 1024

    async def run(self, context):
        given = [r["content"] for r in await context.repository.get_inputs(context.scan_id, "url")]
        urls = context.program.filter(given)
        if len(urls) < len(given):
            await context.eventbus.publish("module_warning", {
                "module": self.name, "message": f"{len(given) - len(urls)} URL(s) out of scope, skipped"})
        internal = await context.program.internal_hosts(urlsplit(u).hostname or "" for u in urls)
        urls = [u for u in urls if (urlsplit(u).hostname or "") not in internal]

        pages = [u for u in urls if not _FILE_EXT.search(urlsplit(u).path)][: self.max_pages]
        js_dir = context.workdir_for("js")
        files_dir = js_dir / "files"
        files_dir.mkdir(exist_ok=True)
        found_scripts: list[str] = []
        header_rows: list[tuple[str, str, str]] = []
        labels = {}

        async with httpx.AsyncClient(verify=False, timeout=15, headers=context.program.http_headers()) as client:
            for i, page in enumerate(pages):
                try:
                    final, resp = await fetch_in_scope(client, context, page, self.max_page_bytes)
                except Exception as exc:  # noqa: BLE001 - report and carry on with the other pages
                    await context.eventbus.publish(
                        "module_warning", {"module": self.name, "message": f"{page}: {type(exc).__name__}"})
                    continue
                if resp is None:
                    continue
                await context.repository.add_url(context.scan_id, page, source="input",
                                                 status_code=resp.status_code,
                                                 content_type=resp.headers.get("content-type"))
                for name, value in resp.headers.items():
                    shown = "(set)" if name.lower() in _COOKIE_HEADERS else value[:200]
                    header_rows.append(("headers", f"{name.lower()}: {shown}", page))
                if "html" in resp.headers.get("content-type", "") or resp.content[:200].lstrip().startswith(b"<"):
                    name = f"page_{i}.html"
                    (files_dir / name).write_bytes(resp.content)
                    labels[name] = final
                    found_scripts += script_urls(resp.text, final)

        all_urls = sorted(set(urls) | set(context.program.filter(found_scripts)))
        (context.workdir_for("urls") / "input.txt").write_text("\n".join(all_urls))
        await context.repository.add_urls(context.scan_id, all_urls, source="input")
        await context.repository.add_intel(context.scan_id, header_rows)
        if labels:
            _merge_labels(js_dir, labels)
        return {"urls": len(urls), "pages": len(pages), "scripts_found": len(found_scripts)}


class CodeInputModule(ReconModule):
    name = "code_input"
    timeout = 60

    async def run(self, context):
        rows = await context.repository.get_inputs(context.scan_id, "code")
        js_dir = context.workdir_for("js")
        files_dir = js_dir / "files"
        files_dir.mkdir(exist_ok=True)
        labels = {}
        for i, row in enumerate(rows):
            safe = re.sub(r"[^\w.-]", "_", row["name"])[:80] or "snippet.js"
            name = f"code_{i}_{safe}"
            if "." not in safe:
                name += ".js"
            (files_dir / name).write_text(row["content"])
            labels[name] = f"code: {row['name']}"
        if labels:
            _merge_labels(js_dir, labels)
        return {"files": len(rows)}
