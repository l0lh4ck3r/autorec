"""
Collects JavaScript (plus JSON, source maps and other configured file types)
and turns it into findings and recon data:

  - collection: JS-like URLs from gau, waybackurls, katana and URL-scan input,
    plus files pasted into a code scan. Source maps are followed from each
    bundle's sourceMappingURL (or inline data: maps) and their original sources
    are recovered when the map embeds them.
  - endpoints: jsluice, which parses the JS so it catches URLs built by string
    concatenation; falls back to a regex when jsluice isn't installed.
  - intel: app/js_intel.py categories (GraphQL, npm packages, emails, cloud
    assets, hosts, internal addresses, PII, keywords, custom rules, ...), each
    stored with the file it came from so reverse search can answer "where?".
  - secrets: TruffleHog's detectors. With `verify_secrets: true` in the program
    file TruffleHog checks each key with its provider; otherwise nothing leaves
    the box and hits are reported as unverified. Custom rules add your own patterns.
  - change tracking: endpoints and selected intel categories new since the last
    scan become findings (score 70), so monitoring alerts on them.
"""
import asyncio
import hashlib
import json
import re
import sys
from collections import defaultdict
from pathlib import Path
from urllib.parse import urlsplit

import httpx

from app.core.module import ReconModule
from app.core.program import drop_default_port
from app.core.toolrunner import ToolNotFound, ToolRunner
from app.js_intel import (decode_data_uri, extract, is_redacted, parse_source_map, redact,  # noqa: F401 - redact re-exported
                          source_map_url)
from app.modules.common import check_run, get_capped, read_lines
from app.scan_options import DEFAULT_EXTENSIONS

# Fallback only, for when jsluice isn't installed.
ENDPOINT_RE = re.compile(
    r'["\'](/(?:api|rest|graphql|admin|auth|login|v[0-9]+)[^"\'\s]*)["\']', re.IGNORECASE
)
URL_SOURCES = ["gau.txt", "waybackurls.txt", "katana.txt", "input.txt"]
JS_SUFFIXES = (".js", ".mjs")
CODE_SUFFIXES = JS_SUFFIXES + (".ts", ".tsx", ".jsx", ".vue")
BROWSER_HEADERS = {
    "User-Agent": "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0 Safari/537.36",
    "Accept": "*/*",
    "Accept-Language": "en-US,en;q=0.9",
}
# Categories whose new values since the last scan are worth an alert.
WATCHED_CATEGORIES = {
    "npm_packages": "npm packages", "gql_queries": "GraphQL queries", "gql_mutations": "GraphQL mutations",
    "cloud_assets": "cloud assets", "domains": "referenced domains", "internal": "internal addresses",
}
SEVERITY_SCORE = {"Critical": 100, "High": 80, "Medium": 50, "Low": 30}
RULE_RUNNER = str(Path(__file__).resolve().parents[1] / "rule_runner.py")
MAX_RECOVERED_BYTES = 200 * 1024 * 1024  # source maps can embed a lot; a hostile target could fill the disk
MAX_RECOVERED_FILES = 3000


def ext_regex(extensions: list[str]) -> re.Pattern:
    return re.compile(r"\.(?:" + "|".join(re.escape(e) for e in extensions) + r")(?:\?|$)", re.IGNORECASE)


def _suffix(url: str) -> str:
    name = urlsplit(url).path.lower().rsplit("/", 1)[-1]
    return "." + re.sub(r"[^a-z0-9]", "", name.rsplit(".", 1)[-1])[:8] if "." in name else ".js"


def _download_order(url: str) -> tuple[int, str]:
    """Under the download limit: scripts first, then maps and data, then pages."""
    suffix = _suffix(url)
    return (0 if suffix in JS_SUFFIXES else 1 if suffix in CODE_SUFFIXES + (".json", ".map") else 2), url


def looks_like_html(body: bytes) -> bool:
    """A .js URL answering with an HTML page is a soft-404 or a login wall, not code."""
    head = body[:512].lstrip().lower()
    return head.startswith((b"<!doctype html", b"<html", b"<head", b"<body"))


def parse_jsluice(lines: list[str]) -> list[dict]:
    """jsluice urls JSON lines -> endpoint records (path for absolute URLs)."""
    out = []
    for line in lines:
        try:
            rec = json.loads(line)
        except json.JSONDecodeError:
            continue
        url = rec.get("url") or ""
        if not url:
            continue
        endpoint = (urlsplit(url).path or "/") if "://" in url else url
        out.append({"file": rec.get("filename", ""), "endpoint": endpoint, "url": url})
    return out


def parse_trufflehog(lines: list[str]) -> list[dict]:
    out = []
    for line in lines:
        try:
            rec = json.loads(line)
        except json.JSONDecodeError:
            continue
        if "DetectorName" not in rec:
            continue  # log lines
        fs = rec.get("SourceMetadata", {}).get("Data", {}).get("Filesystem", {})
        out.append({
            "detector": rec["DetectorName"],
            "verified": bool(rec.get("Verified")),
            "error": rec.get("VerificationError"),
            "file": fs.get("file", ""),
            "redacted": redact(rec.get("Raw") or rec.get("Redacted") or ""),
        })
    return out


def compile_rules(rows) -> list[tuple[str, re.Pattern, str]]:
    """Custom rules as (name, regex, severity); a rule that no longer compiles is skipped."""
    out = []
    for r in rows:
        try:
            out.append((r["name"], re.compile(r["pattern"]), r["severity"]))
        except re.error:
            continue
    return out


class JavascriptAnalysisModule(ReconModule):
    name = "javascript"
    optional_dependencies = ["gau", "katana", "waybackurls", "waymore", "input_urls", "code_input"]
    timeout = 600
    active = True
    max_downloads = 200
    max_file_bytes = 5 * 1024 * 1024  # real bundles are far smaller; anything bigger is hostile or useless
    max_map_bytes = 20 * 1024 * 1024  # maps embed every original source, so they run larger
    max_maps = 60
    download_concurrency = 8

    async def run(self, context):
        opts = context.options
        wanted = ext_regex(opts.get("extensions") or DEFAULT_EXTENSIONS)
        urls_dir = context.workspace / "urls"
        js_urls: set[str] = set()
        for filename in URL_SOURCES:
            for line in context.program.filter(read_lines(urls_dir / filename)):
                if wanted.search(line):
                    js_urls.add(drop_default_port(line))

        out_dir = context.workdir_for("js")
        files_dir = out_dir / "files"
        files_dir.mkdir(exist_ok=True)
        (out_dir / "js_urls.txt").write_text("\n".join(sorted(js_urls)))

        internal = await context.program.internal_hosts(urlsplit(u).hostname or "" for u in js_urls)
        js_urls = {u for u in js_urls if (urlsplit(u).hostname or "") not in internal}
        to_download = sorted(js_urls, key=_download_order)[: opts.get("max_files") or self.max_downloads]
        file_to_url = {f"file_{i}{_suffix(u)}": u for i, u in enumerate(to_download)}
        downloaded = await self._download_all(context, file_to_url, files_dir)

        # Files pasted into a code scan (written by code_input) have no URL, just a label.
        labels = out_dir / "labels.json"
        if labels.exists():
            file_to_url.update(json.loads(labels.read_text()))

        recovered = await self._source_maps(context, files_dir, file_to_url)

        endpoints = await self._extract_endpoints(context, files_dir)
        with open(out_dir / "endpoints.jsonl", "w") as out:
            for rec in endpoints:
                out.write(json.dumps(rec) + "\n")

        rules = compile_rules(await context.repository.list_rules(enabled_only=True))
        intel = await self._extract_intel(context, files_dir, file_to_url, endpoints, rules)

        secrets = await self._find_secrets(context, files_dir, file_to_url)
        changed = await self._track_changes(context, files_dir, file_to_url, endpoints)
        changed_intel = await self._track_intel_changes(context)

        return {
            "hosts_with_new_endpoints": changed,
            "new_intel_categories": changed_intel,
            "js_urls_found": len(js_urls),
            "downloaded": downloaded,
            "source_files_recovered": recovered,
            "endpoints": len(endpoints),
            "intel": intel,
            "secrets": secrets,
        }

    # ---------------- collection ----------------

    async def _download_all(self, context, file_to_url: dict[str, str], files_dir) -> int:
        if not file_to_url:
            return 0
        semaphore = asyncio.Semaphore(self.download_concurrency)
        waf_retry = bool(context.options.get("waf_retry"))
        downloaded = failed = 0

        async with httpx.AsyncClient(verify=False, timeout=15, headers=context.program.http_headers()) as client:

            async def fetch(name: str, url: str):
                nonlocal downloaded, failed
                limit = self.max_map_bytes if name.endswith(".map") else self.max_file_bytes
                async with semaphore:
                    try:
                        await context.program.throttle()
                        resp = await get_capped(client, url, limit)
                        if waf_retry and resp.status_code in (403, 406, 429, 503):
                            # Once more as a real browser would ask, after a pause. The
                            # program's own headers (e.g. X-Bug-Bounty) still go out.
                            await asyncio.sleep(2)
                            await context.program.throttle()
                            resp = await get_capped(client, url, limit,
                                                    headers={**BROWSER_HEADERS, **context.program.headers})
                        if resp.status_code != 200:
                            return
                        if not name.endswith((".html", ".xhtml", ".php", ".aspx")) and looks_like_html(resp.content):
                            return
                        (files_dir / name).write_bytes(resp.content)
                        downloaded += 1
                    except Exception as exc:  # noqa: BLE001 - one bad file must not stop the rest
                        failed += 1
                        await context.eventbus.publish(
                            "module_warning",
                            {"module": self.name, "message": f"download failed {url}: {type(exc).__name__}"},
                        )

            await asyncio.gather(*[fetch(n, u) for n, u in file_to_url.items()])
        # An HTTP status is an answer; no answer is not. A few dead archive links are normal.
        if failed * 10 >= len(file_to_url):
            await context.degrade(self.name, f"{failed} of {len(file_to_url)} JavaScript downloads failed; "
                                             "results are missing or partial")
        return downloaded

    async def _source_maps(self, context, files_dir: Path, file_to_url: dict[str, str]) -> int:
        """Follow each bundle's source map and write the original sources it embeds
        into files_dir/recovered, so jsluice, intel and TruffleHog all see readable
        code. Returns how many sources were recovered."""
        maps: dict[str, str] = {}  # label -> map JSON text
        to_fetch: set[str] = set()
        for path in sorted(p for p in files_dir.iterdir() if p.is_file()):
            label = file_to_url.get(path.name, path.name)
            if path.suffix == ".map":
                maps[label] = path.read_text(errors="ignore")
            elif path.suffix in JS_SUFFIXES:
                base = label if label.startswith(("http://", "https://")) else None
                ref = source_map_url(path.read_text(errors="ignore"), base)
                if ref and ref.startswith("data:"):
                    if text := decode_data_uri(ref):
                        maps[f"{label} (inline map)"] = text
                elif ref and ref not in file_to_url.values() and context.program.allows(ref):
                    to_fetch.add(ref)

        # in-scope names that resolve to internal addresses are refused, as for JS URLs
        internal = await context.program.internal_hosts(urlsplit(u).hostname or "" for u in to_fetch)
        to_fetch = {u for u in to_fetch if (urlsplit(u).hostname or "") not in internal}
        if to_fetch:
            async with httpx.AsyncClient(verify=False, timeout=20, headers=context.program.http_headers()) as client:
                for url in sorted(to_fetch)[: self.max_maps]:
                    try:
                        await context.program.throttle()
                        resp = await get_capped(client, url, self.max_map_bytes)
                        if resp.status_code == 200 and not looks_like_html(resp.content):
                            maps[url] = resp.text
                    except Exception as exc:  # noqa: BLE001
                        await context.eventbus.publish(
                            "module_warning", {"module": self.name, "message": f"source map {url}: {type(exc).__name__}"})

        recovered_dir = files_dir / "recovered"
        count, written = 0, 0
        for n, (label, text) in enumerate(sorted(maps.items())):
            sources = parse_source_map(text)
            if not sources:
                continue
            recovered_dir.mkdir(exist_ok=True)
            # Source paths alone reveal packages (node_modules/...) even without contents.
            (recovered_dir / f"map{n}_sources.txt").write_text("\n".join(s for s, _ in sources))
            file_to_url[f"map{n}_sources.txt"] = label
            for j, (src, content) in enumerate(sources):
                if not content or "node_modules/" in src:
                    continue  # third-party code: noise, and huge
                if written + len(content) > MAX_RECOVERED_BYTES or count >= MAX_RECOVERED_FILES:
                    await context.eventbus.publish("module_warning", {
                        "module": self.name, "message": "source map recovery stopped at its size limit"})
                    return count
                base = re.sub(r"[^\w.-]", "_", src.rsplit("/", 1)[-1])[:60] or "source"
                name = f"map{n}_{j}_{base}"
                if not name.endswith(CODE_SUFFIXES + (".json",)):
                    name += ".js"
                (recovered_dir / name).write_text(content)
                file_to_url[name] = f"{label} → {src}"
                count += 1
                written += len(content)
        return count

    # ---------------- analysis ----------------

    @staticmethod
    def _analysis_files(files_dir: Path) -> list[Path]:
        return sorted(p for p in files_dir.rglob("*") if p.is_file())

    async def _extract_endpoints(self, context, files_dir) -> list[dict]:
        files = [str(p) for p in self._analysis_files(files_dir) if p.suffix in CODE_SUFFIXES]
        if not files:
            return []
        try:
            result = await ToolRunner.run(["jsluice", "urls", *files], timeout=180)
            await check_run(context, self.name, result, 180)
            return parse_jsluice(result.stdout_lines)
        except ToolNotFound:
            await context.eventbus.publish("module_warning", {
                "module": self.name, "message": "jsluice not installed; using regex endpoint extraction"})

        records = []
        for path in files:
            content = open(path, errors="ignore").read()
            for endpoint in sorted(set(ENDPOINT_RE.findall(content))):
                records.append({"file": path, "endpoint": endpoint})
        return records

    async def _extract_intel(self, context, files_dir, file_to_url, endpoints, rules) -> int:
        keywords = list(dict.fromkeys((context.options.get("keywords") or []) + context.program.keywords))
        severity = {name: sev for name, _, sev in rules}
        rows: list[tuple[str, str, str]] = []

        files = self._analysis_files(files_dir)
        for path in files:
            label = file_to_url.get(path.name, path.name)
            text = path.read_text(errors="ignore")
            # Built-in patterns are linear-time; CPU-bound work still goes off the event loop.
            found = await asyncio.to_thread(extract, text, keywords)
            for category, values in found.items():
                rows += [(category, v, label) for v in values]
        rows += await self._custom_rules(context, files, file_to_url, rules)

        for rec in endpoints:
            rows.append(("endpoints", rec["endpoint"], file_to_url.get(Path(rec["file"]).name, rec["file"])))

        await context.repository.add_intel(context.scan_id, rows)

        hosts = sorted({v for c, v, _ in rows if c == "domains" and context.program.allows(v)})
        for host in hosts:
            # In-scope hosts only JS knows about: stored as assets, resolved by dnsx next scan.
            await context.repository.add_asset(context.scan_id, "subdomain", host, {"source": "js"})
        for category, value, label in rows:
            if category == "custom":
                rule, _, match = value.partition(": ")
                sev = severity.get(rule, "High")
                await context.repository.add_finding(
                    context.scan_id, sev, SEVERITY_SCORE.get(sev, 70), f"Custom rule match: {rule}",
                    f"{label} · {match}", source="custom_rule")
            elif category == "env_vars" and is_redacted(value.split("=", 1)[1]):
                # js_intel shortened it because it looks like a secret: public bundles shouldn't carry one
                await context.repository.add_finding(
                    context.scan_id, "Medium", 50, "Secret-looking frontend env var in JS", f"{label} · {value}",
                    source="js_intel")
            elif category == "pii" and value.startswith("card "):
                await context.repository.add_finding(
                    context.scan_id, "Medium", 60, "Possible payment card number in JS", f"{label} · {value}",
                    source="js_intel")
        return len(rows)

    async def _custom_rules(self, context, files, file_to_url, rules) -> list[tuple[str, str, str]]:
        """User regexes run in a separate process (app/rule_runner.py) that is killed
        at the timeout: a catastrophic pattern costs one partial result, not a hung backend."""
        if not rules or not files:
            return []
        job = {"rules": [[name, pattern.pattern] for name, pattern, _ in rules],
               "files": [[file_to_url.get(p.name, p.name), str(p)] for p in files]}
        result = await ToolRunner.run([sys.executable, RULE_RUNNER], timeout=120, stdin=json.dumps(job))
        if result.timed_out:
            await context.degrade(self.name, "a custom rule was too slow and was stopped; its matches are partial")
        rows = []
        for line in result.stdout_lines:
            try:
                hit = json.loads(line)
            except json.JSONDecodeError:
                continue
            rows.append(("custom", f"{hit['rule']}: {hit['match']}", hit["label"]))
        return rows

    async def _find_secrets(self, context, files_dir, file_to_url) -> int:
        verify = context.program.verify_secrets
        argv = ["trufflehog", "filesystem", str(files_dir), "--json", "--no-update"]
        argv += ["--results=verified,unknown"] if verify else ["--no-verification"]
        try:
            # No on_line streaming: raw secrets must not reach the event log / websocket.
            result = await ToolRunner.run(argv, timeout=240)
        except ToolNotFound:
            await context.degrade(self.name, "trufflehog not installed; secret scanning skipped")
            return 0
        await check_run(context, self.name, result, 240)

        hits = parse_trufflehog(result.stdout_lines)
        for hit in hits:
            source = file_to_url.get(hit["file"].rsplit("/", 1)[-1], hit["file"])
            if hit["verified"]:
                severity, score, title = "Critical", 100, f"Verified Live Secret: {hit['detector']}"
            elif verify:  # verification was attempted but errored
                severity, score, title = "High", 70, f"Secret (verification failed): {hit['detector']}"
            else:
                severity, score, title = "Medium", 50, f"Possible Secret (unverified): {hit['detector']}"
            await context.repository.add_finding(
                context.scan_id, severity, score, title, f"{source} · {hit['redacted']}",
                source="trufflehog", verified=hit["verified"],
            )
        return len(hits)

    # ---------------- change tracking ----------------

    async def _track_changes(self, context, files_dir, file_to_url, endpoints) -> int:
        """Store each file's hash and endpoints, then report endpoints that weren't
        in this host's JS last scan. Compared per host, not per file: bundles get a
        new hashed name (app.3f2a.js) on every deploy."""
        by_file = defaultdict(set)
        for rec in endpoints:
            by_file[Path(rec["file"]).name].add(rec["endpoint"])
        for name, url in file_to_url.items():
            path = files_dir / name
            if path.exists() and url.startswith(("http://", "https://")) and " " not in url:
                await context.repository.save_js_file(
                    context.scan_id, url, hashlib.sha256(path.read_bytes()).hexdigest(), sorted(by_file[name]))

        previous = await context.repository.get_previous_scan(context.target, context.scan_id, context.profile)
        if not previous:
            return 0

        def per_host(rows):
            hosts = defaultdict(set)
            for r in rows:
                hosts[urlsplit(r["url"]).hostname or ""].update(json.loads(r["endpoints"] or "[]"))
            return hosts
        old = per_host(await context.repository.get_js_files(previous["id"]))
        now = per_host(await context.repository.get_js_files(context.scan_id))
        changed = 0
        for host, eps in sorted(now.items()):
            added = sorted(eps - old[host]) if host in old else []  # no baseline for this host yet
            if added:
                changed += 1
                shown = ", ".join(added[:15]) + (f" (+{len(added) - 15} more)" if len(added) > 15 else "")
                # score 70 so webhook alerts include it: new code paths are worth a look
                await context.repository.add_finding(
                    context.scan_id, "Medium", 70, f"New JS endpoints on {host} ({len(added)})",
                    f"https://{host} · {shown}", source="js_monitor")
        return changed

    async def _track_intel_changes(self, context) -> int:
        """New npm packages, GraphQL operations, cloud assets, domains and internal
        addresses since the last scan of this kind, besides endpoints."""
        previous = await context.repository.get_previous_scan(context.target, context.scan_id, context.profile)
        if not previous:
            return 0
        changed = 0
        for category, label in WATCHED_CATEGORIES.items():
            old = await context.repository.intel_values(previous["id"], category)
            if not old:
                continue  # no baseline for this category: everything would look new
            added = sorted(await context.repository.intel_values(context.scan_id, category) - old)
            if added:
                changed += 1
                shown = ", ".join(added[:15]) + (f" (+{len(added) - 15} more)" if len(added) > 15 else "")
                await context.repository.add_finding(
                    context.scan_id, "Medium", 70, f"New {label} in JS ({len(added)})",
                    f"{context.target} · {shown}", source="js_monitor")
        return changed
