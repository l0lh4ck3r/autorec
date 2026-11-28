"""
Checks what the target's JavaScript points at, for takeover-style issues:

  - npm dependency confusion: a package name the bundle uses that isn't on the
    public npm registry. Anyone could publish it, and builds that resolve
    from the public registry would pull their code.
  - S3 and GCS buckets: a referenced bucket that doesn't exist (NoSuchBucket) can be
    registered by anyone and then serves content to the target's users. A
    bucket that lists its contents publicly is reported too.
  - Unregistered / expired domains the JS loads from: buy it, serve the script.
  - Internal addresses (localhost, 10.x, *.internal) left in production code.

Only the npm registry, RDAP (domain registration data), S3 and GCS are contacted;
nothing is sent to the target. Lookups retry on 429/5xx, and a lookup that
keeps failing is reported as a warning, never as a finding.
"""
from __future__ import annotations

import asyncio
import re
from datetime import datetime, timezone
from urllib.parse import quote

import httpx

from app.core.module import ReconModule
from app.js_intel import registrable_domain
from app.modules.common import get_with_retry

NPM_REGISTRY = "https://registry.npmjs.org/"
RDAP = "https://rdap.org/domain/"
_BUCKET_NAME = re.compile(r"^[a-z0-9][a-z0-9.-]{1,61}[a-z0-9]$")


def _evidence(value: str, source: str | None) -> str:
    return f"{value} · in {source}" if source else value


class JsExposureModule(ReconModule):
    name = "js_exposure"
    dependencies = ["javascript"]
    timeout = 300
    active = True  # S3 checks reach buckets the target may own
    max_packages = 150
    max_buckets = 50
    max_domains = 60
    concurrency = 8

    async def run(self, context):
        repo, sid = context.repository, context.scan_id
        async with httpx.AsyncClient(timeout=15, follow_redirects=True,
                                     headers={"User-Agent": "AutoRec/2.0"}) as client:
            confusion = await self._npm(context, client, await repo.intel_sources(sid, "npm_packages"))
            buckets = await self._buckets(context, client, await repo.intel_sources(sid, "cloud_assets"))
            domains = await self._domains(context, client, await repo.intel_sources(sid, "domains"))

        internal = await repo.intel_sources(sid, "internal")
        if internal:
            shown = ", ".join(sorted(internal)[:10]) + (f" (+{len(internal) - 10} more)" if len(internal) > 10 else "")
            await repo.add_finding(sid, "Low", 30, f"Internal addresses referenced in JS ({len(internal)})",
                                   f"{context.target} · {shown}", source="js_exposure")
        return {"npm_unclaimed": confusion, "bucket_issues": buckets, "domain_issues": domains,
                "internal_refs": len(internal)}

    async def _gather(self, context, items, check):
        semaphore = asyncio.Semaphore(self.concurrency)
        failures = 0

        async def one(item):
            nonlocal failures
            async with semaphore:
                try:
                    return await check(item)
                except (httpx.HTTPError, ValueError) as exc:
                    failures += 1
                    await context.eventbus.publish(
                        "module_warning", {"module": self.name, "message": f"lookup failed for {item}: {type(exc).__name__}"})
                    return 0
        results = await asyncio.gather(*(one(i) for i in items))
        if failures and failures == len(items):
            await context.degrade(self.name, f"all {failures} lookups failed; check network access")
        return sum(r or 0 for r in results)

    async def _npm(self, context, client, packages: dict[str, str]) -> int:
        names = sorted(packages)[: self.max_packages]

        async def check(name: str) -> int:
            resp = await get_with_retry(client, NPM_REGISTRY + quote(name, safe="@"))
            if resp.status_code == 200:
                return 0
            if resp.status_code != 404:
                raise ValueError(f"npm registry answered {resp.status_code}")
            if name.startswith("@"):
                # The scope's owner may still control it; claimable only if the scope is free.
                sev, score, note = "Medium", 60, " (scoped: check whether the scope is unclaimed)"
            else:
                sev, score, note = "High", 80, ""
            await context.repository.add_finding(
                context.scan_id, sev, score, f"npm package not on the public registry: {name}{note}",
                _evidence(name, packages[name]), source="js_exposure")
            return 1
        return await self._gather(context, names, check)

    async def _buckets(self, context, client, assets: dict[str, str]) -> int:
        # S3 and Google Cloud Storage answer with the same XML error codes.
        buckets = sorted(a for a in assets if a.startswith(("s3://", "gs://"))
                         and _BUCKET_NAME.match(a[5:]))[: self.max_buckets]

        async def check(asset: str) -> int:
            kind, bucket = asset[:2], asset[5:]
            if kind == "gs":
                label, url = "GCS", f"https://storage.googleapis.com/{bucket}"
            else:  # dotted names break virtual-host TLS, so they use path style
                label = "S3"
                url = f"https://s3.amazonaws.com/{bucket}" if "." in bucket else f"https://{bucket}.s3.amazonaws.com/"
            await context.program.throttle()
            resp = await get_with_retry(client, url)
            body = resp.text[:2000]
            if "<Code>NoSuchBucket</Code>" in body:
                await context.repository.add_finding(
                    context.scan_id, "High", 85, f"{label} bucket referenced in JS does not exist (takeover): {bucket}",
                    _evidence(asset, assets[asset]), source="js_exposure")
                return 1
            if resp.status_code == 200 and "<ListBucketResult" in body:
                await context.repository.add_finding(
                    context.scan_id, "High", 80, f"{label} bucket lists its contents publicly: {bucket}",
                    _evidence(url, assets[asset]), source="js_exposure")
                return 1
            return 0
        return await self._gather(context, buckets, check)

    async def _domains(self, context, client, hosts: dict[str, str]) -> int:
        own = registrable_domain(context.target)
        by_domain: dict[str, str] = {}
        for host, source in hosts.items():
            domain = registrable_domain(host)
            if domain != own and not context.program.allows(host) and domain not in by_domain:
                by_domain[domain] = source
        domains = sorted(by_domain)[: self.max_domains]
        now = datetime.now(timezone.utc)

        async def check(domain: str) -> int:
            resp = await get_with_retry(client, RDAP + domain, base_delay=2)
            if resp.status_code == 404:
                await context.repository.add_finding(
                    context.scan_id, "High", 85, f"Unregistered domain referenced in JS: {domain}",
                    _evidence(domain, by_domain[domain]), source="js_exposure")
                return 1
            if resp.status_code != 200:
                raise ValueError(f"RDAP answered {resp.status_code}")
            for event in resp.json().get("events", []):
                if event.get("eventAction") == "expiration":
                    try:
                        expires = datetime.fromisoformat(event["eventDate"].replace("Z", "+00:00"))
                    except (KeyError, ValueError):
                        continue
                    if expires < now:
                        await context.repository.add_finding(
                            context.scan_id, "High", 75, f"Expired domain referenced in JS: {domain}",
                            _evidence(f"{domain} (expired {expires.date()})", by_domain[domain]),
                            source="js_exposure")
                        return 1
            return 0
        return await self._gather(context, domains, check)
