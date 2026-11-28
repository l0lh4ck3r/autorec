"""
End-of-life software: technologies httpx saw with a version (PHP:7.4.33,
WordPress:6.4.15, ...) whose release line no longer gets security fixes,
according to endoflife.date. Only product names leave the box, never the target.

EOL is a lead, not a bug: score 30, so it never alerts on its own. A product the
site doesn't list (404) is skipped; a lookup that fails is a warning.
"""
from __future__ import annotations

from collections import defaultdict
from datetime import date

import httpx

from app.core.module import ReconModule
from app.modules.common import get_with_retry

API = "https://endoflife.date/api/{}.json"
# httpx (wappalyzer) technology name -> endoflife.date product id.
PRODUCTS = {
    "php": "php", "wordpress": "wordpress", "nginx": "nginx", "apache http server": "apache-http-server",
    "jquery": "jquery", "angularjs": "angularjs", "angular": "angular", "react": "react", "vue.js": "vue",
    "node.js": "nodejs", "python": "python", "ruby": "ruby", "ruby on rails": "rails", "django": "django",
    "laravel": "laravel", "drupal": "drupal", "iis": "iis", "mysql": "mysql", "postgresql": "postgresql",
    "apache tomcat": "tomcat", "bootstrap": "bootstrap", "openssl": "openssl", "joomla": "joomla",
}


def eol_cycle(version: str, cycles: list[dict], today: date) -> tuple[str, str] | None:
    """(cycle, end date or 'yes') when the release line containing version is past end of life."""
    matching = [c for c in cycles if isinstance(c, dict)
                and (version == str(c.get("cycle")) or version.startswith(f"{c.get('cycle')}."))]
    if not matching:
        return None
    cycle = max(matching, key=lambda c: len(str(c["cycle"])))  # 7.4 beats 7
    eol = cycle.get("eol")
    if eol is True:
        return str(cycle["cycle"]), "yes"
    if isinstance(eol, str):
        try:
            if date.fromisoformat(eol) <= today:
                return str(cycle["cycle"]), eol
        except ValueError:
            return None
    return None


class EolCheckModule(ReconModule):
    name = "eol_check"
    dependencies = ["httpx"]
    timeout = 120
    active = False  # asks endoflife.date, not the target

    async def run(self, context):
        found = defaultdict(set)  # (name, product, version) -> hosts
        for r in await context.repository.get_technologies(context.scan_id):
            name, _, version = (r["technology"] or "").rpartition(":")
            product = PRODUCTS.get(name.lower())
            if product and version[:1].isdigit():
                found[(name, product, version)].add(r["host"])
        if not found:
            return {"checked": 0, "eol": 0}

        cycles: dict[str, list] = {}
        failed, count, today = 0, 0, date.today()
        async with httpx.AsyncClient(timeout=15, headers={"User-Agent": "AutoRec/2.0"}) as client:
            for product in sorted({p for _, p, _ in found}):
                try:
                    resp = await get_with_retry(client, API.format(product))
                    if resp.status_code == 404:  # endoflife.date doesn't track it
                        cycles[product] = []
                        continue
                    data = resp.json() if resp.status_code == 200 else None
                    if not isinstance(data, list):
                        raise ValueError(f"endoflife.date answered {resp.status_code}")
                    cycles[product] = data
                except (httpx.HTTPError, ValueError):
                    failed += 1
                    cycles[product] = []
        if failed:
            await context.degrade(self.name, f"{failed} endoflife.date lookup(s) failed; results are partial")

        for (name, product, version), hosts in sorted(found.items()):
            hit = eol_cycle(version, cycles[product], today)
            if not hit:
                continue
            cycle, ended = hit
            when = "support has ended" if ended == "yes" else f"support ended {ended}"
            for host in sorted(hosts):  # one per host: evidence stays the same from scan to scan
                await context.repository.add_finding(
                    context.scan_id, "Low", 30, f"End-of-life software: {name} {cycle}",
                    f"{host} · {name} {version}, {when}", source="eol")
                count += 1
        return {"checked": len(found), "eol": count}
