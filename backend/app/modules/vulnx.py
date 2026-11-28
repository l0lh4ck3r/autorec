"""
Possible CVEs for the software versions httpx detected (nginx 1.18.0, jQuery
3.4.1, ...), looked up with ProjectDiscovery's vulnx. nuclei only reports a CVE
when a template for it exists and fires; this lists every CVE NVD records for
that exact version, flagged with what makes it urgent: in a KEV list, public
PoC, nuclei template, EPSS.

These are version matches, not confirmed bugs (distros backport fixes without
changing the version), so findings say "possible" and do not set the `cve`
column: the prioritization module would otherwise score an unconfirmed match
as a known-exploited bug. Only product names and versions leave the box, never
the target.

vulnx needs an exact vendor:product for a version search. config/tech_cpe.json
maps wappalyzer technology names (what httpx reports) to that, taken from the
`cpe` field of projectdiscovery/wappalyzergo's fingerprints_data.json; rebuild
it from there when httpx's fingerprints change.
"""
import json
from collections import defaultdict
from pathlib import Path

from app.core.module import ReconModule
from app.core.toolrunner import ToolNotFound, ToolRunner
from app.modules.common import check_run

TECH_CPE = Path(__file__).resolve().parents[1] / "config" / "tech_cpe.json"


def tech_versions(rows, cpe_map: dict) -> dict[tuple[str, str, str], set[str]]:
    """{(name, vendor:product, version): hosts} for technologies httpx saw with a version."""
    found = defaultdict(set)
    for r in rows:
        name, _, version = (r["technology"] or "").rpartition(":")
        if not name or not version[:1].isdigit():
            continue  # no version, nothing to match
        product = cpe_map.get(name.lower())
        if product:
            found[(name, product, version)].add(r["host"])
    return found


def classify(rec: dict) -> tuple[str, int, list[str]]:
    flags = []
    if rec.get("is_kev") or rec.get("is_vkev"):
        flags.append("KEV")
    if rec.get("is_poc"):
        flags.append("public PoC")
    if rec.get("is_template"):
        flags.append("nuclei template")
    serious = (rec.get("severity") or "").lower() in ("critical", "high")
    if "KEV" in flags or (serious and "public PoC" in flags):
        return "Medium", 45, flags
    return "Low", 20, flags


class VulnxModule(ReconModule):
    name = "vulnx"
    dependencies = ["httpx"]
    timeout = 600
    active = False  # queries ProjectDiscovery's API, not the target
    max_lookups = 25
    per_lookup = 20

    async def run(self, context):
        cpe_map = json.loads(TECH_CPE.read_text())
        found = tech_versions(await context.repository.get_technologies(context.scan_id), cpe_map)
        if not found:
            return {"lookups": 0, "possible_cves": 0}

        count = 0
        for (name, product, version), hosts in sorted(found.items())[: self.max_lookups]:
            argv = ["vulnx", "search", "-p", product, "--version", version, "-n", str(self.per_lookup),
                    "--sort-desc", "epss_score", "--json", "--silent", "--disable-update-check"]
            try:
                result = await ToolRunner.run(argv, timeout=60)
            except ToolNotFound as exc:
                await context.degrade(self.name, str(exc))
                return {"lookups": 0, "possible_cves": 0, "skipped": True}
            await check_run(context, self.name, result, 60)
            try:
                records = json.loads(result.stdout or "{}").get("results") or []
            except json.JSONDecodeError:
                continue  # "no results" and rate-limit stops are printed as text
            shown_hosts = ", ".join(sorted(hosts)[:5]) + (f" (+{len(hosts) - 5} more)" if len(hosts) > 5 else "")
            for rec in records:
                cve = rec.get("cve_id")
                if not cve:
                    continue
                severity, score, flags = classify(rec)
                epss = rec.get("epss_score")
                details = [f"NVD severity {rec.get('severity') or '?'}"]
                if epss is not None:
                    details.append(f"EPSS {float(epss):.3f}")
                details += flags
                await context.repository.add_finding(
                    context.scan_id, severity, score,
                    f"Possible {cve} in {name} {version} (version match)",
                    f"{rec.get('name') or cve} · {'; '.join(details)} · hosts: {shown_hosts}",
                    source="vulnx",
                )
                count += 1
        return {"lookups": min(len(found), self.max_lookups), "possible_cves": count}
