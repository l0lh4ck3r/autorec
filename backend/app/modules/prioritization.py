"""
Re-ranks CVE findings by real-world exploitation, not just template severity:
  - CISA KEV (known exploited in the wild)  -> score 100
  - FIRST EPSS >= 0.088 (likely exploited)  -> score at least 90
The 0.088 cut-off is the threshold used in "Vulnerability Management
Chaining" (arXiv 2506.01220). Only CVE ids leave the box (to cisa.gov and
api.first.org); nothing about the target is sent.

Replaces v2's first version, which wrote fixed keyword scores to a JSONL
file nothing read.
"""
import httpx

from app.core.module import ReconModule

KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
EPSS_URL = "https://api.first.org/data/v1/epss"
EPSS_THRESHOLD = 0.088
EPSS_BATCH = 100


def risk_score(score: int, kev: bool, epss: float | None) -> int:
    if kev:
        return 100
    if epss is not None and epss >= EPSS_THRESHOLD:
        return max(score, 90)
    return score


class PrioritizationModule(ReconModule):
    name = "prioritization"
    dependencies = ["nuclei"]
    timeout = 120

    async def run(self, context):
        rows = await context.repository.get_cve_findings(context.scan_id)
        if not rows:
            return {"cve_findings": 0}

        cves = sorted({c for r in rows for c in r["cve"].split(",")})
        async with httpx.AsyncClient(timeout=30) as client:
            kev = await self._kev(context, client)
            epss = await self._epss(context, client, cves)

        raised = 0
        for r in rows:
            ids = r["cve"].split(",")
            in_kev = any(c in kev for c in ids)
            scores = [epss[c] for c in ids if c in epss]
            top_epss = max(scores) if scores else None
            new_score = risk_score(r["score"], in_kev, top_epss)
            raised += new_score > r["score"]
            await context.repository.set_finding_risk(r["id"], in_kev, top_epss, new_score)

        return {"cve_findings": len(rows), "kev": sum(c in kev for c in cves), "raised": raised}

    async def _kev(self, context, client) -> set[str]:
        try:
            resp = await client.get(KEV_URL)
            resp.raise_for_status()
            return {v["cveID"].upper() for v in resp.json().get("vulnerabilities", [])}
        except Exception as exc:  # enrichment is best-effort; findings stay as they are
            await context.eventbus.publish("module_warning", {"module": self.name, "message": f"KEV feed: {exc}"})
            return set()

    async def _epss(self, context, client, cves: list[str]) -> dict[str, float]:
        scores = {}
        for i in range(0, len(cves), EPSS_BATCH):
            try:
                resp = await client.get(EPSS_URL, params={"cve": ",".join(cves[i:i + EPSS_BATCH])})
                resp.raise_for_status()
                for item in resp.json().get("data", []):
                    scores[item["cve"].upper()] = float(item["epss"])
            except Exception as exc:
                await context.eventbus.publish("module_warning", {"module": self.name, "message": f"EPSS: {exc}"})
        return scores


class CvePrioritizationModule(PrioritizationModule):
    """KEV/EPSS scoring for CVE-watch scans."""
    name = "cve_prioritization"
    dependencies = ["cve_watch"]
