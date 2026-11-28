"""
Actively probes alive hosts for reflected-origin CORS misconfigurations:
sends a crafted Origin header and checks whether the server reflects it
back in Access-Control-Allow-Origin while also allowing credentials -
that combination means any website can read authenticated responses from
the target on behalf of a logged-in victim.

Pure Python (httpx client), no external binary required.
"""
import asyncio
import uuid

import httpx

from app.core.module import ReconModule
from app.modules.common import get_capped, read_lines


def reflection_evidence(url: str, acao: str, marker: str, credentials: bool) -> str:
    """The probe origin is random, so it is named, not quoted: evidence that changed on
    every scan lost its triage decision and alerted again each time."""
    shown = "the probe origin" if acao == marker else acao
    return f"{url} reflects arbitrary Origin (ACAO={shown}, credentials={credentials})"


class CorsCheckerModule(ReconModule):
    name = "cors_checker"
    dependencies = ["httpx"]
    timeout = 180
    active = True
    concurrency = 10

    async def run(self, context):
        targets = read_lines(context.workspace / "http" / "alive_urls.txt")
        if not targets:
            return {"checked": 0, "vulnerable": 0}

        out_dir = context.workdir_for("cors")
        marker = f"https://{uuid.uuid4().hex[:12]}.evil-test.example"

        semaphore = asyncio.Semaphore(self.concurrency)
        results = []

        async with httpx.AsyncClient(verify=False, timeout=10, follow_redirects=False,
                                     headers=context.program.http_headers()) as client:

            async def check(url: str):
                target_url = url if url.startswith("http") else f"https://{url}"
                async with semaphore:
                    await context.program.throttle()
                    try:
                        # only the headers matter; don't let a hostile body fill memory
                        resp = await get_capped(client, target_url, 1024, headers={"Origin": marker})
                    except Exception:
                        return

                    acao = resp.headers.get("access-control-allow-origin", "")
                    acac = resp.headers.get("access-control-allow-credentials", "").lower() == "true"

                    if acao == marker or (acao == "*" and acac):
                        # Reflecting our exact crafted origin is the clear
                        # signal; "*" only matters if credentials are also
                        # allowed, which is itself invalid per spec but
                        # some misconfigured servers do it anyway.
                        results.append({"url": target_url, "acao": acao, "credentials": acac})
                        severity = "High" if acao == marker and acac else "Medium"
                        score = 80 if severity == "High" else 55
                        await context.repository.add_finding(
                            context.scan_id, severity, score, "CORS Misconfiguration",
                            reflection_evidence(target_url, acao, marker, acac),
                            source="cors_checker",
                        )

            await asyncio.gather(*[check(t) for t in targets])

        (out_dir / "results.txt").write_text(
            "\n".join(f"{r['url']} | {r['acao']} | creds={r['credentials']}" for r in results)
        )

        return {"checked": len(targets), "vulnerable": len(results)}
