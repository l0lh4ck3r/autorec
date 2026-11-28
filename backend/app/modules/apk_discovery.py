"""
Discovers the target's Android app on the Play Store and saves metadata
for import into APKSentry. This closes the loop between your two tools —
instead of running them separately, a full recon scan now surfaces "this
target has a mobile app" as a finding you can follow up on.

This module does NOT download or analyse the APK itself (that's APKSentry's
job). It does:
  1. Query the unofficial gplay search endpoint to find apps by domain name.
  2. Build a direct APKSentry deep-link URL (if configured) pointing at the
     discovered package, so a single click takes you from the finding into
     an APKSentry scan.
  3. Record the finding with package ID, developer name, Play Store URL.

No external binary needed — pure HTTP.

Set APKSENTRY_URL env var to your APKSentry instance (e.g.
http://localhost:5000) to get the deep-link in the finding evidence.
"""
import os
import re

import httpx

from app.core.module import ReconModule

_PACKAGE_RE = re.compile(r"id=([a-zA-Z][a-zA-Z0-9_]*(?:\.[a-zA-Z][a-zA-Z0-9_]*)+)")

APKSENTRY_URL = os.environ.get("APKSENTRY_URL", "")


class ApkDiscoveryModule(ReconModule):
    name = "apk_discovery"
    dependencies = []
    timeout = 30

    async def run(self, context):
        target = context.target
        out_dir = context.workdir_for("apk")

        packages = await self._search_play_store(target)

        if not packages:
            return {"found": 0}

        (out_dir / "packages.txt").write_text("\n".join(packages))

        for pkg_id in packages:
            play_url = f"https://play.google.com/store/apps/details?id={pkg_id}"
            apksentry_link = (
                f"\n   APKSentry: {APKSENTRY_URL}/scan?apk_id={pkg_id}"
                if APKSENTRY_URL else ""
            )
            await context.repository.add_finding(
                context.scan_id, "Info", 15,
                "Android App Found on Play Store",
                f"Package: {pkg_id}\n   Play Store: {play_url}{apksentry_link}",
                source="apk_discovery",
            )

        return {"found": len(packages)}

    async def _search_play_store(self, target: str) -> list[str]:
        """
        Uses the publicly accessible Play Store search endpoint. No API key
        required, but results are HTML-parsed so they may break if Google
        changes its markup.
        """
        base_domain = target.split(".")[0]
        packages: set[str] = set()

        async with httpx.AsyncClient(
            timeout=15, follow_redirects=True,
            headers={"User-Agent": "Mozilla/5.0 (compatible; AutoRec/2.0)"},
        ) as client:
            for query in [target, base_domain]:
                try:
                    resp = await client.get(
                        "https://play.google.com/store/search",
                        params={"q": query, "c": "apps"},
                    )
                    if resp.status_code == 200:
                        for match in _PACKAGE_RE.findall(resp.text):
                            # Filter to only apps that likely belong to the
                            # target (package name contains base domain or
                            # a recognisable part of target).
                            if base_domain.replace("-", "").lower() in match.lower():
                                packages.add(match)
                except Exception:
                    pass

        return sorted(packages)
