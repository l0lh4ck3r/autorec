"""
Checks for publicly accessible cloud storage buckets named after the target
and common variants (target, www-target, target-backup, target-assets etc.)
across AWS S3, Google Cloud Storage, and Azure Blob Storage.

These requests go to the cloud providers, not the target, so they never carry
the program's headers: those can hold session cookies.

Pure Python (httpx), no binary required. All checks are passive HEAD/GET
requests to well-known bucket URL patterns - not a brute-force.

S3:   https://{name}.s3.amazonaws.com
GCS:  https://storage.googleapis.com/{name}
AZR:  https://{name}.blob.core.windows.net
"""
import asyncio

import httpx

from app.core.module import ReconModule
from app.core.program import USER_AGENT

# How to interpret response codes per provider:
#   200 / 403  →  bucket exists (403 = exists but access denied; still a
#                 finding because it confirms the bucket is owned by someone)
#   404        →  bucket doesn't exist
#   301        →  S3 redirects to the correct regional endpoint, so bucket exists

_PROVIDERS = {
    "s3": lambda name: f"https://{name}.s3.amazonaws.com/",
    "gcs": lambda name: f"https://storage.googleapis.com/{name}/",
    "azure": lambda name: f"https://{name}.blob.core.windows.net/",
}

_HIT_STATUSES = {200, 301, 403}


def _variants(target: str) -> list[str]:
    base = target.replace(".", "-").lower()
    return [
        base, f"www-{base}", f"{base}-backup", f"{base}-assets",
        f"{base}-media", f"{base}-static", f"{base}-data",
        f"{base}-files", f"{base}-dev", f"{base}-staging",
        f"{base}-prod", f"{base}-api", f"{base}-logs",
    ]


class CloudBucketEnumModule(ReconModule):
    name = "cloud_bucket_enum"
    dependencies = []
    timeout = 120
    active = True
    concurrency = 15

    async def run(self, context):
        variants = _variants(context.target)
        semaphore = asyncio.Semaphore(self.concurrency)
        hits = []

        async with httpx.AsyncClient(
            verify=False, timeout=8,
            follow_redirects=False,
            headers={"User-Agent": USER_AGENT},
        ) as client:

            async def probe(name: str, provider: str, url_fn):
                url = url_fn(name)
                async with semaphore:
                    await context.program.throttle()
                    try:
                        resp = await client.get(url)
                    except Exception:
                        return
                    if resp.status_code in _HIT_STATUSES:
                        public = resp.status_code == 200
                        hits.append({"url": url, "provider": provider, "status": resp.status_code, "public": public})
                        severity = "High" if public else "Low"
                        score = 80 if public else 30
                        title = (
                            f"Public Cloud Storage Bucket ({provider.upper()})"
                            if public else
                            f"Cloud Storage Bucket Exists ({provider.upper()})"
                        )
                        await context.repository.add_finding(
                            context.scan_id, severity, score, title,
                            f"{url} (HTTP {resp.status_code})", source="cloud_bucket_enum",
                        )

            tasks = [
                probe(name, provider, url_fn)
                for name in variants
                for provider, url_fn in _PROVIDERS.items()
            ]
            await asyncio.gather(*tasks)

        out_dir = context.workdir_for("buckets")
        (out_dir / "hits.txt").write_text(
            "\n".join(f"[{h['provider'].upper()}] {h['url']} ({h['status']})" for h in hits)
        )

        return {
            "variants_checked": len(variants),
            "providers": len(_PROVIDERS),
            "hits": len(hits),
            "public": sum(1 for h in hits if h["public"]),
        }
