"""
Resolves the target to an IP, looks up its ASN and announced prefixes via
RIPEstat (stat.ripe.net), and records them as intel.

Deliberately does NOT port-scan or probe the discovered IP range. A target's
ASN/prefix list frequently includes shared hosting/cloud infrastructure that
the target doesn't exclusively own, and most bug bounty programs scope by
domain, not "the target's entire hosting provider's address space" - so
auto-sweeping it would step outside authorization. This module surfaces the
ASN + prefix list as information for a human to manually decide whether (and
how) to pursue, rather than acting on it automatically.

Used BGPView until its API domain stopped resolving; RIPEstat is the RIPE
NCC's free public API. Lookup failures are soft warnings, never scan-breaking.
"""
import asyncio
import socket

import httpx

from app.core.module import ReconModule
from app.core.program import USER_AGENT

RIPESTAT = "https://stat.ripe.net/data"


async def _ripestat(client, endpoint: str, resource: str) -> dict:
    resp = await client.get(f"{RIPESTAT}/{endpoint}/data.json",
                            params={"resource": resource, "sourceapp": "autorec"})
    resp.raise_for_status()
    body = resp.json()
    if body.get("status") != "ok":
        raise ValueError(f"RIPEstat {endpoint}: status {body.get('status')}")
    return body.get("data") or {}


class AsnDiscoveryModule(ReconModule):
    name = "asn_discovery"
    dependencies = []
    timeout = 60

    async def run(self, context):
        try:
            ip = await asyncio.to_thread(socket.gethostbyname, context.target)
        except socket.gaierror as exc:
            await context.eventbus.publish(
                "module_warning", {"module": self.name, "message": f"could not resolve {context.target}: {exc}"}
            )
            return {"found": False}

        out_dir = context.workdir_for("asn")

        try:
            async with httpx.AsyncClient(timeout=30, headers={"User-Agent": USER_AGENT}) as client:
                network = await _ripestat(client, "network-info", ip)
                if not network.get("asns"):
                    return {"found": False, "ip": ip}

                asn_number = network["asns"][0]
                overview = await _ripestat(client, "as-overview", f"AS{asn_number}")
                announced = await _ripestat(client, "announced-prefixes", f"AS{asn_number}")
                all_prefixes = [p["prefix"] for p in announced.get("prefixes", [])]
        except Exception as exc:  # noqa: BLE001 - intel only; never break the scan
            await context.eventbus.publish(
                "module_warning", {"module": self.name, "message": f"RIPEstat lookup failed: {type(exc).__name__}: {exc}"}
            )
            return {"found": False, "ip": ip}

        (out_dir / "prefixes.txt").write_text("\n".join(all_prefixes))
        holder = overview.get("holder")

        await context.repository.add_asset(
            context.scan_id, "asn", f"AS{asn_number}",
            extra={"name": holder, "ip": ip, "prefix": network.get("prefix"), "prefix_count": len(all_prefixes)},
        )
        await context.repository.add_finding(
            context.scan_id, "Info", 10,
            "ASN / Prefix Range Identified",
            f"AS{asn_number} ({holder}) - {len(all_prefixes)} announced prefixes. "
            f"Review manually before treating any of these as in-scope.",
            source="asn_discovery",
        )

        return {"found": True, "asn": int(asn_number), "prefixes": len(all_prefixes)}
