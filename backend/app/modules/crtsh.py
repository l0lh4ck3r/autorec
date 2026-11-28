"""
Queries crt.sh (certificate transparency logs) for subdomains. Often finds
hosts subfinder's passive sources miss - especially internal/staging hosts
that only ever had a cert issued once and were never indexed elsewhere.

No external binary required - this is a plain HTTPS call to crt.sh's JSON
endpoint, so it runs concurrently with subfinder at zero extra tool-install
cost.
"""
import json
import re

import httpx

from app.core.module import ReconModule

_WILDCARD = re.compile(r"^\*\.")


class CrtshModule(ReconModule):
    name = "crtsh"
    dependencies = []
    timeout = 60

    async def run(self, context):
        out_dir = context.workdir_for("subdomains")
        output_file = out_dir / "crtsh.txt"

        hosts: set[str] = set()
        try:
            async with httpx.AsyncClient(timeout=30) as client:
                resp = await client.get(
                    "https://crt.sh/", params={"q": f"%.{context.target}", "output": "json"}
                )
                if resp.status_code == 200 and resp.text.strip():
                    for entry in json.loads(resp.text):
                        for name in entry.get("name_value", "").split("\n"):
                            name = _WILDCARD.sub("", name.strip().lower())
                            if name.endswith(context.target):
                                hosts.add(name)
        except Exception as exc:
            await context.eventbus.publish(
                "module_warning", {"module": self.name, "message": f"crt.sh query failed: {exc}"}
            )
            return {"found": 0, "error": True}

        output_file.write_text("\n".join(sorted(hosts)))
        for host in hosts:
            await context.repository.add_asset(context.scan_id, "subdomain", host, extra={"source": "crtsh"})

        return {"found": len(hosts)}
