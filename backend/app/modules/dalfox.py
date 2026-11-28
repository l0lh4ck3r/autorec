"""
Active XSS testing with dalfox over the parameterized URLs collected by the
crawl and archive modules. Intrusive (it injects payloads), so it runs only
when the program file sets intrusive_allowed. dalfox verifies reflections and,
doesn't follow redirects; blind XSS goes to a self-hosted interactsh server
when one is configured. Exit codes: 0 clean, 1 findings, anything else failed.

dalfox v3 JSONL output: one finding per line. Fields vary by type, so parsing
stays defensive (type / severity / the PoC URL).
"""
import json
import os
import re
from urllib.parse import urlsplit

from app.core.module import ReconModule
from app.core.toolrunner import ToolRunner, ToolNotFound
from app.modules.common import check_run
from app.modules.common import parameterized_urls

SEV = {"critical": ("Critical", 90), "high": ("High", 80), "medium": ("Medium", 55),
       "low": ("Low", 30), "info": ("Info", 15)}


def stable_poc(poc: str) -> str:
    """dalfox tags each payload with a random class name; fixing it keeps the same bug
    one finding across scans, and the payload still works."""
    return re.sub(r"dlx[0-9a-f]{8}", "dlx00000000", poc)


class DalfoxModule(ReconModule):
    name = "dalfox"
    dependencies = ["httpx"]
    optional_dependencies = ["katana", "gau", "waybackurls"]
    timeout = 1800
    active = True
    intrusive = True
    max_urls = 300

    async def run(self, context):
        urls = parameterized_urls(context, cap=self.max_urls)
        if not urls:
            await context.degrade(self.name, "no parameterized URLs to test (run a crawl/url collection first)")
            return {"findings": 0, "skipped": True}

        out_dir = context.workdir_for("dalfox")
        in_file = out_dir / "targets.txt"
        in_file.write_text("\n".join(urls))
        output_file = out_dir / "dalfox.jsonl"

        argv = ["dalfox", "scan", "-i", "file", str(in_file), "-f", "jsonl",
                "-o", str(output_file), "-S", "--skip-mining"]
        if context.program.rate_limit:
            argv += ["-r", str(context.program.rate_limit)]
        for k, v in context.program.headers.items():
            argv += ["-H", f"{k}: {v}"]
        blind = os.environ.get("AUTOREC_INTERACTSH_SERVER", "").strip()
        if blind and blind.lower() != "off":
            # -b takes a plain callback URL; an interactsh server goes in --blind-oob
            argv.append(f"--blind-oob={urlsplit(blind).netloc or blind}")
            if token := os.environ.get("AUTOREC_INTERACTSH_TOKEN", "").strip():
                argv += ["--blind-oob-secret", token]

        try:
            run = await ToolRunner.run(argv, timeout=self.timeout)
        except ToolNotFound as exc:
            await context.degrade(self.name, str(exc))
            return {"findings": 0, "skipped": True}
        await check_run(context, self.name, run, self.timeout, ok_codes=(0, 1))
        if not output_file.exists():
            return {"findings": 0}

        count = 0
        for line in output_file.read_text(errors="ignore").splitlines():
            try:
                rec = json.loads(line)
            except json.JSONDecodeError:
                continue
            poc = rec.get("data") or rec.get("poc") or rec.get("evidence") or ""
            if not poc:
                continue
            kind = rec.get("type") or rec.get("inject_type") or "XSS"
            sev, score = SEV.get((rec.get("severity") or "high").lower(), ("High", 80))
            await context.repository.add_finding(
                context.scan_id, sev, score,
                f"XSS ({kind}) via dalfox", stable_poc(poc), source="dalfox")
            count += 1
        return {"findings": count}
