"""
Detects the WAF or CDN in front of each live host (Cloudflare, Akamai, AWS WAF,
...). Useful on its own and as a signal: a target behind a WAF needs a gentler
rate limit, and a 403 wall explains empty results from the fuzzers.

wafw00f -f json writes a list of {url, detected, firewall, manufacturer}.
It has no rate limit option, so it is skipped when the program sets one.
"""
import json

from app.core.module import ReconModule
from app.core.toolrunner import ToolRunner, ToolNotFound
from app.modules.common import check_run
from app.modules.common import read_lines


class Wafw00fModule(ReconModule):
    name = "wafw00f"
    dependencies = ["httpx"]
    timeout = 600
    active = True
    max_hosts = 100

    async def run(self, context):
        alive = context.workspace / "http" / "alive_urls.txt"
        if not alive.exists():
            return {"waf": 0, "skipped": True}
        urls = context.program.filter(read_lines(alive))[: self.max_hosts]
        if not urls:
            return {"waf": 0}

        headers = context.program.headers
        if context.program.rate_limit:
            return await self._skip(context, "skipped: wafw00f has no option to follow the program's rate_limit")
        # Its header file parser silently drops a value containing ':', and one of its
        # checks removes the User-Agent header.
        if any(":" in v for v in headers.values()) or any(k.lower() == "user-agent" for k in headers):
            return await self._skip(context, "skipped: wafw00f can't send every program header "
                                             "(a value contains ':' or sets User-Agent)")

        out_dir = context.workdir_for("waf")
        in_file = out_dir / "targets.txt"
        in_file.write_text("\n".join(urls))
        output_file = out_dir / "wafw00f.json"

        argv = ["wafw00f", "-i", str(in_file), "-f", "json", "-o", str(output_file), "-T", "10"]
        header_file = out_dir / "headers.txt"
        if headers:
            # The file replaces wafw00f's default headers. -r: it would otherwise follow
            # redirects with these headers, possibly to an out-of-scope host.
            header_file.write_text("".join(f"{k}: {v}\n" for k, v in context.program.http_headers().items()))
            argv += ["-H", str(header_file), "-r"]
        try:
            run = await ToolRunner.run(argv, timeout=self.timeout)
        except ToolNotFound as exc:
            await context.degrade(self.name, str(exc))
            return {"waf": 0, "skipped": True}
        finally:
            header_file.unlink(missing_ok=True)  # may hold session cookies
        await check_run(context, self.name, run, self.timeout)
        if not output_file.exists():
            return {"waf": 0}
        try:
            rows = json.loads(output_file.read_text(errors="ignore") or "[]")
        except json.JSONDecodeError:
            return {"waf": 0}

        count = 0
        for row in rows if isinstance(rows, list) else []:
            if not row.get("detected"):
                continue
            firewall = row.get("firewall") or "unknown"
            await context.repository.add_asset(
                context.scan_id, "waf", row.get("url", ""),
                extra={"firewall": firewall, "manufacturer": row.get("manufacturer"), "source": self.name})
            count += 1
        return {"waf": count}

    async def _skip(self, context, reason: str) -> dict:
        await context.eventbus.publish("module_warning", {"module": self.name, "message": reason})
        return {"waf": 0, "skipped": True}
