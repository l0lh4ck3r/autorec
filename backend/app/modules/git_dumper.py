"""
Finds exposed .git directories on live hosts and, where one is readable, dumps
it with git-dumper and runs trufflehog over the result. An exposed .git often
holds source, configs and committed secrets. Capped and probe-gated: it only
dumps a host after a cheap /.git/HEAD check confirms a real repo, so it does not
blindly crawl. git-dumper has no rate limit option, so under a program
rate_limit an exposed .git is reported but not downloaded.
"""
import asyncio

import httpx

from app.core.module import ReconModule
from app.core.toolrunner import ToolRunner, ToolNotFound
from app.modules.common import check_run
from app.modules.common import get_capped, read_lines


class GitDumperModule(ReconModule):
    name = "git_dumper"
    dependencies = ["httpx"]
    timeout = 600
    active = True
    max_hosts = 50

    async def run(self, context):
        alive = context.workspace / "http" / "alive_urls.txt"
        if not alive.exists():
            return {"exposed": 0, "skipped": True}
        urls = context.program.filter(read_lines(alive))[: self.max_hosts]

        exposed = []
        async with httpx.AsyncClient(timeout=10, follow_redirects=False,
                                     headers=context.program.http_headers()) as client:
            for base in urls:
                head = base.rstrip("/") + "/.git/HEAD"
                if not context.program.allows(head):
                    continue
                await context.program.throttle()
                try:
                    resp = await get_capped(client, head, max_bytes=512)
                except (httpx.HTTPError, asyncio.TimeoutError, ValueError):
                    continue
                # A real repo's HEAD is "ref: refs/...". HTML error pages are not.
                if resp.status_code == 200 and resp.text.strip().startswith("ref:"):
                    exposed.append(base)

        dumped = 0
        for base in exposed:
            await context.repository.add_finding(
                context.scan_id, "High", 80, "Exposed .git directory",
                base.rstrip("/") + "/.git/", source="git_dumper")
            if context.program.rate_limit:
                await context.eventbus.publish("module_warning", {
                    "module": self.name, "message": f"{base}: .git not downloaded, git-dumper has no option "
                                                    "to follow the program's rate_limit"})
                continue
            out_dir = context.workdir_for("git_dump") / f"host_{dumped}"
            try:
                headers = [a for k, v in context.program.http_headers().items() for a in ("-H", f"{k}={v}")]
                run = await ToolRunner.run(["git-dumper", *headers, base.rstrip("/") + "/.git/", str(out_dir)],
                                           timeout=self.timeout)
                await check_run(context, self.name, run, self.timeout)
            except ToolNotFound as exc:
                await context.degrade(self.name, str(exc))
                break
            try:
                result = await ToolRunner.run(
                    ["trufflehog", "filesystem", str(out_dir), "--json", "--no-update", "--no-verification"],
                    timeout=240)
            except ToolNotFound:
                dumped += 1
                continue
            from app.modules.js_analysis_module import parse_trufflehog
            for hit in parse_trufflehog(result.stdout_lines):
                await context.repository.add_finding(
                    context.scan_id, "High", 70, f"Secret in dumped .git: {hit['detector']}",
                    f"{base} · {hit['redacted']}", source="git_dumper")
            dumped += 1

        return {"exposed": len(exposed), "dumped": dumped}
