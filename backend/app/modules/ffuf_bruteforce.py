"""
Active content discovery against alive hosts using ffuf, seeded primarily
with the endpoint paths the javascript module already extracted from JS
source (much higher hit-rate than a generic wordlist alone) plus a small
set of always-useful common paths.

JSON output field names (results[].url, .status, .length) verified against
ffuf/ffuf's pkg/output/file_json.go, not assumed.

Bounded on purpose: runs against a capped number of hosts with a capped
wordlist size, since unbounded brute-forcing against every alive host with
a 25k-line wordlist would be both slow and a good way to get rate-limited
or banned by the target.
"""
import json
import re
from pathlib import Path
from urllib.parse import urlparse

from app.core.module import ReconModule
from app.core.toolrunner import ToolRunner, ToolNotFound
from app.modules.common import check_run
from app.modules.common import read_lines

COMMON_PATHS = [
    "admin", "api", "login", "logout", "register", "dashboard", "config",
    "backup", "test", "dev", "staging", "graphql", "swagger", "health",
    ".env", ".git/config", "robots.txt", "sitemap.xml",
]
_PATH_SEGMENT = re.compile(r"[a-zA-Z0-9_\-]{2,}")


class FfufBruteforceModule(ReconModule):
    name = "ffuf_bruteforce"
    dependencies = ["httpx", "javascript"]
    timeout = 300
    active = True
    max_hosts = 5
    max_wordlist = 2000

    async def run(self, context):
        targets = read_lines(context.workspace / "http" / "alive_urls.txt")[: self.max_hosts]
        if not targets:
            return {"checked_hosts": 0, "found": 0}

        wordlist = self._build_wordlist(context)
        out_dir = context.workdir_for("ffuf")
        wordlist_file = out_dir / "wordlist.txt"
        wordlist_file.write_text("\n".join(wordlist))

        total_found = 0
        for host in targets:
            base_url = host if host.startswith("http") else f"https://{host}"
            base_url = base_url.rstrip("/")
            output_file = out_dir / f"{urlparse(base_url).netloc}.json"

            argv = [
                "ffuf", "-w", str(wordlist_file), "-u", f"{base_url}/FUZZ",
                "-mc", "200,204,301,302,307,401,403",
                "-of", "json", "-o", str(output_file),
                "-t", "20", "-timeout", "10", "-s",
                "-ac", "-ach",  # learn each host's catch-all 200/403 page and filter it out
                *context.program.rate_args("-rate"), *context.program.header_args("-H"),
            ]

            try:
                budget = self.timeout // max(len(targets), 1)
                run = await ToolRunner.run(argv, timeout=budget)
            except ToolNotFound as exc:
                await context.degrade(self.name, str(exc))
                return {"checked_hosts": 0, "found": 0, "skipped": True}
            await check_run(context, self.name, run, budget)

            total_found += await self._record_results(context, output_file)

        return {"checked_hosts": len(targets), "wordlist_size": len(wordlist), "found": total_found}

    def _build_wordlist(self, context) -> list[str]:
        words = set(COMMON_PATHS)

        endpoints_file = context.workspace / "js" / "endpoints.jsonl"
        for line in read_lines(endpoints_file):
            try:
                record = json.loads(line)
            except json.JSONDecodeError:
                continue
            endpoint = record.get("endpoint", "")
            for segment in endpoint.strip("/").split("/"):
                if _PATH_SEGMENT.fullmatch(segment):
                    words.add(segment)

        return sorted(words)[: self.max_wordlist]

    async def _record_results(self, context, output_file: Path) -> int:
        if not output_file.exists():
            return 0
        try:
            data = json.loads(output_file.read_text())
        except json.JSONDecodeError:
            return 0

        count = 0
        for result in data.get("results", []):
            url = result.get("url")
            status = result.get("status")
            await context.repository.add_url(context.scan_id, url, source="ffuf", status_code=status)
            count += 1

        return count
