"""
Checks discovered subdomains for dangling CNAMEs pointing at decommissioned
cloud services (S3, Heroku, GitHub Pages, etc.) - a classic, often-Critical,
fast-to-confirm bug class. Runs off subfinder's raw list directly since
subzy does its own DNS resolution; it doesn't need dnsx to have run first.

subzy CLI notes (verified against PentestPad/subzy source, not assumed):
  - There is no --json flag. Results are written to a file via --output,
    as a JSON array - one object per checked subdomain, not just the
    vulnerable ones.
  - Each object's "status" field is the *ANSI-colorized* string (e.g.
    "\\x1b[32mVULNERABLE\\x1b[0m"), not a clean "vulnerable"/"not vulnerable"
    enum - subzy's own internal --vuln filter is in fact known to be broken
    for the same reason. We strip ANSI escapes ourselves before matching,
    and request the full output rather than relying on --vuln.
"""
import json
import re

from app.core.module import ReconModule
from app.core.toolrunner import ToolRunner, ToolNotFound
from app.modules.common import check_run
from app.modules.common import read_lines
from app.modules.nuclei_module import SCORE_MAP, nuclei_error

_ANSI = re.compile(r"\x1b\[[0-9;]*m")


def _clean_status(raw: str) -> str:
    return _ANSI.sub("", raw or "").strip().upper()


class SubdomainTakeoverModule(ReconModule):
    name = "subdomain_takeover"
    dependencies = ["subfinder", "crtsh"]
    timeout = 600
    active = True
    subzy_timeout = 240
    nuclei_timeout = 300
    nuclei_max_hosts = 2000

    async def run(self, context):
        subdomains_dir = context.workspace / "subdomains"
        input_file = subdomains_dir / "merged.txt"
        if not input_file.exists():
            # dnsx may not have run yet in this profile - fall back to the
            # raw subfinder list so this module still works standalone.
            input_file = subdomains_dir / "subfinder.txt"
        if not input_file.exists():
            return {"found": 0, "skipped": True}

        out_dir = context.workdir_for("takeover")
        output_file = out_dir / "subzy.json"
        scoped = context.program.filter(read_lines(input_file))
        # This list comes from before dnsx's internal-address filter, so check it here too.
        internal = await context.program.internal_hosts(scoped)
        if internal:
            scoped = [h for h in scoped if h not in internal]
            await context.eventbus.publish("module_warning", {
                "module": self.name,
                "message": f"skipped {len(internal)} name(s) resolving to internal addresses: "
                           f"{', '.join(sorted(internal)[:10])}"})
        if not scoped:
            return {"checked": 0, "vulnerable": 0}
        input_file = out_dir / "targets.txt"
        input_file.write_text("\n".join(scoped))

        subzy_hits = await self._subzy(context, input_file, out_dir / "subzy.json")
        nuclei_hits = await self._nuclei(context, scoped, out_dir)
        return {"checked": len(scoped), "subzy_vulnerable": subzy_hits, "nuclei_takeovers": nuclei_hits}

    async def _subzy(self, context, input_file, output_file) -> int:
        if context.program.headers or context.program.rate_limit:
            await context.eventbus.publish("module_warning", {
                "module": self.name, "message": "skipped subzy: it can't send the program's headers or follow "
                                                "its rate_limit; nuclei still checks for takeovers"})
            return 0
        argv = ["subzy", "run", "--targets", str(input_file), "--hide_fails", "--output", str(output_file)]
        try:
            run = await ToolRunner.run(argv, timeout=self.subzy_timeout)
        except ToolNotFound as exc:
            await context.degrade(self.name, str(exc))
            return 0
        await check_run(context, self.name, run, self.subzy_timeout)

        if not output_file.exists():
            return 0
        try:
            records = json.loads(output_file.read_text())
        except json.JSONDecodeError:
            return 0

        vulnerable = 0
        for record in records:
            status = _clean_status(record.get("status", ""))
            if "VULNERABLE" in status and "NOT" not in status:
                vulnerable += 1
                await context.repository.add_finding(
                    context.scan_id,
                    "Critical",
                    95,
                    "Possible Subdomain Takeover",
                    f"{record.get('subdomain')} -> {record.get('engine') or 'unknown service'}",
                    source="subdomain_takeover",
                )
        return vulnerable

    async def _nuclei(self, context, hosts: list[str], out_dir) -> int:
        """Second opinion: nuclei's takeover templates use a different fingerprint
        set than subzy, so each catches services the other doesn't know."""
        if len(hosts) > self.nuclei_max_hosts:
            await context.eventbus.publish("module_warning", {
                "module": self.name,
                "message": f"nuclei takeover check limited to the first {self.nuclei_max_hosts} "
                           f"of {len(hosts)} names (wildcard DNS often inflates this list)"})
            hosts = hosts[: self.nuclei_max_hosts]
        targets = out_dir / "nuclei_targets.txt"
        targets.write_text("\n".join(hosts))
        output_file = out_dir / "nuclei_takeover.jsonl"
        argv = ["nuclei", "-l", str(targets), "-tags", "takeover", "-jsonl", "-silent",
                "-o", str(output_file), *context.program.rate_args("-rl"), *context.program.nuclei_header_args()]
        try:
            run = await ToolRunner.run(argv, timeout=self.nuclei_timeout)
        except ToolNotFound as exc:
            await context.degrade(self.name, str(exc))
            return 0
        error = nuclei_error(run)
        if error:
            await context.eventbus.publish("module_warning", {
                "module": self.name, "message": f"nuclei takeover check did not run: {error}"})
            return 0
        await check_run(context, self.name, run, self.nuclei_timeout)
        if not output_file.exists():
            return 0

        hits = 0
        for line in output_file.read_text(errors="ignore").splitlines():
            try:
                result = json.loads(line)
            except json.JSONDecodeError:
                continue
            info = result.get("info", {})
            severity = info.get("severity", "high")
            hits += 1
            await context.repository.add_finding(
                context.scan_id, severity, SCORE_MAP.get(severity.lower(), 75),
                f"Subdomain Takeover: {info.get('name', 'unknown service')}",
                result.get("matched-at") or result.get("host", ""),
                source="nuclei", template=result.get("template-id"),
            )
        return hits
