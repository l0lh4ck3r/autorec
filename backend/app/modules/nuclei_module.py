"""
v1 bugs fixed:
  - NucleiModule didn't subclass ReconModule, so it had no `timeout`/
    `retries` defaults and the engine's isinstance/attribute assumptions
    were only working by luck.
  - Used blocking `subprocess.run()` inside an async method, freezing the
    whole event loop (every other concurrently-running module) for the
    entire nuclei scan duration.
  - Called `repo.add_finding(severity, score, title, evidence)` - missing
    scan_id entirely, which would TypeError against any repository that
    actually enforces scan scoping (as this one does).
"""
import json
import os
import re

from app.core.module import ReconModule
from app.core.toolrunner import ToolRunner, ToolNotFound
from app.modules.common import check_run

SCORE_MAP = {"critical": 100, "high": 75, "medium": 50, "low": 25, "info": 10}


_ANSI = re.compile(r"\x1b\[[0-9;]*m")


def nuclei_error(run) -> str | None:
    """nuclei exits 0 even when it can't scan at all (e.g. no templates installed);
    its fatal [FTL] log line is the only signal, so look for it."""
    for line in (run.stderr or "").splitlines():
        clean = _ANSI.sub("", line).strip()
        if clean.startswith("[FTL]"):
            return clean
    return None


def interactsh_args() -> list[str]:
    """Where out-of-band (OAST) callbacks go. Unset: ProjectDiscovery's public
    servers (oast.pro, ...), which then see target data. Set
    AUTOREC_INTERACTSH_SERVER to your own interactsh-server, or to "off" to skip
    OAST templates."""
    server = os.environ.get("AUTOREC_INTERACTSH_SERVER", "").strip()
    if not server:
        return []
    if server.lower() == "off":
        return ["-ni"]
    token = os.environ.get("AUTOREC_INTERACTSH_TOKEN", "").strip()
    return ["-iserver", server, *(["-itoken", token] if token else [])]


def cve_ids(result: dict) -> str:
    """Comma-separated CVE ids from a nuclei JSONL record ('' if none)."""
    cves = (result.get("info", {}).get("classification") or {}).get("cve-id") or []
    if isinstance(cves, str):
        cves = [cves]
    return ",".join(sorted({c.strip().upper() for c in cves if c and c.strip()}))


class NucleiModule(ReconModule):
    name = "nuclei"
    dependencies = ["httpx"]
    timeout = 600
    active = True
    extra_args: list[str] = []
    automatic_scan = True  # -as when rate-limited (see below)

    def _targets_file(self, context):
        """Which URL list to scan. Subclasses that build their own list (DAST)
        override this so they don't overwrite the shared alive_urls.txt."""
        return context.workspace / "http" / "alive_urls.txt"

    async def run(self, context):
        targets_file = self._targets_file(context)
        output_file = context.workspace / f"{self.name}.jsonl"

        if not targets_file.exists():
            await context.eventbus.publish(
                "module_warning", {"module": self.name, "message": "alive_urls.txt not found"}
            )
            return {"imported": 0, "skipped": True}

        argv = ["nuclei", "-l", str(targets_file), "-jsonl", "-silent", "-o", str(output_file),
                *self.extra_args, *interactsh_args(),
                *context.program.rate_args("-rl"), *context.program.nuclei_header_args()]
        if context.program.rate_limit and self.automatic_scan:
            # The full template set at a few req/s takes days; -as runs only the
            # templates matching each host's detected tech. Generic exposure
            # templates are skipped, so this is opt-in via a rate limit.
            argv.append("-as")

        try:
            run = await ToolRunner.run(argv, timeout=self.timeout)
        except ToolNotFound as exc:
            await context.degrade(self.name, str(exc))
            return {"imported": 0, "skipped": True}
        error = nuclei_error(run)
        if error:
            raise RuntimeError(f"nuclei could not run, no templates were checked: {error}")
        await check_run(context, self.name, run, self.timeout)

        if not output_file.exists():
            return {"imported": 0}

        imported = 0
        for line in output_file.read_text(errors="ignore").splitlines():
            try:
                result = json.loads(line.strip())
            except json.JSONDecodeError:
                continue

            severity = result.get("info", {}).get("severity", "info")
            title = result.get("info", {}).get("name", "Unknown Finding")
            evidence = result.get("matched-at", "")
            score = SCORE_MAP.get(severity.lower(), 10)

            await context.repository.add_finding(
                context.scan_id, severity, score, title, evidence, source="nuclei",
                cve=cve_ids(result) or None, template=result.get("template-id"),
            )
            imported += 1

        return {"imported": imported}


class NucleiDastModule(NucleiModule):
    """Active fuzzing: nuclei's DAST templates inject payloads into the query
    parameters of crawled URLs. Intrusive, so it only runs when the program file
    sets intrusive_allowed. Defaults to the safer classes (XSS, open redirect,
    CRLF, SSTI, SSRF); set AUTOREC_DAST_TAGS to widen it (e.g. add sqli, cmdi,
    lfi, rfi). -dut refuses unsigned templates (CVE-2026-76802: unsigned DAST
    templates could run shell commands before nuclei v3.11)."""
    name = "nuclei_dast"
    dependencies = ["httpx"]
    optional_dependencies = ["katana", "gau", "waybackurls"]
    timeout = 1800
    intrusive = True
    active = True
    automatic_scan = False  # -dast selects templates, not -as

    @property
    def extra_args(self):
        tags = os.environ.get("AUTOREC_DAST_TAGS", "xss,redirect,crlf,ssti,ssrf").strip()
        return ["-dast", "-dut", "-tags", tags]

    def _targets_file(self, context):
        from app.modules.common import parameterized_urls
        out = context.workdir_for("nuclei_dast") / "targets.txt"
        urls = parameterized_urls(context, cap=500)
        out.write_text("\n".join(urls))
        return out


class CveWatchModule(NucleiModule):
    """Only the templates from the newest nuclei-templates release (-nt), against
    the live HTTP services of the target's last full scan. ProjectDiscovery ships
    ~200 new templates a month (incl. KEV CVEs); this checks them daily without
    rerunning recon or the whole template set."""
    name = "cve_watch"
    dependencies = []
    extra_args = ["-nt"]
    automatic_scan = False  # -nt already picks the templates

    async def run(self, context):
        previous = await context.repository.get_latest_scan_for_target(context.target)
        urls = [a["asset_value"] for a in await context.repository.get_assets(previous["id"])
                if a["asset_type"] == "http_service"] if previous else []
        if not urls:
            await context.degrade(self.name, "no live hosts from a previous full scan; run one first")
            return {"imported": 0, "skipped": True}
        (context.workdir_for("http") / "alive_urls.txt").write_text("\n".join(urls))
        return await super().run(context)
