"""
Finds known-vulnerable JavaScript libraries (jQuery, Angular, lodash, ...) in
the scripts the javascript module already downloaded. Purely passive: retire.js
reads the files on disk and matches them against its CVE database. Nothing new
is sent to the target.

retire.js output: JSON with `data[].results[].vulnerabilities[]`; each has
severity and an `identifiers` object (CVE/summary). Schema taken from retire.js
--outputformat json, not assumed.
"""
import json

from app.core.module import ReconModule
from app.core.toolrunner import ToolRunner, ToolNotFound
from app.modules.common import check_run

SEV = {"critical": ("Critical", 90), "high": ("High", 75), "medium": ("Medium", 50),
       "low": ("Low", 25)}


class RetireJsModule(ReconModule):
    name = "retire_js"
    dependencies = ["javascript"]
    optional_dependencies = ["js_exposure"]
    timeout = 180
    active = False  # reads files on disk only

    async def run(self, context):
        files_dir = context.workspace / "js" / "files"
        if not files_dir.exists() or not any(files_dir.iterdir()):
            return {"vulnerable": 0, "skipped": True}

        output_file = context.workdir_for("retire") / "retire.json"
        argv = ["retire", "--path", str(files_dir), "--outputformat", "json",
                "--outputpath", str(output_file), "--exitwith", "0"]
        try:
            run = await ToolRunner.run(argv, timeout=self.timeout)
        except ToolNotFound as exc:
            await context.degrade(self.name, str(exc))
            return {"vulnerable": 0, "skipped": True}
        await check_run(context, self.name, run, self.timeout)

        if not output_file.exists():
            return {"vulnerable": 0}
        try:
            report = json.loads(output_file.read_text(errors="ignore") or "{}")
        except json.JSONDecodeError:
            return {"vulnerable": 0}

        # retire 3.x: {"version":..., "data":[{"file":..., "results":[{component,version,vulnerabilities}]}]}
        rows = report.get("data", report) if isinstance(report, dict) else report
        found = 0
        for entry in rows or []:
            where = entry.get("file", "")
            for res in entry.get("results", []):
                lib = f"{res.get('component','?')} {res.get('version','?')}"
                for vuln in res.get("vulnerabilities", []):
                    sev, score = SEV.get((vuln.get("severity") or "").lower(), ("Low", 25))
                    ident = vuln.get("identifiers", {}) or {}
                    cves = ident.get("CVE") or []
                    summary = ident.get("summary") or (cves[0] if cves else "known vulnerability")
                    await context.repository.add_finding(
                        context.scan_id, sev, score,
                        f"Vulnerable JS library: {lib}",
                        f"{summary}\n   {where}",
                        source="retire_js",
                        cve=",".join(cves) or None,
                    )
                    found += 1
        return {"vulnerable": found}
