"""
Runs trufflehog against the target's public GitHub organisations to find
leaked secrets, API keys, credentials, or internal hostnames in source code.

The organisations come from the program file (`github_orgs: [acme]`). This
module used to guess them from the domain's first label and fall back to a
code search, which scanned unrelated orgs and repos (shop.com -> org "shop").
With no `github_orgs`, it skips and says so.

Secrets are only checked against their provider when the program sets
`verify_secrets: true` (that uses the key). Evidence keeps a redacted key
only, and trufflehog's raw output is never written to disk.

JSON field names (DetectorName, Verified, Raw, SourceMetadata.Data.Git.*)
were verified against trufflehog's own README example output, not assumed.

Requires: trufflehog binary on PATH.
"""
import json

from app.core.module import ReconModule
from app.core.toolrunner import ToolRunner, ToolNotFound
from app.modules.common import check_run
from app.modules.js_analysis_module import redact


class GithubDorkerModule(ReconModule):
    name = "github_dorker"
    dependencies = []
    timeout = 300

    async def run(self, context):
        orgs = context.program.github_orgs
        if not orgs:
            await context.eventbus.publish("module_warning", {
                "module": self.name,
                "message": "skipped: list the target's GitHub organisations under "
                           "github_orgs in its program file (orgs are no longer guessed)"})
            return {"orgs": [], "found": 0, "skipped": True}

        verify = context.program.verify_secrets
        findings = 0
        for org in orgs:
            argv = ["trufflehog", "github", f"--org={org}", "--json", "--no-update", "--concurrency=4"]
            argv += ["--results=verified,unknown"] if verify else ["--no-verification"]
            try:
                # No on_line streaming: raw secrets must not reach the event log / websocket.
                result = await ToolRunner.run(argv, timeout=self.timeout // len(orgs))
            except ToolNotFound as exc:
                await context.degrade(self.name, str(exc))
                return {"orgs": orgs, "found": 0, "skipped": True}
            await check_run(context, self.name, result, self.timeout // len(orgs))
            findings += await self._record(context, result.stdout_lines, verify)

        return {"orgs": orgs, "found": findings}

    async def _record(self, context, lines: list[str], verify: bool) -> int:
        findings = 0
        for line in lines:
            line = line.strip()
            if not line.startswith("{"):
                continue
            try:
                record = json.loads(line)
            except json.JSONDecodeError:
                continue
            if "DetectorName" not in record:
                continue

            detector = record["DetectorName"]
            git_meta = (record.get("SourceMetadata") or {}).get("Data", {}).get("Git", {})
            where = f"{git_meta.get('repository', '')}/{git_meta.get('file', '')}"
            if record.get("Verified"):
                severity, score, title = "Critical", 100, f"Verified Live Secret in GitHub Code ({detector})"
            elif verify:  # verification was attempted but errored
                severity, score, title = "High", 70, f"Secret in GitHub Code, verification failed ({detector})"
            else:
                severity, score, title = "Medium", 50, f"Possible Secret in GitHub Code, unverified ({detector})"
            await context.repository.add_finding(
                context.scan_id, severity, score, title,
                f"{where} · {redact(record.get('Raw') or '')}",
                source="github_dorker", verified=bool(record.get("Verified")),
            )
            findings += 1
        return findings
