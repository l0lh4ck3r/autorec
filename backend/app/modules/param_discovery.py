"""
Finds hidden GET parameters on discovered endpoints via arjun - high value
for IDOR/injection hunting, since these parameters are often undocumented
and unvalidated.

CLI flags (-i import file, -o JSON output, -t threads) and the JSON output
schema ({url: {"params": [...], "method": ..., "headers": ...}}) were
verified directly against arjun's source (__main__.py / exporter.py), not
assumed - the public docs don't show the exact JSON shape.

arjun is CPU/request-heavy per URL (tests ~25k parameter names by default),
so this only runs against a capped sample of alive endpoints, not every URL
gau/waybackurls collected.
"""
import json

from app.core.module import ReconModule
from app.core.toolrunner import ToolRunner, ToolNotFound
from app.modules.common import check_run
from app.modules.common import read_lines


class ParamDiscoveryModule(ReconModule):
    name = "param_discovery"
    dependencies = ["httpx"]
    timeout = 300
    active = True
    max_targets = 15

    async def run(self, context):
        targets = read_lines(context.workspace / "http" / "alive_urls.txt")[: self.max_targets]
        if not targets:
            return {"checked": 0, "found": 0}

        out_dir = context.workdir_for("params")
        targets_file = out_dir / "targets.txt"
        targets_file.write_text(
            "\n".join(t if t.startswith("http") else f"https://{t}" for t in targets)
        )
        output_file = out_dir / "arjun.json"

        argv = [
            "arjun", "-i", str(targets_file), "-o", str(output_file),
            "-t", "10", "-T", "15", "-q",
            *context.program.rate_args("--rate-limit"),
        ]
        if context.program.headers:  # arjun takes all headers in one newline-separated arg
            argv += ["--headers", "\n".join(f"{k}: {v}" for k, v in context.program.headers.items())]
            argv.append("--disable-redirects")  # or the headers follow a redirect to any host

        try:
            run = await ToolRunner.run(argv, timeout=self.timeout)
        except ToolNotFound as exc:
            await context.degrade(self.name, str(exc))
            return {"checked": 0, "found": 0, "skipped": True}
        await check_run(context, self.name, run, self.timeout)

        if not output_file.exists():
            return {"checked": len(targets), "found": 0}

        try:
            results = json.loads(output_file.read_text())
        except json.JSONDecodeError:
            return {"checked": len(targets), "found": 0}

        total_params = 0
        for url, data in results.items():
            for param in data.get("params", []):
                await context.repository.add_parameter(context.scan_id, url, param)
                total_params += 1

        return {"checked": len(targets), "found": total_params}
