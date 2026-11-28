"""
Generates likely subdomain names from the ones already found (dev-api, api-staging,
api2, ...) with alterx, then resolves them with dnsx. Catches hosts no passive
source lists. It only ever adds names that actually resolve and pass scope, so it
stays in bounds.

alterx emits candidate names on stdout; we pipe them through dnsx (already in the
image) for resolution rather than add another resolver binary.
"""
from app.core.module import ReconModule
from app.core.toolrunner import ToolRunner, ToolNotFound
from app.modules.common import check_run
from app.modules.common import read_lines
from app.modules.dnsx import RESOLVERS


class AlterxModule(ReconModule):
    name = "alterx"
    dependencies = ["dnsx"]
    timeout = 300
    active = False  # DNS resolution only, like dnsx
    max_seed = 2000  # permutation count explodes; cap the seed list

    async def run(self, context):
        resolved = context.workspace / "dns" / "resolved.txt"
        if not resolved.exists():
            return {"added": 0, "skipped": True}
        seeds = read_lines(resolved)[: self.max_seed]
        if not seeds:
            return {"added": 0}

        out_dir = context.workdir_for("alterx")
        seed_file = out_dir / "seed.txt"
        seed_file.write_text("\n".join(seeds))
        candidates = out_dir / "candidates.txt"

        try:
            run = await ToolRunner.run(["alterx", "-l", str(seed_file), "-silent", "-o", str(candidates)],
                                       timeout=self.timeout)
            await check_run(context, self.name, run, self.timeout)
        except ToolNotFound as exc:
            await context.degrade(self.name, str(exc))
            return {"added": 0, "skipped": True}
        if not candidates.exists() or not candidates.read_text().strip():
            return {"added": 0}

        out_file = out_dir / "resolved.txt"
        try:
            run = await ToolRunner.run(["dnsx", "-l", str(candidates), "-silent", "-wd", context.target,
                                        "-r", str(RESOLVERS), "-retry", "2", "-o", str(out_file)],
                                       timeout=self.timeout)
            await check_run(context, self.name, run, self.timeout)
        except ToolNotFound as exc:
            await context.degrade(self.name, str(exc))
            return {"added": 0, "skipped": True}
        if not out_file.exists():
            return {"added": 0}

        known = set(seeds)
        new = [h for h in context.program.filter(read_lines(out_file)) if h not in known]
        internal = await context.program.internal_hosts(new)
        new = [h for h in new if h not in internal]
        for host in new:
            await context.repository.add_asset(
                context.scan_id, "resolved_host", host, extra={"source": "alterx"})
        return {"added": len(new), "internal_dropped": len(internal)}
