from pathlib import Path

from app.core.module import ReconModule
from app.modules.common import run_and_capture, read_lines


# Several providers so one blocked resolver (1.1.1.1 on some ISPs) doesn't drop results.
RESOLVERS = Path(__file__).resolve().parents[1] / "config" / "resolvers.txt"


class DnsxModule(ReconModule):
    name = "dnsx"
    dependencies = ["subfinder", "crtsh"]
    timeout = 180

    async def run(self, context):
        subdomains_dir = context.workspace / "subdomains"
        out_dir = context.workdir_for("dns")
        output_file = out_dir / "resolved.txt"

        previous = await context.repository.get_latest_scan_for_target(context.target)
        seeds = await context.repository.get_san_subdomains(previous["id"]) if previous else []
        merged = set(context.program.filter(
            read_lines(subdomains_dir / "subfinder.txt") + read_lines(subdomains_dir / "crtsh.txt") + seeds
        ))
        if not merged:
            await context.eventbus.publish(
                "module_warning", {"module": self.name, "message": "no subdomains from subfinder or crtsh"}
            )
            return {"found": 0, "skipped": True}

        input_file = subdomains_dir / "merged.txt"
        input_file.write_text("\n".join(sorted(merged)))

        # -wd drops names that only resolve because of a *.target wildcard record
        argv = ["dnsx", "-l", str(input_file), "-silent", "-wd", context.target,
                "-r", str(RESOLVERS), "-retry", "3"]
        await run_and_capture(context, self.name, argv, output_file, self.timeout)

        hosts = read_lines(output_file)
        internal = await context.program.internal_hosts(hosts)
        if internal:
            # resolved.txt feeds naabu/httpx/nuclei; keep internal targets out of it
            hosts = [h for h in hosts if h not in internal]
            output_file.write_text("\n".join(hosts))
            await context.eventbus.publish("module_warning", {
                "module": self.name,
                "message": f"dropped {len(internal)} in-scope name(s) resolving to internal addresses "
                           f"(add the range to in_scope to scan it): {', '.join(sorted(internal)[:10])}"})
        for host in hosts:
            await context.repository.add_asset(context.scan_id, "resolved_host", host)

        return {"found": len(hosts), "internal_dropped": len(internal)}
