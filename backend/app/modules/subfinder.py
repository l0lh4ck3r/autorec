from app.core.module import ReconModule
from app.modules.common import run_and_capture, read_lines


class SubfinderModule(ReconModule):
    name = "subfinder"
    dependencies = []
    timeout = 180

    async def run(self, context):
        out_dir = context.workdir_for("subdomains")
        output_file = out_dir / "subfinder.txt"

        argv = ["subfinder", "-d", context.target, "-silent"]
        result = await run_and_capture(context, self.name, argv, output_file, self.timeout)

        hosts = read_lines(output_file)
        for host in hosts:
            await context.repository.add_asset(context.scan_id, "subdomain", host)

        return {"found": len(hosts), "ok": result is not None and result.returncode == 0}
