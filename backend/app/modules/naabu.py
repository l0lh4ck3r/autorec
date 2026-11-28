"""
Fast port scan against dnsx's resolved hosts, so httpx can probe services
running on non-standard ports too, not just 80/443.

Uses naabu's plain -silent output (not -json): when given hostnames as
input, naabu's plain output is "host:port" per line, which httpx accepts
directly as target input (this is in fact naabu's own documented pipeline:
`naabu -silent | httpx -silent`). The -json mode, by contrast, only emits
{"ip":..., "port":...} with no hostname field, which would lose the
original hostname - so plain mode is the right choice here, not json.
"""
from app.core.module import ReconModule
from app.modules.common import run_and_capture, read_lines


class NaabuModule(ReconModule):
    name = "naabu"
    dependencies = ["dnsx"]
    timeout = 300
    active = True
    # -verify re-checks every open port over a full TCP connect, dropping false opens.
    # -exclude-cdn: on a CDN/WAF IP, only probe 80/443 - the rest belong to the CDN,
    # not the target, so full-scanning them is noise (and often out of scope).
    mode_args = ["-top-ports", "100", "-verify", "-exclude-cdn"]

    async def run(self, context):
        input_file = context.workspace / "dns" / "resolved.txt"
        if not input_file.exists():
            return {"found": 0, "skipped": True}

        out_dir = context.workdir_for("ports")
        output_file = out_dir / f"{self.name}.txt"  # httpx reads ports/naabu.txt

        argv = ["naabu", "-list", str(input_file), "-silent", *self.mode_args]
        if context.program.port_rate and self.active:
            argv += ["-rate", str(context.program.port_rate)]
        await run_and_capture(context, self.name, argv, output_file, self.timeout)

        combos = read_lines(output_file)
        for combo in combos:
            host, _, port = combo.rpartition(":")
            if host and port.isdigit():
                await context.repository.add_asset(
                    context.scan_id, "open_port", combo,
                    extra={"host": host, "port": int(port), "source": self.name},
                )

        return {"open_ports": len(combos)}


class PassivePortsModule(NaabuModule):
    """Open ports from Shodan's free InternetDB (naabu -passive): no packets go
    to the target, so the passive profile gets port data too."""
    name = "passive_ports"
    active = False
    mode_args = ["-passive"]
