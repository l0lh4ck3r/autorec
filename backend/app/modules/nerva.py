"""
Service fingerprinting on the ports naabu found. naabu says a port is open;
nerva says what is actually listening (SSH, Redis, a database, an admin panel),
over 170+ protocols. That turns "port 6379 open" into "unauthenticated Redis".

nerva replaces the archived fingerprintx and is used by reconFTW. JSON mode
(--json) emits one record per service; field names (ip, port, protocol,
version, transport) were read from a real --json record, not assumed.
"""
import asyncio
import json
import socket

from app.core.module import ReconModule
from app.core.toolrunner import ToolRunner, ToolNotFound
from app.modules.common import check_run
from app.modules.common import read_lines


async def ipv4_targets(combos: list[str]) -> dict[str, str]:
    """{"ip:port": "host:port"}. nerva resolves names itself and may pick an IPv6
    address, which fails with "network is unreachable" in a container without
    IPv6; giving it IPv4 avoids that. Names with no IPv4 address are skipped."""
    loop = asyncio.get_running_loop()
    out = {}
    for combo in combos:
        host, _, port = combo.rpartition(":")
        if not host or not port.isdigit():
            continue
        try:
            infos = await asyncio.wait_for(loop.getaddrinfo(host, None, family=socket.AF_INET), 10)
        except (OSError, asyncio.TimeoutError):
            continue
        if infos:
            out.setdefault(f"{infos[0][4][0]}:{port}", combo)
    return out


class NervaModule(ReconModule):
    name = "nerva"
    dependencies = ["naabu"]
    timeout = 300
    active = True

    async def run(self, context):
        ports_file = context.workspace / "ports" / "naabu.txt"
        if not ports_file.exists():
            return {"services": 0, "skipped": True}
        combos = read_lines(ports_file)
        if not combos:
            return {"services": 0}

        out_dir = context.workdir_for("services")
        targets = out_dir / "targets.txt"
        by_ip = await ipv4_targets(combos)
        if not by_ip:
            return {"services": 0}
        targets.write_text("\n".join(by_ip))
        output_file = out_dir / "nerva.jsonl"

        argv = ["nerva", "-l", str(targets), "--json", "-o", str(output_file)]
        argv += context.program.rate_args("--rate-limit")
        try:
            run = await ToolRunner.run(argv, timeout=self.timeout)
        except ToolNotFound as exc:
            await context.degrade(self.name, str(exc))
            return {"services": 0, "skipped": True}
        await check_run(context, self.name, run, self.timeout)

        if not output_file.exists():
            return {"services": 0}

        count = 0
        for line in output_file.read_text(errors="ignore").splitlines():
            try:
                rec = json.loads(line)
            except json.JSONDecodeError:
                continue
            ip, port = rec.get("ip") or rec.get("host"), rec.get("port")
            # real record: {"ip","port","protocol":"http","version":"uvicorn","transport","tls",...}
            service = " ".join(x for x in (rec.get("protocol"), rec.get("version")) if x)
            if not (ip and port and service):
                continue
            host = by_ip.get(f"{ip}:{port}", f"{ip}:{port}").rpartition(":")[0]
            transport = rec.get("transport", "tcp")
            await context.repository.add_asset(
                context.scan_id, "service", f"{host}:{port}",
                extra={"service": service, "transport": transport, "port": port, "source": self.name},
            )
            count += 1
        if not count and len(by_ip):
            await context.eventbus.publish("module_warning", {
                "module": self.name,
                "message": f"no service answered on {len(by_ip)} open port(s); they may be filtered now"})
        return {"services": count}
