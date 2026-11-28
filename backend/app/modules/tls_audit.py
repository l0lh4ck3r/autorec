"""
Pulls certificate details for resolved hosts via tlsx - SANs on a cert often
leak subdomains that no passive source found, and expired/self-signed certs
are worth flagging on their own.

JSON field names (host, subject_an, subject_cn, not_after) verified against
projectdiscovery/tlsx's README example output, not assumed.
"""
import json
import math

from app.core.module import ReconModule
from app.core.toolrunner import ToolRunner, ToolNotFound
from app.modules.common import check_run


class TlsAuditModule(ReconModule):
    name = "tls_audit"
    dependencies = ["dnsx"]
    timeout = 180
    active = True

    async def run(self, context):
        input_file = context.workspace / "dns" / "resolved.txt"
        if not input_file.exists():
            return {"found": 0, "skipped": True}

        out_dir = context.workdir_for("tls")
        output_file = out_dir / "tlsx.jsonl"

        argv = [
            "tlsx", "-list", str(input_file), "-silent", "-json",
            "-san", "-cn",
            "-o", str(output_file),
        ]

        if context.program.rate_limit:  # one connection at a time, spaced to the limit
            argv += ["-c", "1", "-delay", f"{math.ceil(1000 / context.program.rate_limit)}ms"]

        try:
            run = await ToolRunner.run(argv, timeout=self.timeout)
        except ToolNotFound as exc:
            await context.degrade(self.name, str(exc))
            return {"found": 0, "skipped": True}
        await check_run(context, self.name, run, self.timeout)

        if not output_file.exists():
            return {"hosts": 0, "new_sans": 0}

        lines = output_file.read_text(errors="ignore").splitlines()
        new_sans = set()
        for line in lines:
            try:
                record = json.loads(line)
            except json.JSONDecodeError:
                continue

            for san in record.get("subject_an") or []:
                san_clean = san.lstrip("*.").lower()
                if san_clean.endswith(context.target) and san_clean not in new_sans:
                    new_sans.add(san_clean)
                    await context.repository.add_asset(
                        context.scan_id, "subdomain", san_clean, extra={"source": "tlsx_san"}
                    )

        return {"hosts": len(lines), "new_sans": len(new_sans)}
