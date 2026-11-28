import json

from app.core.module import ReconModule
from app.core.program import drop_default_port
from app.modules.common import run_and_capture, read_lines
from app.correlation.scorer import Scorer



class HttpxModule(ReconModule):
    name = "httpx"
    dependencies = ["dnsx", "naabu"]
    timeout = 240
    active = True

    async def run(self, context):
        resolved_file = context.workspace / "dns" / "resolved.txt"
        naabu_file = context.workspace / "ports" / "naabu.txt"
        out_dir = context.workdir_for("http")
        output_file = out_dir / "alive.txt"
        urls_only_file = out_dir / "alive_urls.txt"

        targets = set(read_lines(resolved_file)) | set(read_lines(naabu_file))
        if not targets:
            await context.eventbus.publish(
                "module_warning", {"module": self.name, "message": "no resolved hosts or open ports to probe"}
            )
            return {"found": 0, "skipped": True}

        input_file = out_dir / "targets.txt"
        input_file.write_text("\n".join(sorted(targets)))

        argv = [
            "httpx", "-l", str(input_file), "-silent", "-nc", "-json",
            "-title", "-tech-detect", "-status-code", "-favicon",
            "-follow-host-redirects",  # never leave the host
            *context.program.rate_args("-rl"), *context.program.header_args("-H"),
        ]
        await run_and_capture(context, self.name, argv, output_file, self.timeout)

        records = {}  # by address: host and host:443 are probed separately but are one service
        for line in read_lines(output_file):
            try:
                rec = json.loads(line)
            except json.JSONDecodeError:
                continue
            if rec.get("url"):
                rec["url"] = drop_default_port(rec["url"])
                records.setdefault(rec["url"], rec)

        scorer = Scorer()
        clean_urls = []
        for rec in records.values():
            host = rec["url"]
            clean_urls.append(host)
            status_code = rec.get("status_code")
            techs = rec.get("tech") or []
            for tech in techs:
                await context.repository.add_technology(context.scan_id, host, tech)
            # same text shape as before, for correlation and evidence
            line = f"{host} [{status_code}] [{rec.get('title') or ''}] [{','.join(techs)}]"
            await context.repository.add_asset(
                context.scan_id, "http_service", host,
                extra={"status_code": status_code, "title": rec.get("title"),
                       "favicon": rec.get("favicon"), "raw": line},  # favicon: mmh3, Shodan's http.favicon.hash
            )
            await context.repository.add_url(context.scan_id, host, source="httpx", status_code=status_code)

            lead = scorer.lead(line)
            if lead:
                await context.repository.add_finding(
                    context.scan_id, lead["severity"], lead["score"], "Interesting Asset", line, source="correlation"
                )

        urls_only_file.write_text("\n".join(clean_urls))
        if not clean_urls:
            # everything after this works on live hosts: an empty result here empties the whole scan
            await context.degrade(self.name, f"none of the {len(targets)} resolved hosts or open ports answered over "
                                             "HTTP; check that the target is up and not blocking you")

        return {"alive": len(clean_urls)}
