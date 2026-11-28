from app.core.module import ReconModule
from app.modules.common import run_and_capture, read_lines


# Wayback is fetched by the waybackurls module with proper 429 handling;
# asking gau for it too doubles the requests that trigger archive.org's limit.
PROVIDERS = "commoncrawl,otx,urlscan"


def gau_argv(target: str) -> list[str]:
    return ["gau", "--providers", PROVIDERS, "--subs", "--verbose", "--retries", "2", target]


def is_gau_problem(line: str) -> bool:
    """--verbose logs every page fetch; keep only warnings/errors worth seeing."""
    return ("level=warning" in line or "level=error" in line) and ".gau.toml" not in line


class GauModule(ReconModule):
    name = "gau"
    dependencies = ["subfinder"]
    timeout = 300

    async def run(self, context):
        out_dir = context.workdir_for("urls")
        output_file = out_dir / "gau.txt"

        await run_and_capture(context, self.name, gau_argv(context.target), output_file,
                              self.timeout, stderr_filter=is_gau_problem)

        urls = context.program.filter(read_lines(output_file))
        if not urls:
            await context.eventbus.publish("module_warning", {
                "module": self.name,
                "message": "gau returned no URLs. Its sources can fail without an error, "
                           "so check the warnings above before treating this as 'no history'."})

        if urls:
            await context.repository.add_urls(context.scan_id, urls, source="gau")
        for url in urls:
            await context.correlation.analyze_url(context.scan_id, url)

        return {"collected": len(urls)}
