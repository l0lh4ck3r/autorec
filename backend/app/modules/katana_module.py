"""
Crawls live hosts with katana. Two passes, since they find different things:
  - standard crawl with -jc: parses JS files for endpoint literals (all hosts)
  - headless crawl: runtime/DOM endpoints a parser can't see (first few
    hosts only; it's slow and heavy), and only when a Chrome is installed so
    katana doesn't download a browser itself.
With custom headers (they may hold a session cookie): redirects are not
followed, since katana carries custom headers to another host, and the headless
pass is skipped, since katana doesn't send them there at all.

Output lands in urls/katana.txt next to gau/waybackurls, so JS analysis,
param discovery and correlation pick it up.
"""
import shutil

from app.core.module import ReconModule
from app.modules.common import read_lines, run_and_capture

STATIC_EXT = "png,jpg,jpeg,gif,svg,ico,css,woff,woff2,ttf,eot,mp4,webp"


def _chrome() -> str | None:
    for name in ("chromium", "chromium-browser", "google-chrome", "google-chrome-stable"):
        path = shutil.which(name)
        if path:
            return path
    return None


class KatanaModule(ReconModule):
    name = "katana"
    dependencies = ["httpx"]
    timeout = 600
    active = True
    depth = 3
    headless_hosts = 5

    async def run(self, context):
        alive = context.program.filter(read_lines(context.workspace / "http" / "alive_urls.txt"))
        if not alive:
            return {"urls": 0, "skipped": True}

        crawl_dir = context.workdir_for("crawl")
        targets = crawl_dir / "targets.txt"
        targets.write_text("\n".join(alive))
        common = [
            "-silent", "-nc", "-d", str(context.options.get("depth") or self.depth), "-jc", "-ef", STATIC_EXT,
            *context.program.rate_args("-rl"), *context.program.header_args("-H"),
        ]

        headers = context.program.headers
        redirects = ["-dr"] if headers else []
        chrome = None if headers else _chrome()
        budget = self.timeout // 2 if chrome else self.timeout
        await run_and_capture(context, self.name, ["katana", "-list", str(targets), *common, *redirects],
                              crawl_dir / "standard.txt", budget)

        if chrome:
            hl_targets = crawl_dir / "headless_targets.txt"
            hl_targets.write_text("\n".join(alive[: self.headless_hosts]))
            await run_and_capture(
                context, self.name,
                ["katana", "-list", str(hl_targets), *common, "-headless", "-sc", "-scp", chrome],
                crawl_dir / "headless.txt", budget,
            )
        else:
            reason = ("katana doesn't send custom headers in headless mode" if headers
                      else "no chromium/chrome found")
            await context.eventbus.publish("module_warning", {
                "module": self.name, "message": f"{reason}; skipped headless crawl"})

        urls = sorted(set(context.program.filter(
            read_lines(crawl_dir / "standard.txt") + read_lines(crawl_dir / "headless.txt")
        )))
        (context.workdir_for("urls") / "katana.txt").write_text("\n".join(urls))

        if urls:
            await context.repository.add_urls(context.scan_id, urls, source="katana")
        for url in urls:
            await context.correlation.analyze_url(context.scan_id, url)

        return {"urls": len(urls), "headless": bool(chrome)}
