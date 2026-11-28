"""
Screenshots of live hosts. Chrome sends extra headers with every request a page
makes, third parties included, so a scan with custom headers takes none.
"""
from app.core.module import ReconModule
from app.core.toolrunner import ToolRunner, ToolNotFound
from app.modules.common import check_run

IMAGE_SUFFIXES = {".jpeg", ".jpg", ".png"}


class GowitnessModule(ReconModule):
    name = "gowitness"
    dependencies = ["httpx"]
    timeout = 300
    active = True

    async def run(self, context):
        alive_file = context.workspace / "http" / "alive_urls.txt"
        if not alive_file.exists():
            await context.eventbus.publish(
                "module_warning", {"module": self.name, "message": "alive_urls.txt not found"}
            )
            return {"screenshots": 0, "skipped": True}

        # Any of them may be a session cookie or API key; there is no way to send them to the target only.
        if context.program.headers:
            await context.eventbus.publish("module_warning", {
                "module": self.name, "message": "skipped screenshots: Chrome would send the custom headers "
                                                "to third-party hosts too"})
            return {"screenshots": 0, "skipped": True}

        out_dir = context.workdir_for("screenshots")
        argv = ["gowitness", "scan", "file", "-f", str(alive_file), "-s", str(out_dir)]
        if context.program.rate_limit:
            argv += ["-t", "1"]  # shortcut: one page at a time, not an exact req/s cap

        try:
            run = await ToolRunner.run(argv, timeout=self.timeout)
        except ToolNotFound as exc:
            await context.degrade(self.name, str(exc))
            return {"screenshots": 0, "skipped": True}
        await check_run(context, self.name, run, self.timeout)

        count = 0
        for image in out_dir.iterdir():
            if image.is_file() and image.suffix.lower() in IMAGE_SUFFIXES:
                # Stored relative to the output/ base dir (e.g.
                # "example.com_20260621_120000/screenshots/host.png") so the
                # API's /screenshots static mount can serve it directly.
                relative_path = f"{context.workspace.name}/screenshots/{image.name}"
                await context.repository.add_screenshot(context.scan_id, image.stem, relative_path)
                count += 1

        return {"screenshots": count}
