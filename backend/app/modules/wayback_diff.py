"""
Diffs this scan's waybackurls output against the most recent prior
*completed* scan of the same target - old endpoints sometimes reappear, or
new ones get added to the Wayback Machine's index between runs, both of
which are worth flagging without re-reading the entire URL list by hand.

No external tool call - this is a DB query against history that already
exists, run after waybackurls has written its output for the current scan.
"""
from app.core.module import ReconModule
from app.modules.common import read_lines


class WaybackDiffModule(ReconModule):
    name = "wayback_diff"
    dependencies = ["waybackurls"]
    timeout = 30

    async def run(self, context):
        current_urls = set(read_lines(context.workspace / "urls" / "waybackurls.txt"))
        if not current_urls:
            return {"new": 0, "baseline": False}

        previous_scan = await context.repository.get_latest_scan_for_target(context.target)
        # The just-created scan row already exists in the DB by the time
        # modules run, so the "latest completed scan" query could return
        # this very scan once it finishes - guard by id instead of relying
        # on status alone.
        if not previous_scan or previous_scan["id"] == context.scan_id:
            return {"new": 0, "baseline": True}

        previous_urls = {r["url"] for r in await context.repository.get_urls(previous_scan["id"])}
        new_urls = current_urls - previous_urls

        out_dir = context.workdir_for("wayback_diff")
        (out_dir / "new_urls.txt").write_text("\n".join(sorted(new_urls)))

        if new_urls:
            await context.repository.add_finding(
                context.scan_id, "Info", 5,
                "New Wayback URLs Since Last Scan",
                f"{len(new_urls)} URL(s) appeared in the Wayback Machine that weren't present in scan #{previous_scan['id']}",
                source="wayback_diff",
            )

        return {"new": len(new_urls), "baseline": False, "compared_to_scan": previous_scan["id"]}
