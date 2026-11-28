"""
Downloads old copies of the target's JavaScript from the Wayback Machine with
waymore (-mode R) and hands them to the javascript module. Live JS analysis
only sees the files a site serves today; archived bundles still hold endpoints,
keys and internal hosts that were removed since, and some of those still work.

Passive: requests go to web.archive.org only. waymore saves each response as
<hash>.<ext> and writes waymore_index.txt with "hash,archive_url ,timestamp"
lines; the archive URL carries the original URL, which is scope-checked here
before a file is kept. Kept files go to js/files/ as wayback_<n>.<ext> with a
label "<original url> (Wayback <timestamp>)". The label contains a space, so the
javascript module's change tracking ignores them (old code is not a new deploy).
"""
import re
import shutil

from app.core.module import ReconModule
from app.core.toolrunner import ToolNotFound, ToolRunner
from app.modules.common import check_run
from app.modules.scan_inputs import _merge_labels

JS_MIME = "application/javascript,text/javascript,application/x-javascript"
# -mt is a hint to the archive, not a guarantee (a real run still saved .html pages),
# so files are filtered again here by extension.
KEEP_SUFFIXES = {".js", ".mjs", ".map"}
_ARCHIVE = re.compile(r"/web/(\d{8,14})(?:id_)?/(https?://.+)$")


def parse_index(text: str) -> dict[str, tuple[str, str]]:
    """{hash: (original_url, timestamp)} from waymore_index.txt."""
    out = {}
    for line in text.splitlines():
        digest, _, rest = line.partition(",")
        archive_url = rest.split(" ,", 1)[0].strip()
        m = _ARCHIVE.search(archive_url)
        if digest and m:
            out[digest.strip()] = (m.group(2), m.group(1))
    return out


class WaymoreModule(ReconModule):
    name = "waymore"
    dependencies = []
    timeout = 900
    active = False  # web.archive.org only
    max_files = 200

    async def run(self, context):
        out_dir = context.workdir_for("waymore")
        responses = out_dir / "responses"
        responses.mkdir(exist_ok=True)
        argv = ["waymore", "-i", context.target, "-mode", "R", "-oR", str(responses),
                "-mt", JS_MIME, "-l", str(self.max_files),
                # response downloads come from the Wayback Machine; skip the URL-only sources
                "-xcc", "-xav", "-xus", "-xvt", "-xix", "-xga"]
        try:
            run = await ToolRunner.run(argv, timeout=self.timeout)
        except ToolNotFound as exc:
            await context.degrade(self.name, str(exc))
            return {"archived_js": 0, "skipped": True}
        await check_run(context, self.name, run, self.timeout)

        index = responses / "waymore_index.txt"
        entries = parse_index(index.read_text(errors="ignore")) if index.exists() else {}
        files_dir = context.workdir_for("js") / "files"
        files_dir.mkdir(exist_ok=True)
        labels, kept = {}, 0
        for path in sorted(responses.iterdir()):
            original = entries.get(path.stem)
            if not original or not path.is_file() or not context.program.allows(original[0]):
                continue
            if path.suffix.lower() not in KEEP_SUFFIXES:
                continue
            name = f"wayback_{kept}{path.suffix or '.js'}"
            shutil.copyfile(path, files_dir / name)
            labels[name] = f"{original[0]} (Wayback {original[1]})"
            kept += 1
        if labels:
            _merge_labels(context.workdir_for("js"), labels)
        return {"archived_js": kept}
