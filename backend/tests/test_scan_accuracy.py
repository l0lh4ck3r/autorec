"""Problems seen in a real scan: unreachable JavaScript read as a clean result, URL keyword
guesses read as confirmed High findings, default ports counted twice. No network."""
import asyncio
import json

import httpx
import pytest

from app.core.context import ScanContext
from app.core.eventbus import EventBus
from app.core.program import Program, drop_default_port
from app.db.database import Database
from app.db.repository import Repository
from app.modules import httpx_module, js_analysis_module as js


def _with_context(tmp_path, body):
    async def go():
        db = await Database(str(tmp_path / "t.db")).connect()
        try:
            repo = Repository(db)
            ctx = ScanContext(target="example.com", profile="deep", workspace=tmp_path, repository=repo,
                              eventbus=EventBus(), scan_id=await repo.create_scan("example.com", "deep"),
                              program=Program(target="example.com", in_scope=["example.com", "*.example.com"]))
            result = await body(ctx)
            return ctx, result, [dict(f) for f in await repo.get_findings(ctx.scan_id)]
        finally:
            await db.close()
    return asyncio.run(go())


@pytest.mark.parametrize("url,expected", [
    ("https://a.com:443/x?y=1", "https://a.com/x?y=1"),
    ("http://a.com:80", "http://a.com"),
    ("https://a.com:8443/x", "https://a.com:8443/x"),
    ("http://a.com:443/", "http://a.com:443/"),
    ("http://[::1]:80/", "http://[::1]/"),
    ("http://[bad:80/", "http://[bad:80/"),
])
def test_drop_default_port(url, expected):
    assert drop_default_port(url) == expected


@pytest.mark.parametrize("failing,partial", [(10, True), (1, True), (0, False)])
def test_unreachable_javascript_marks_the_scan_partial(tmp_path, monkeypatch, failing, partial):
    async def get(client, url, limit, **kw):
        if int(url.rsplit("/", 1)[1].split(".")[0]) < failing:
            raise httpx.ConnectError("refused")
        return type("R", (), {"status_code": 404, "content": b""})()
    monkeypatch.setattr(js, "get_capped", get)

    async def body(ctx):
        urls = {f"file_{i}.js": f"https://example.com/{i}.js" for i in range(10)}
        await js.JavascriptAnalysisModule()._download_all(ctx, urls, tmp_path)
    ctx, _, _ = _with_context(tmp_path, body)
    assert ("javascript" in ctx.degraded) is partial
    if partial:
        assert f"{failing} of 10" in ctx.degraded["javascript"]


def test_the_download_limit_goes_to_javascript_first_and_ports_count_once(tmp_path, monkeypatch):
    (tmp_path / "urls").mkdir()
    (tmp_path / "urls" / "gau.txt").write_text("\n".join([
        "https://example.com/a.html", "https://example.com/b.json", "https://example.com/login.php?r=x.js",
        "https://example.com/z.js", "https://example.com:443/z.js", "https://example.com:8443/y.mjs"]))
    seen = {}

    async def download(self, context, file_to_url, files_dir):
        seen.update(file_to_url)
        return 0

    async def public(self, hosts, concurrency=50):
        return set()

    async def no_secrets(self, *a):
        return 0
    monkeypatch.setattr(js.JavascriptAnalysisModule, "_download_all", download)
    monkeypatch.setattr(js.JavascriptAnalysisModule, "_find_secrets", no_secrets)
    monkeypatch.setattr(Program, "internal_hosts", public)

    async def body(ctx):
        ctx.options = {"max_files": 3, "extensions": ["js", "mjs", "json", "html", "php"]}
        return await js.JavascriptAnalysisModule().run(ctx)
    _, result, _ = _with_context(tmp_path, body)
    assert list(seen.values()) == ["https://example.com/z.js", "https://example.com:8443/y.mjs",
                                   "https://example.com/b.json"]
    assert result["js_urls_found"] == 5


def test_url_keywords_are_low_leads_grouped_by_path(tmp_path):
    async def body(ctx):
        for url in ("https://example.com:443/login.php?next=%2Fa.graphql", "https://example.com/login.php?next=%2Fb",
                    "https://example.com/login.php", "https://example.com/cp/graphql",
                    "https://example.com/.env", "https://example.com/get?file=backup.sql"):
            await ctx.correlation.analyze_url(ctx.scan_id, url)
    _, _, findings = _with_context(tmp_path, body)
    got = {(f["title"], f["evidence"], f["severity"]) for f in findings}
    assert got == {
        ("Login Portal Found", "https://example.com/login.php", "Low"),
        ("GraphQL Endpoint Found", "https://example.com/cp/graphql", "Low"),
        ("Environment File Exposure", "https://example.com/.env", "Medium"),
        # nothing in the path: the query is the lead, so it stays in the evidence
        ("Backup File Exposure", "https://example.com/get?file=backup.sql", "Low"),
    }
    assert all(f["score"] < 70 for f in findings)


def test_httpx_counts_a_default_port_once(tmp_path, monkeypatch):
    (tmp_path / "dns").mkdir()
    (tmp_path / "dns" / "resolved.txt").write_text("example.com")
    urls = ["https://example.com", "https://example.com:443", "http://example.com:80", "http://example.com:8443"]

    async def tool(context, name, argv, output_file, timeout):
        output_file.write_text("\n".join(json.dumps({"url": u, "status_code": 200}) for u in urls))
    monkeypatch.setattr(httpx_module, "run_and_capture", tool)
    _, result, _ = _with_context(tmp_path, lambda ctx: httpx_module.HttpxModule().run(ctx))
    assert result == {"alive": 3}
    assert (tmp_path / "http" / "alive_urls.txt").read_text().split() == [
        "https://example.com", "http://example.com", "http://example.com:8443"]


def test_httpx_with_no_live_hosts_marks_the_scan_partial(tmp_path, monkeypatch):
    (tmp_path / "dns").mkdir()
    (tmp_path / "dns" / "resolved.txt").write_text("a.example.com\nb.example.com")

    async def nothing_answers(context, name, argv, output_file, timeout):
        output_file.write_text("")
    monkeypatch.setattr(httpx_module, "run_and_capture", nothing_answers)
    ctx, result, _ = _with_context(tmp_path, lambda ctx: httpx_module.HttpxModule().run(ctx))
    assert result == {"alive": 0}
    assert "none of the 2 resolved hosts" in ctx.degraded["httpx"]
