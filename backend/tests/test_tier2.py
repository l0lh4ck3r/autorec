"""Tier 2: katana, jsluice/TruffleHog parsing, secret findings, nuclei CVE +
-as, KEV/EPSS re-scoring, SAN seeding and the engine timeout grace."""
import asyncio
import json
import shutil

import httpx
import pytest

from app.core.context import ScanContext
from app.core.eventbus import EventBus
from app.core.program import Program
from app.db.database import Database
from app.db.repository import Repository
from app.modules import katana_module, prioritization
from app.modules.js_analysis_module import (JavascriptAnalysisModule, parse_jsluice,
                                            parse_trufflehog, redact)
from app.modules.nuclei_module import NucleiModule, cve_ids

# A made-up key, split so no complete key appears in the source (secret scanners would flag it).
FAKE_KEY = "AKIA" + "T4SQPRXJ7WVN2KMH"
FAKE_SECRET = "Zq8vN3pW1rT6yH0c" + "B5mK9xL2sD7fG4jA8uE1oQ3i"
FAKE_AWS = f'var c = {{aws_access_key_id: "{FAKE_KEY}", aws_secret_access_key: "{FAKE_SECRET}"}};\n'


async def _db(tmp_path):
    db = await Database(str(tmp_path / "t.db")).connect()
    repo = Repository(db)
    sid = await repo.create_scan("example.com", "deep")
    return db, repo, sid


def _ctx(tmp_path, repo=None, sid=1, **program):
    return ScanContext(target="example.com", profile="deep", workspace=tmp_path, repository=repo,
                       eventbus=EventBus(), scan_id=sid,
                       program=Program(target="example.com", in_scope=["example.com", "*.example.com"], **program))


def test_redact():
    assert redact(FAKE_KEY) == "AKIA…2KMH"
    assert redact("short") == "****"


def test_parse_trufflehog_real_shape():
    line = json.dumps({"SourceMetadata": {"Data": {"Filesystem": {"file": "/w/js/files/file_3.js", "line": 1}}},
                       "DetectorName": "AWS", "Verified": True, "Raw": FAKE_KEY})
    [hit] = parse_trufflehog(["not json", '{"level":"info"}', line])
    assert hit == {"detector": "AWS", "verified": True, "error": None,
                   "file": "/w/js/files/file_3.js", "redacted": "AKIA…2KMH"}


def test_parse_jsluice():
    lines = [json.dumps({"url": "https://api.example.com/v2/users?id=1", "filename": "a.js"}),
             json.dumps({"url": "/internal/admin", "filename": "b.js"}), "garbage"]
    assert [r["endpoint"] for r in parse_jsluice(lines)] == ["/v2/users", "/internal/admin"]


@pytest.mark.skipif(not shutil.which("trufflehog"), reason="trufflehog not installed")
def test_secret_findings_are_redacted_and_unverified_by_default(tmp_path):
    files = tmp_path / "files"
    files.mkdir()
    (files / "file_0.js").write_text(FAKE_AWS)

    async def go():
        db, repo, sid = await _db(tmp_path)
        ctx = _ctx(tmp_path, repo, sid)  # verify_secrets defaults to False: no network
        n = await JavascriptAnalysisModule()._find_secrets(ctx, files, {"file_0.js": "https://cdn.example.com/app.js"})
        rows = [dict(r) for r in await repo.get_findings(sid)]
        await db.close()
        return n, rows, ctx.eventbus.events
    n, rows, events = asyncio.run(go())
    assert n >= 1
    f = rows[0]
    assert f["title"].startswith("Possible Secret (unverified): AWS")
    assert f["evidence"] == "https://cdn.example.com/app.js · AKIA…2KMH"
    assert f["verified"] == 0
    assert "Zq8vN3pW" not in json.dumps(rows) + json.dumps(events)  # secret half never stored


def test_cve_ids():
    assert cve_ids({"info": {"classification": {"cve-id": ["cve-2021-44228", "CVE-2021-44228"]}}}) == "CVE-2021-44228"
    assert cve_ids({"info": {"classification": {"cve-id": "CVE-2023-1"}}}) == "CVE-2023-1"
    assert cve_ids({"info": {"classification": None}}) == ""
    assert cve_ids({}) == ""


def _nuclei_argv(tmp_path, monkeypatch, **program):
    seen = {}

    async def fake_run(argv, **kw):
        seen["argv"] = argv
        from app.core.toolrunner import ToolNotFound
        raise ToolNotFound("x")
    monkeypatch.setattr("app.modules.nuclei_module.ToolRunner.run", fake_run)
    (tmp_path / "http").mkdir(exist_ok=True)
    (tmp_path / "http" / "alive_urls.txt").write_text("https://api.example.com")
    asyncio.run(NucleiModule().run(_ctx(tmp_path, **program)))
    return seen["argv"]


def test_nuclei_automatic_mode_only_when_rate_limited(tmp_path, monkeypatch):
    assert "-as" not in _nuclei_argv(tmp_path, monkeypatch)
    assert "-as" in _nuclei_argv(tmp_path, monkeypatch, rate_limit=5)


def test_risk_score():
    assert prioritization.risk_score(50, kev=True, epss=0.01) == 100
    assert prioritization.risk_score(50, kev=False, epss=0.2) == 90
    assert prioritization.risk_score(95, kev=False, epss=0.2) == 95
    assert prioritization.risk_score(50, kev=False, epss=0.01) == 50
    assert prioritization.risk_score(50, kev=False, epss=None) == 50


def test_prioritization_enriches_cve_findings(tmp_path, monkeypatch):
    def handler(request):
        if "cisa.gov" in request.url.host:
            return httpx.Response(200, json={"vulnerabilities": [{"cveID": "CVE-2021-44228"}]})
        assert set(request.url.params["cve"].split(",")) == {"CVE-2021-44228", "CVE-2020-0001"}
        return httpx.Response(200, json={"data": [{"cve": "CVE-2021-44228", "epss": "0.97"},
                                                  {"cve": "CVE-2020-0001", "epss": "0.20"}]})
    real = httpx.AsyncClient
    monkeypatch.setattr(prioritization.httpx, "AsyncClient",
                        lambda **kw: real(transport=httpx.MockTransport(handler), **kw))

    async def go():
        db, repo, sid = await _db(tmp_path)
        await repo.add_finding(sid, "critical", 100, "Log4Shell", "https://a.example.com", "nuclei", cve="CVE-2021-44228")
        await repo.add_finding(sid, "medium", 50, "Old bug", "https://b.example.com", "nuclei", cve="CVE-2020-0001")
        await repo.add_finding(sid, "low", 25, "No CVE", "https://c.example.com", "nuclei")
        out = await prioritization.PrioritizationModule().run(_ctx(tmp_path, repo, sid))
        rows = {r["title"]: dict(r) for r in await repo.get_findings(sid)}
        await db.close()
        return out, rows
    out, rows = asyncio.run(go())
    assert out == {"cve_findings": 2, "kev": 1, "raised": 1}
    assert rows["Log4Shell"]["kev"] == 1 and rows["Log4Shell"]["score"] == 100
    assert rows["Old bug"]["kev"] == 0 and rows["Old bug"]["epss"] == 0.2 and rows["Old bug"]["score"] == 90
    assert rows["No CVE"]["kev"] is None and rows["No CVE"]["score"] == 25


def test_prioritization_survives_network_failure(tmp_path, monkeypatch):
    real = httpx.AsyncClient
    monkeypatch.setattr(prioritization.httpx, "AsyncClient",
                        lambda **kw: real(transport=httpx.MockTransport(lambda r: httpx.Response(503)), **kw))

    async def go():
        db, repo, sid = await _db(tmp_path)
        await repo.add_finding(sid, "medium", 50, "Bug", "https://b.example.com", "nuclei", cve="CVE-2020-0001")
        ctx = _ctx(tmp_path, repo, sid)
        await prioritization.PrioritizationModule().run(ctx)
        [row] = await repo.get_findings(sid)
        await db.close()
        return row["score"], [e["event"] for e in ctx.eventbus.events]
    score, events = asyncio.run(go())
    assert score == 50 and events.count("module_warning") == 2


def test_katana_argv_scope_and_output(tmp_path, monkeypatch):
    calls = []

    async def fake_capture(context, name, argv, output_file, timeout, stdin=None):
        calls.append(argv)
        output_file.write_text("https://api.example.com/a.js\nhttps://evil.org/x\n")
    monkeypatch.setattr(katana_module, "run_and_capture", fake_capture)
    monkeypatch.setattr(katana_module, "_chrome", lambda: None)
    (tmp_path / "http").mkdir()
    (tmp_path / "http" / "alive_urls.txt").write_text("https://api.example.com\nhttps://evil.org")

    async def go():
        db, repo, sid = await _db(tmp_path)
        ctx = _ctx(tmp_path, repo, sid, rate_limit=5, headers={"X-Bug-Bounty": "alice"})
        out = await katana_module.KatanaModule().run(ctx)
        urls = [r["url"] for r in await repo.get_urls(sid)]
        await db.close()
        return out, urls
    out, urls = asyncio.run(go())
    [argv] = calls  # no chrome -> no headless pass
    assert argv[argv.index("-rl") + 1] == "5" and "X-Bug-Bounty: alice" in argv and "-jc" in argv
    assert (tmp_path / "crawl" / "targets.txt").read_text() == "https://api.example.com"
    assert (tmp_path / "urls" / "katana.txt").read_text() == "https://api.example.com/a.js"
    assert urls == ["https://api.example.com/a.js"] and out["urls"] == 1


def test_san_subdomains_from_previous_scan(tmp_path):
    async def go():
        db, repo, sid = await _db(tmp_path)
        await repo.add_asset(sid, "subdomain", "hidden.example.com", extra={"source": "tlsx_san"})
        await repo.add_asset(sid, "subdomain", "www.example.com", extra={"source": "crtsh"})
        await repo.complete_scan(sid, "partial")
        prev = await repo.get_latest_scan_for_target("example.com")
        sans = await repo.get_san_subdomains(prev["id"])
        await db.close()
        return sans
    assert asyncio.run(go()) == ["hidden.example.com"]


def test_engine_gives_tools_time_to_stop_themselves(tmp_path):
    from app.core.engine import Engine
    from app.core.module import ReconModule

    class Slow(ReconModule):
        name, timeout = "slow", 0.05

        async def run(self, context):
            await asyncio.sleep(0.2)  # overruns its own timeout, but within the grace period
            return {"partial": True}

    class Ctx:
        workspace, eventbus = tmp_path, EventBus()
    out = asyncio.run(Engine([Slow()]).run(Ctx()))
    assert out["completed"] == ["slow"] and out["results"]["slow"] == {"partial": True}
