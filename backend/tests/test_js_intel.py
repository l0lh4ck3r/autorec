"""JS intel, source maps, exposure checks, scan modes, options,
reverse search, export, custom rules, monitoring, queueing and issue trackers."""
import asyncio
import base64
import importlib
import json
import os
import re

import httpx
import pytest
from fastapi.testclient import TestClient

from app.core.context import ScanContext
from app.core.engine import Engine
from app.core.eventbus import EventBus
from app.core.module import ReconModule
from app.core.program import Program
from app.db.database import Database
from app.db.repository import Repository
from app.js_intel import extract, parse_source_map, registrable_domain, source_map_url
from app.scan_options import group_urls, parse_code, parse_options, split_bulk

HDR = {"X-AutoRec-Client": "test"}


async def _db(tmp_path):
    db = await Database(str(tmp_path / "t.db")).connect()
    return db, Repository(db)


def _ctx(tmp_path, repo, sid, profile="deep", options=None, **program):
    prog = Program(target="example.com", in_scope=["example.com", "*.example.com"], **program)
    return ScanContext(target="example.com", profile=profile, workspace=tmp_path, repository=repo,
                       eventbus=EventBus(), scan_id=sid, program=prog, options=options)


# ---------------- extraction ----------------

BUNDLE = '''
const q = gql`query GetUser($id: ID!) { user(id:$id){...P} } fragment P on User { id }`;
var d={kind:"OperationDefinition",operation:"mutation",name:{kind:"Name",value:"DeleteAccount"}};
require("lodash"); import x from "@acme/ui/button"; require("fs");
fetch("https://api.example.com:8443/v1/users?id=1"); a="https://twitter.com/acme";
b="https://acme-up.s3.amazonaws.com/x.png"; c="https://s3.amazonaws.com/acme-logs/k"; e="http://10.0.3.7:8080/a";
g="dev@example.com"; h="logo@2x.png"; i="123e4567-e89b-42d3-a456-426614174000"; l="https://cdn.example.com/db.sql";
card="4539 1488 0343 6467"; fake="4111 1111 1111 1111";
'''


def test_extract_categories():
    out = extract(BUNDLE, keywords=["admin"], rules=[("acme", re.compile(r"acme-[a-z]+"))])
    assert out["gql_queries"] == {"GetUser"} and out["gql_mutations"] == {"DeleteAccount"}
    assert out["gql_fragments"] == {"P on User"}
    assert out["npm_packages"] == {"lodash", "@acme/ui"}  # fs is a node builtin
    assert out["emails"] == {"dev@example.com"}  # logo@2x.png is not an email
    assert {"s3://acme-up", "s3://acme-logs"} <= out["cloud_assets"] and "s3://x.png" not in out["cloud_assets"]
    assert out["internal"] == {"http://10.0.3.7:8080/a"}  # not reported twice
    assert "api.example.com" in out["domains"]
    assert out["port_urls"] == {"https://api.example.com:8443/v1/users?id=1"}
    assert out["social_urls"] == {"https://twitter.com/acme"}
    assert out["file_urls"] == {"https://cdn.example.com/db.sql"}
    assert out["params"] == {"id"}
    assert out["guids"] == {"123e4567-e89b-42d3-a456-426614174000"}
    assert out["pii"] == {"card ****6467"}  # Luhn-valid; the all-ones test card is skipped
    assert all(v.startswith("acme: ") and "…" in v or v.endswith("****") for v in out["custom"])


def test_extract_caps_values():
    text = " ".join(f'"https://h{i}.example.com/"' for i in range(2000))
    assert len(extract(text)["domains"]) == 500


def test_registrable_domain():
    assert registrable_domain("a.b.example.co.uk") == "example.co.uk"
    assert registrable_domain("api.example.com") == "example.com"


def test_source_maps():
    js = "x=1\n//# sourceMappingURL=app.js.map"
    assert source_map_url(js, "https://cdn.example.com/js/app.js") == "https://cdn.example.com/js/app.js.map"
    assert source_map_url(js, None) is None  # pasted code: nothing to resolve against
    inline = "data:application/json;base64," + base64.b64encode(b'{"sources":[]}').decode()
    assert source_map_url(f"x\n//# sourceMappingURL={inline}", None) == inline
    m = json.dumps({"version": 3, "sources": ["webpack:///./src/a.js", 5], "sourcesContent": ["a=1"]})
    assert parse_source_map(m) == [("webpack:///./src/a.js", "a=1")]
    assert parse_source_map("not json") == []


# ---------------- options / inputs (trust boundary) ----------------

def test_parse_options():
    assert parse_options({"depth": "3", "extensions": [".JS", "map"], "keywords": ["admin api"],
                          "headers": {"Authorization": "Bearer x"}, "waf_retry": True}) == {
        "depth": 3, "extensions": ["js", "map"], "keywords": ["admin api"],
        "headers": {"Authorization": "Bearer x"}, "waf_retry": True}
    for bad in ({"depth": 9}, {"extensions": ["exe"]}, {"headers": {"X": "a\r\nb"}},
                {"keywords": ["<script>"]}, {"nope": 1}, {"max_files": True}):
        with pytest.raises(ValueError):
            parse_options(bad)


def test_bulk_and_url_grouping():
    domains, urls = split_bulk(["example.com", "https://a.example.com/x.js", "https://b.other.org/"])
    assert domains == ["example.com"] and len(urls) == 2
    assert set(group_urls(urls)) == {"example.com", "other.org"}
    with pytest.raises(ValueError):
        split_bulk(["javascript:alert(1)://x"])
    with pytest.raises(ValueError):
        parse_code([{"name": "a", "content": "x" * (6 * 1024 * 1024)}])
    assert parse_code([{"name": "../../etc/passwd", "content": "x"}])[0][0] == ".._.._etc_passwd"


# ---------------- engine: optional dependencies ----------------

class _Mod(ReconModule):
    def __init__(self, name, deps=(), optional=()):
        self.name, self.dependencies, self.optional_dependencies = name, list(deps), list(optional)

    async def run(self, context):
        context.order.append(self.name)
        return {}


def test_optional_dependencies(tmp_path):
    ctx = type("C", (), {"workspace": tmp_path, "eventbus": EventBus(), "order": []})()
    # not in the profile: ignored instead of "depends on unknown module"
    asyncio.run(Engine([_Mod("javascript", optional=["katana"])]).run(ctx))
    assert ctx.order == ["javascript"]

    ctx.order = []
    (tmp_path / "state.json").unlink()
    asyncio.run(Engine([_Mod("javascript", optional=["katana"]), _Mod("katana")]).run(ctx))
    assert ctx.order == ["katana", "javascript"]  # present: waited for


# ---------------- JS module pieces ----------------

def test_intel_storage_search_and_feedback(tmp_path):
    from app.modules.js_analysis_module import JavascriptAnalysisModule, compile_rules

    async def go():
        db, repo = await _db(tmp_path)
        sid = await repo.create_scan("example.com", "deep")
        await repo.add_rule("acme key", r"ACME_[A-Z0-9]{8}", "Critical")
        files = tmp_path / "files"
        files.mkdir()
        (files / "file_0.js").write_text('k="ACME_ABCD1234"; u="https://hidden.example.com/api"; x="https://cdn.other.com/"')
        ctx = _ctx(tmp_path, repo, sid, keywords=["hidden"])
        rules = compile_rules(await repo.list_rules(enabled_only=True))
        n = await JavascriptAnalysisModule()._extract_intel(
            ctx, files, {"file_0.js": "https://app.example.com/main.js"},
            [{"file": str(files / "file_0.js"), "endpoint": "/api/v1/me"}], rules)
        found = [dict(r) for r in await repo.search_intel("hidden")]
        assets = [(a["asset_value"], json.loads(a["extra"])) for a in await repo.get_assets(sid)]
        findings = [dict(f) for f in await repo.get_findings(sid)]
        counts = await repo.intel_counts(sid)
        total, rows = await repo.get_intel(sid, "endpoints")
        await db.close()
        return n, found, assets, findings, counts, total, rows
    n, found, assets, findings, counts, total, rows = asyncio.run(go())
    assert n > 0 and counts["keywords"] == 1 and counts["endpoints"] == 1
    assert {f["source_url"] for f in found} == {"https://app.example.com/main.js"}
    assert assets == [("hidden.example.com", {"source": "js"})]  # cdn.other.com is out of scope
    [f] = findings
    assert f["title"] == "Custom rule match: acme key" and f["severity"] == "Critical"
    assert "ABCD1234" not in f["evidence"]  # redacted
    assert total == 1 and rows[0]["sources"] == ["https://app.example.com/main.js"]


def test_new_intel_since_last_scan(tmp_path):
    from app.modules.js_analysis_module import JavascriptAnalysisModule

    async def go():
        db, repo = await _db(tmp_path)
        a = await repo.create_scan("example.com", "deep")
        await repo.add_intel(a, [("npm_packages", "react", "u")])
        await repo.complete_scan(a)
        b = await repo.create_scan("example.com", "deep")
        await repo.add_intel(b, [("npm_packages", "react", "u"), ("npm_packages", "@corp/billing", "u"),
                                 ("emails", "x@example.com", "u")])
        changed = await JavascriptAnalysisModule()._track_intel_changes(_ctx(tmp_path, repo, b))
        findings = [dict(f) for f in await repo.get_findings(b)]
        await db.close()
        return changed, findings
    changed, findings = asyncio.run(go())
    assert changed == 1  # emails had no baseline, so it doesn't alert
    assert findings[0]["title"] == "New npm packages in JS (1)" and "@corp/billing" in findings[0]["evidence"]


def test_url_scan_baseline_is_separate(tmp_path):
    async def go():
        db, repo = await _db(tmp_path)
        d = await repo.create_scan("example.com", "deep")
        await repo.complete_scan(d)
        u1 = await repo.create_scan("example.com", "url_scan")
        await repo.complete_scan(u1)
        u2 = await repo.create_scan("example.com", "url_scan")
        d2 = await repo.create_scan("example.com", "deep")
        out = (await repo.get_previous_scan("example.com", u2, "url_scan"),
               await repo.get_previous_scan("example.com", d2, "deep"))
        await db.close()
        return [r["id"] for r in out]
    assert asyncio.run(go()) == [2, 1]


def test_html_soft_404_is_not_code():
    from app.modules.js_analysis_module import looks_like_html
    assert looks_like_html(b"  <!DOCTYPE html><html>") and not looks_like_html(b"!function(){}")


# ---------------- exposure checks (mocked network) ----------------

def test_js_exposure(tmp_path, monkeypatch):
    from app.modules import js_exposure

    def handler(request):
        url = str(request.url)
        if "registry.npmjs.org" in url:
            return httpx.Response(404 if "corp-secret" in url else 200, json={})
        if "dead-bucket" in url:
            return httpx.Response(404, text="<Error><Code>NoSuchBucket</Code></Error>")
        if "s3.amazonaws.com" in url:
            return httpx.Response(403, text="<Error><Code>AccessDenied</Code></Error>")
        if "rdap.org/domain/gone-cdn.net" in url:
            return httpx.Response(404)
        if "rdap.org" in url:
            return httpx.Response(200, json={"events": [{"eventAction": "expiration", "eventDate": "2099-01-01T00:00:00Z"}]})
        return httpx.Response(500)

    real = httpx.AsyncClient
    monkeypatch.setattr(js_exposure.httpx, "AsyncClient", lambda **kw: real(transport=httpx.MockTransport(handler), **kw))

    async def go():
        db, repo = await _db(tmp_path)
        sid = await repo.create_scan("example.com", "deep")
        await repo.add_intel(sid, [
            ("npm_packages", "corp-secret", "https://app.example.com/a.js"), ("npm_packages", "react", "x"),
            ("cloud_assets", "s3://dead-bucket", "x"), ("cloud_assets", "s3://live-bucket", "x"),
            ("domains", "cdn.gone-cdn.net", "x"), ("domains", "fonts.googleapis.com", "x"),
            ("domains", "api.example.com", "x"), ("internal", "http://10.0.0.5/", "x")])
        result = await js_exposure.JsExposureModule().run(_ctx(tmp_path, repo, sid))
        titles = sorted(f["title"] for f in await repo.get_findings(sid))
        await db.close()
        return result, titles
    result, titles = asyncio.run(go())
    assert result == {"npm_unclaimed": 1, "bucket_issues": 1, "domain_issues": 1, "internal_refs": 1}
    assert titles == ["Internal addresses referenced in JS (1)",
                      "S3 bucket referenced in JS does not exist (takeover): dead-bucket",
                      "Unregistered domain referenced in JS: gone-cdn.net",
                      "npm package not on the public registry: corp-secret"]


def test_retry_only_transient(monkeypatch):
    from app.modules import common
    calls = []

    def handler(request):
        calls.append(1)
        return httpx.Response(503 if len(calls) < 2 else 404)

    async def no_sleep(_):
        pass
    monkeypatch.setattr(common.asyncio, "sleep", no_sleep)

    async def go():
        async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as c:
            return await common.get_with_retry(c, "https://registry.npmjs.org/x")
    assert asyncio.run(go()).status_code == 404 and len(calls) == 2  # 503 retried, 404 returned at once


# ---------------- trackers ----------------

def test_linear_issue_and_missing_token(tmp_path, monkeypatch):
    from app.services import trackers
    sent = []

    def handler(request):
        sent.append(json.loads(request.content))
        return httpx.Response(200, json={"data": {"issueCreate": {"success": True, "issue": {"identifier": "SEC-1"}}}})

    real = httpx.AsyncClient
    monkeypatch.setattr(trackers.httpx, "AsyncClient", lambda **kw: real(transport=httpx.MockTransport(handler), **kw))
    monkeypatch.setenv("LIN_TOKEN", "lin_api_x")
    monkeypatch.delenv("JIRA_TOKEN", raising=False)
    prog = Program(target="example.com", in_scope=["example.com"], linear={"team_id": "t1", "token_env": "LIN_TOKEN"},
                   jira={"url": "https://x.atlassian.net", "email": "a@b.c", "project": "SEC", "token_env": "JIRA_TOKEN"})

    async def go():
        db, repo = await _db(tmp_path)
        sid = await repo.create_scan("example.com", "deep")
        await repo.add_finding(sid, "High", 80, "S3 takeover", "s3://x")
        await repo.add_finding(sid, "Low", 30, "noise", "y")
        bus = EventBus()
        filed = await trackers.file_issues(repo, sid, prog, bus)
        await db.close()
        return filed, bus.events
    filed, events = asyncio.run(go())
    assert filed == 1 and len(sent) == 1 and sent[0]["variables"]["input"]["teamId"] == "t1"
    assert {"event": "notify_failed", "payload": {"tracker": "jira", "error": "JIRA_TOKEN is not set"}} in [
        {"event": e["event"], "payload": e["payload"]} for e in events]


# ---------------- HTTP API ----------------

@pytest.fixture(scope="module")
def api(tmp_path_factory):
    tmp = tmp_path_factory.mktemp("parity")
    os.environ["AUTOREC_DB_PATH"] = str(tmp / "api.db")
    os.environ["AUTOREC_OUTPUT_DIR"] = str(tmp / "out")
    import app.main as main
    from app.api import scans
    main = importlib.reload(main)
    launched = []

    async def fake_run_scan(**kw):  # no tools, no network
        launched.append(kw)
    original = scans.run_scan
    scans.run_scan = fake_run_scan
    with TestClient(main.app, base_url="http://127.0.0.1") as client:
        yield client, launched
    scans.run_scan = original


def test_api_scan_modes(api):
    client, launched = api
    r = client.post("/api/scans", headers=HDR, json={"mode": "code", "code": [{"name": "a.js", "content": "x=1"}]})
    assert r.status_code == 201 and launched[-1]["profile"] == "code_scan"

    r = client.post("/api/scans", headers=HDR, json={
        "mode": "url", "urls": "https://app.example.com/\nhttps://cdn.example.com/a.js\nhttps://x.other.org/",
        "options": {"headers": {"Authorization": "Bearer secret-token"}, "depth": 2}})
    assert r.status_code == 201 and len(r.json()["scans"]) == 2  # one scan per program
    scan = client.get(f"/api/scans/{r.json()['scans'][0]}").json()
    assert scan["profile"] == "url_scan" and scan["options"]["headers"] == {"Authorization": "••••"}
    assert "secret-token" not in client.get("/api/scans").text

    for body in ({"mode": "url", "urls": "ftp://x"}, {"mode": "domain", "target": "example.com", "profile": "url_scan"},
                 {"mode": "bulk", "lines": ""}, {"mode": "nope"}, {"target": "example.com", "options": {"depth": 99}}):
        assert client.post("/api/scans", headers=HDR, json=body).status_code == 422, body


def test_api_bulk_queues_past_the_cap(api):
    client, _ = api
    lines = "\n".join(f"t{i}.example.com" for i in range(6))
    r = client.post("/api/scans", headers=HDR, json={"mode": "bulk", "lines": lines, "profile": "quick"})
    assert r.status_code == 201 and len(r.json()["scans"]) == 6 and r.json()["queued"]  # cap is 3


def test_api_intel_search_export_rules(api):
    client, _ = api
    sid = client.post("/api/scans", headers=HDR, json={"mode": "code", "code": [{"content": "x"}]}).json()["scan_id"]
    repo = Repository(client.app.state.db)
    asyncio.run(repo.add_intel(sid, [("endpoints", "/api/admin/export", "https://a.example.com/m.js"),
                                     ("emails", "=cmd|' /C calc'!A0", "f")]))
    assert client.get(f"/api/scans/{sid}/intel").json()["endpoints"] == 1
    assert client.get(f"/api/scans/{sid}/intel/endpoints?q=admin").json()["total"] == 1
    assert client.get(f"/api/scans/{sid}/intel/nope").status_code == 404
    hits = client.get("/api/search?q=admin/export").json()
    assert hits[0]["source_url"] == "https://a.example.com/m.js"
    csv_text = client.get(f"/api/scans/{sid}/export?kind=intel&category=emails").text
    assert "'=cmd" in csv_text  # formula injection neutralised

    assert client.post("/api/rules", headers=HDR, json={"name": "bad", "pattern": "(a+)+"}).status_code == 422
    assert client.post("/api/rules", headers=HDR, json={"name": "empty", "pattern": "x*?"}).status_code == 422
    rid = client.post("/api/rules", headers=HDR, json={"name": "Acme", "pattern": "acme_[0-9]{4}",
                                                         "severity": "high"}).json()["id"]
    assert client.post("/api/rules/test", headers=HDR,
                       json={"pattern": "acme_[0-9]{4}", "sample": "a acme_1234 b"}).json()["matches"] == ["acme_1234"]
    assert client.post(f"/api/rules/{rid}", headers=HDR, json={"enabled": False}).json()["enabled"] == 0
    assert client.delete(f"/api/rules/{rid}", headers=HDR).status_code == 200
    assert client.delete(f"/api/rules/{rid}", headers=HDR).status_code == 404


def test_api_rescan_and_monitor(api):
    client, _ = api
    sid = client.post("/api/scans", headers=HDR, json={"mode": "code", "code": [{"name": "m.js", "content": "y"}]}).json()["scan_id"]
    new = client.post(f"/api/scans/{sid}/rescan", headers=HDR).json()["scan_id"]
    repo = Repository(client.app.state.db)
    assert [r["name"] for r in asyncio.run(repo.get_inputs(new, "code"))] == ["m.js"]  # same inputs
    r = client.post(f"/api/scans/{sid}/monitor", headers=HDR, json={"hours": 24}).json()
    assert r["monitor_hours"] == 24 and r["scan_id"] >= new  # follows the newest scan of the chain
    assert any(m["id"] == r["scan_id"] for m in client.get("/api/monitors").json())
    client.post(f"/api/scans/{sid}/monitor", headers=HDR, json={"hours": 0})
    assert not any(m["id"] == r["scan_id"] for m in client.get("/api/monitors").json())


def test_unexpected_errors_are_generic(api, monkeypatch):
    client, _ = api

    async def boom(self, *a, **k):
        raise RuntimeError("secret internal path /root/x")
    monkeypatch.setattr(Repository, "list_rules", boom)
    # no `with`: entering would rerun the app lifespan and close the shared database on exit
    r = TestClient(client.app, base_url="http://127.0.0.1", raise_server_exceptions=False).get("/api/rules")
    assert r.status_code == 500 and "secret internal path" not in r.text


# ---------------- monitoring / queue (scheduler) ----------------

def test_monitor_requeues_and_queue_starts(tmp_path, monkeypatch):
    from datetime import datetime, timedelta, timezone

    from app.services import scheduler
    started = []

    async def fake_run_scan(**kw):
        started.append(kw["scan_id"])
    monkeypatch.setattr(scheduler, "run_scan", fake_run_scan)

    async def go():
        db, repo = await _db(tmp_path)
        sid = await repo.create_scan("example.com", "url_scan")
        await repo.add_inputs(sid, "url", [("", "https://example.com/")])
        await repo.set_monitor(sid, 6)
        await repo.complete_scan(sid)
        later = datetime.now(timezone.utc) + timedelta(hours=7)
        queued = await scheduler.queue_monitored(repo, now=later)
        again = await scheduler.queue_monitored(repo, now=later)  # the copy is queued: not twice
        ids = await scheduler.start_queued(repo)
        await asyncio.sleep(0)
        status = (await repo.get_scan(queued[0]))["status"]
        await db.close()
        return queued, again, ids, status
    queued, again, ids, status = asyncio.run(go())
    assert len(queued) == 1 and again == [] and ids == queued and status == "running"
    assert started == queued


# ---------------- review fixes ----------------

def test_bulk_with_a_bad_url_group_creates_nothing(api):
    client, _ = api
    before = len(client.get("/api/scans?limit=500").json())
    r = client.post("/api/scans", headers=HDR, json={"mode": "bulk", "lines": "ok1.example.com\nhttp://localhost/x"})
    assert r.status_code == 422
    assert len(client.get("/api/scans?limit=500").json()) == before  # no orphaned "running" rows


def test_redirect_out_of_scope_is_not_followed(tmp_path):
    from app.modules.scan_inputs import fetch_in_scope
    seen = []

    def handler(request):
        seen.append(str(request.url))
        if request.url.path == "/start":
            return httpx.Response(302, headers={"location": "http://169.254.169.254/latest/meta-data/"})
        if request.url.path == "/hop":
            return httpx.Response(302, headers={"location": "/final"})
        return httpx.Response(200, text="ok")

    async def go():
        db, repo = await _db(tmp_path)
        ctx = _ctx(tmp_path, repo, await repo.create_scan("example.com", "url_scan"))
        async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as c:
            blocked = await fetch_in_scope(c, ctx, "https://example.com/start", 1000)
            followed = await fetch_in_scope(c, ctx, "https://example.com/hop", 1000)
        await db.close()
        return blocked, followed
    blocked, followed = asyncio.run(go())
    assert blocked[1] is None and not any("169.254" in u for u in seen)
    assert followed[0] == "https://example.com/final" and followed[1].status_code == 200


def test_slow_custom_rule_is_killed(tmp_path):
    from app.modules.js_analysis_module import JavascriptAnalysisModule

    async def go():
        db, repo = await _db(tmp_path)
        ctx = _ctx(tmp_path, repo, await repo.create_scan("example.com", "deep"))
        f = tmp_path / "evil.js"
        f.write_text("a" * 60 + "b")
        rules = [("slow", re.compile(r"(?:a|aa)+$"), "High"), ("fast", re.compile(r"b"), "Low")]
        mod = JavascriptAnalysisModule()
        import app.modules.js_analysis_module as m
        original = m.ToolRunner.run

        async def short(argv, **kw):
            return await original(argv, **{**kw, "timeout": 2})
        m.ToolRunner.run = short
        try:
            rows = await mod._custom_rules(ctx, [f], {}, rules)
        finally:
            m.ToolRunner.run = original
        await db.close()
        return rows, ctx.degraded
    import time
    start = time.monotonic()
    rows, degraded = asyncio.run(go())
    assert time.monotonic() - start < 10
    assert "javascript" in degraded  # reported, not hung


def test_monitor_follows_its_own_url_scan(tmp_path):
    async def go():
        db, repo = await _db(tmp_path)
        a = await repo.create_scan("example.com", "url_scan")
        b = await repo.create_scan("example.com", "url_scan")  # different URLs, same domain
        a2 = await repo.copy_scan(a)
        newest_a = await repo.latest_in_chain(await repo.get_scan(a))
        newest_b = await repo.latest_in_chain(await repo.get_scan(b))
        await db.close()
        return a2, newest_a["id"], newest_b["id"], b
    a2, na, nb, b = asyncio.run(go())
    assert na == a2 and nb == b


# ---------------- module time limits ----------------

def test_profile_and_program_timeouts():
    from app.modules.nuclei_module import NucleiModule
    from app.registry import apply_timeouts, load_modules

    deep = {m.name: m for m in load_modules("deep")}
    assert deep["nuclei"].timeout == 3600 and NucleiModule.timeout == 600  # class default untouched
    apply_timeouts(list(deep.values()), {"nuclei": 7200}, "program file")
    assert deep["nuclei"].timeout == 7200
    apply_timeouts(list(deep.values()), {"cve_watch": 900}, "program file")  # known, not in profile: ignored
    for bad in ({"nucleii": 100}, {"nuclei": 5}, {"nuclei": "1h"}, {"nuclei": True}, ["nuclei"]):
        with pytest.raises(ValueError):
            apply_timeouts(list(deep.values()), bad, "program file")


def test_program_file_timeouts_reach_the_scan(tmp_path, monkeypatch):
    from app.core import program as program_mod
    (tmp_path / "example.com.yaml").write_text("timeouts:\n  nuclei: 5400\n")
    prog = program_mod.load_program("example.com", tmp_path)
    assert prog.timeouts == {"nuclei": 5400}


def test_resume_reruns_degraded_modules(tmp_path):
    runs = []

    class Partial(ReconModule):
        name = "nuclei"

        async def run(self, context):
            runs.append(self.name)
            if runs.count("nuclei") == 1:  # first run only; modules run concurrently
                await context.degrade(self.name, "nuclei timed out after 600s; results are partial")
            return {}

    class Ok(ReconModule):
        name = "httpx"

        async def run(self, context):
            runs.append(self.name)
            return {}

    def ctx():
        c = type("C", (), {"workspace": tmp_path, "eventbus": EventBus(), "degraded": {}})()

        async def degrade(module, reason):
            c.degraded.setdefault(module, reason)
        c.degrade = degrade
        return c
    asyncio.run(Engine([Ok(), Partial()]).run(ctx()))
    asyncio.run(Engine([Ok(), Partial()]).run(ctx()))  # resume: same workspace
    assert runs.count("nuclei") == 2 and runs.count("httpx") == 1
