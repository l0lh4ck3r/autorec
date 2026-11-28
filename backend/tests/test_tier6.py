"""Tier 6: favicon hashes, JS endpoint monitoring, CVE-watch, API discovery,
report drafts and scope sync."""
import asyncio
import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from types import SimpleNamespace

import pytest
import yaml

from app.core.context import ScanContext
from app.core.eventbus import EventBus
from app.core.program import Program, load_program
from app.core.toolrunner import ToolResult
from app.db.database import Database
from app.db.repository import Repository

P = Program(target="example.com", in_scope=["example.com", "*.example.com", "127.0.0.1"])


async def _db(tmp_path):
    db = await Database(str(tmp_path / "t.db")).connect()
    return db, Repository(db)


def _ctx(tmp_path, repo, sid, **program):
    prog = Program(target="example.com", in_scope=["example.com", "*.example.com", "127.0.0.1"], **program)
    return ScanContext(target="example.com", profile="deep", workspace=tmp_path, repository=repo,
                       eventbus=EventBus(), scan_id=sid, program=prog)


# ---------------- favicon hashes (httpx JSON) ----------------

def test_httpx_json_and_favicon_groups(tmp_path, monkeypatch):
    from app.api.scans import get_favicons
    from app.modules import common, httpx_module
    out = "\n".join(json.dumps(r) for r in [
        {"url": "https://a.example.com", "status_code": 200, "title": "Login", "tech": ["nginx"], "favicon": "-123"},
        {"url": "https://b.example.com", "status_code": 403, "title": "", "tech": [], "favicon": "-123"},
        {"url": "https://c.example.com", "status_code": 200, "title": "Docs", "tech": ["React"]}]) + "\nnot json"
    calls = []

    async def fake_run(argv, **kw):
        calls.append(argv)
        return ToolResult(cmd=argv, returncode=0, stdout=out, stderr="", stdout_lines=out.splitlines())
    monkeypatch.setattr(common.ToolRunner, "run", fake_run)
    (tmp_path / "dns").mkdir()
    (tmp_path / "dns" / "resolved.txt").write_text("a.example.com")

    async def go():
        db, repo = await _db(tmp_path)
        sid = await repo.create_scan("example.com", "deep")
        res = await httpx_module.HttpxModule().run(_ctx(tmp_path, repo, sid))
        req = SimpleNamespace(app=SimpleNamespace(state=SimpleNamespace(db=db)))
        groups = await get_favicons(req, sid)
        tech = [(r["host"], r["technology"]) for r in await repo.get_technologies(sid)]
        await db.close()
        return res, groups, tech
    res, groups, tech = asyncio.run(go())
    assert "-json" in calls[0] and "-favicon" in calls[0]
    assert res == {"alive": 3}
    assert groups == [{"favicon": "-123", "hosts": 2, "urls": ["https://a.example.com", "https://b.example.com"],
                       "shodan": "http.favicon.hash:-123"}]
    assert ("https://a.example.com", "nginx") in tech
    assert (tmp_path / "http" / "alive_urls.txt").read_text().splitlines()[0] == "https://a.example.com"


# ---------------- JS endpoint monitoring ----------------

def _js_scan(tmp_path, repo, files):
    """files: {url: (content, [endpoints])} -> run _track_changes for a new scan."""
    from app.modules.js_analysis_module import JavascriptAnalysisModule

    async def go():
        sid = await repo.create_scan("example.com", "deep")
        d = tmp_path / f"js{sid}"
        d.mkdir()
        file_to_url, endpoints = {}, []
        for i, (url, (content, eps)) in enumerate(files.items()):
            (d / f"file_{i}.js").write_text(content)
            file_to_url[f"file_{i}.js"] = url
            endpoints += [{"file": str(d / f"file_{i}.js"), "endpoint": e} for e in eps]
        changed = await JavascriptAnalysisModule()._track_changes(_ctx(tmp_path, repo, sid), d, file_to_url, endpoints)
        await repo.complete_scan(sid)
        return sid, changed
    return go()


def test_js_new_endpoints_per_host(tmp_path):
    async def go():
        db, repo = await _db(tmp_path)
        _, first = await _js_scan(tmp_path, repo, {"https://app.example.com/main.aaa.js": ("v1", ["/api/a", "/api/b"])})
        # next deploy: new bundle name, one new endpoint; plus a host with no baseline
        sid, second = await _js_scan(tmp_path, repo, {
            "https://app.example.com/main.bbb.js": ("v2", ["/api/a", "/api/b", "/api/admin/export"]),
            "https://new.example.com/x.js": ("n", ["/api/z"])})
        findings = [dict(f) for f in await repo.get_findings(sid)]
        await db.close()
        return first, second, findings
    first, second, findings = asyncio.run(go())
    assert first == 0 and second == 1
    [f] = findings
    assert f["title"] == "New JS endpoints on app.example.com (1)" and f["score"] == 70
    assert f["evidence"] == "https://app.example.com · /api/admin/export" and f["source"] == "js_monitor"


def test_alerts_skip_findings_from_any_earlier_scan(tmp_path):
    from app.services import notifier

    async def go():
        db, repo = await _db(tmp_path)
        for i in range(3):
            sid = await repo.create_scan("example.com", "deep")
            if i != 1:  # present in scan 1 and 3, missing from scan 2
                await repo.add_finding(sid, "High", 80, "Spring Boot Actuator Exposed", "https://a.example.com/actuator")
            await repo.complete_scan(sid)
        text = await notifier.build_alert(repo, await repo.get_scan(3), await repo.get_scan(2))
        await db.close()
        return text
    assert asyncio.run(go()) is None  # scan 1 already reported it


# ---------------- CVE-watch ----------------

def test_cve_watch_runs_new_templates_on_last_full_scan(tmp_path, monkeypatch):
    from app.modules import nuclei_module
    calls = []

    async def fake_run(argv, **kw):
        calls.append(argv)
        return ToolResult(cmd=argv, returncode=0, stdout="", stderr="")
    monkeypatch.setattr(nuclei_module.ToolRunner, "run", fake_run)

    async def go():
        db, repo = await _db(tmp_path)
        full = await repo.create_scan("example.com", "deep")
        await repo.add_asset(full, "http_service", "https://a.example.com")
        await repo.add_asset(full, "resolved_host", "a.example.com")
        await repo.complete_scan(full)
        watch = await repo.create_scan("example.com", "cve_watch")
        out = await nuclei_module.CveWatchModule().run(_ctx(tmp_path, repo, watch, rate_limit=5))
        prev = await repo.get_previous_scan("example.com", watch + 1)
        await db.close()
        return out, prev["id"], full
    out, prev_id, full = asyncio.run(go())
    argv = calls[0]
    assert "-nt" in argv and "-as" not in argv and argv[argv.index("-rl") + 1] == "5"
    assert (tmp_path / "http" / "alive_urls.txt").read_text() == "https://a.example.com"
    assert prev_id == full  # CVE-watch scans never count as "the previous scan"


def test_cve_watch_without_full_scan_is_degraded(tmp_path):
    from app.modules.nuclei_module import CveWatchModule

    async def go():
        db, repo = await _db(tmp_path)
        sid = await repo.create_scan("example.com", "cve_watch")
        ctx = _ctx(tmp_path, repo, sid)
        out = await CveWatchModule().run(ctx)
        await db.close()
        return out, ctx.degraded
    out, degraded = asyncio.run(go())
    assert out["skipped"] and "run one first" in degraded["cve_watch"]


def test_scheduler_cve_watch(tmp_path, monkeypatch):
    from app.services import scheduler
    progs = tmp_path / "programs"
    progs.mkdir()
    (progs / "a.com.yaml").write_text("cve_watch_hours: 24\nrescan_hours: 168")
    (progs / "b.com.yaml").write_text("cve_watch_hours: 24")
    started = []

    async def fake_run_scan(**kw):
        started.append((kw["target"], kw["profile"]))
    monkeypatch.setattr(scheduler, "run_scan", fake_run_scan)

    async def go():
        db, repo = await _db(tmp_path)
        a = await repo.create_scan("a.com", "quick")
        await repo.complete_scan(a)  # fresh full scan: a.com rescan not due
        await repo.create_scan("b.com", "quick")  # b.com full scan running: no CVE-watch
        await scheduler.run_due(repo, progs)
        await repo.complete_scan(await repo.get_last_scan("a.com", profile="cve_watch") and 3)
        again = await scheduler.due_cve_watch(repo, progs)
        rescans = await scheduler.due_programs(repo, progs)
        await db.close()
        return again, rescans
    again, rescans = asyncio.run(go())
    assert started == [("a.com", "cve_watch")]
    assert [p.target for p in again] == []  # just ran
    assert rescans == []  # a CVE-watch scan doesn't reset or trigger the full rescan clock wrongly


# ---------------- API discovery ----------------

SPEC = {"openapi": "3.0.0", "paths": {"/users": {}, "/admin/export": {}}}


class Api(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def _send(self, code, body):
        self.send_response(code)
        self.end_headers()
        self.wfile.write(body.encode())

    def do_GET(self):
        self._send(200, json.dumps(SPEC)) if self.path == "/v3/api-docs" else self._send(404, "nope")

    def do_POST(self):
        self.rfile.read(int(self.headers.get("Content-Length", 0)))
        if self.path == "/graphql":
            return self._send(200, json.dumps({"data": {"__schema": {"queryType": {"name": "Query"}}}}))
        self._send(404, "nope")


@pytest.fixture(scope="module")
def api_server():
    srv = ThreadingHTTPServer(("127.0.0.1", 0), Api)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    yield f"http://127.0.0.1:{srv.server_port}"
    srv.shutdown()


def test_api_discovery(tmp_path, api_server):
    from app.modules.api_discovery import ApiDiscoveryModule
    (tmp_path / "http").mkdir()
    (tmp_path / "http" / "alive_urls.txt").write_text(api_server)

    async def go():
        db, repo = await _db(tmp_path)
        sid = await repo.create_scan("example.com", "deep")
        out = await ApiDiscoveryModule().run(_ctx(tmp_path, repo, sid))
        urls = {r["url"]: r["source"] for r in await repo.get_urls(sid)}
        findings = {f["title"]: f["evidence"] for f in await repo.get_findings(sid)}
        await db.close()
        return out, urls, findings
    out, urls, findings = asyncio.run(go())
    assert out == {"specs": 1, "graphql": 1, "hosts": 1}
    assert urls[f"{api_server}/admin/export"] == "openapi" and urls[f"{api_server}/graphql"] == "graphql"
    assert findings["Exposed API definition (2 paths)"] == f"{api_server}/v3/api-docs"
    assert findings["GraphQL introspection enabled"] == f"{api_server}/graphql"


@pytest.mark.parametrize("content,paths", [
    (json.dumps(SPEC).encode(), ["/admin/export", "/users"]),
    (b"swagger: '2.0'\nbasePath: /v1\npaths:\n  /pets: {}\n", ["/v1/pets"]),
    (b"<html>not a spec</html>", None), (b'{"openapi": "3.0.0"}', None),
])
def test_parse_spec(content, paths):
    from app.modules.api_discovery import parse_spec
    assert parse_spec(content) == paths


def test_validator_rechecks_graphql(api_server):
    from app.services import validator
    r = asyncio.run(validator.check({"source": "graphql", "evidence": f"{api_server}/graphql", "template": None}, P))
    assert r["verdict"] == "confirmed"


# ---------------- report drafts ----------------

def test_report_only_for_confirmed(tmp_path):
    from fastapi import HTTPException

    from app.api.scans import report

    async def go():
        db, repo = await _db(tmp_path)
        sid = await repo.create_scan("example.com", "deep")
        await repo.add_finding(sid, "High", 80, "CORS misconfiguration", "https://api.example.com/v1 reflects arbitrary Origin",
                               source="cors_checker")
        req = SimpleNamespace(app=SimpleNamespace(state=SimpleNamespace(db=db)))
        with pytest.raises(HTTPException) as err:
            await report(req, 1)
        await repo.set_validation(1, "confirmed", "reflects an arbitrary Origin (credentials=True)")
        draft = await report(req, 1)
        await db.close()
        return err.value.status_code, draft["markdown"]
    code, md = asyncio.run(go())
    assert code == 409
    assert md.startswith("# CORS misconfiguration on api.example.com")
    assert "curl -si -H 'Origin: https://attacker.example' https://api.example.com/v1" in md
    assert "credentials=True" in md and "## Impact" in md


def test_report_uses_rule_remediation_and_kev():
    from app.services.report import draft_report
    md = draft_report({"title": "Exposed Git Repository", "severity": "Critical", "score": 100, "source": "correlation",
                       "evidence": "https://x.example.com/.git/config", "cve": "CVE-2021-1", "kev": 1, "epss": 0.5,
                       "validation_note": "HTTP 200", "template": None})
    assert "Verify that the .git directory is not publicly accessible." in md
    assert "listed in CISA KEV" in md and "EPSS 50.0%" in md


# ---------------- scope sync ----------------

DATA = {
    "hackerone": [{"handle": "acme", "name": "Acme", "targets": {
        "in_scope": [{"asset_identifier": "*.acme.com", "asset_type": "WILDCARD"},
                     {"asset_identifier": "https://api.acme.com/v2", "asset_type": "URL"},
                     {"asset_identifier": "shop.acme-store.io", "asset_type": "URL"},
                     {"asset_identifier": "com.acme.android", "asset_type": "GOOGLE_PLAY_APP_ID"},
                     {"asset_identifier": "10.0.0.0/8", "asset_type": "CIDR"}],
        "out_of_scope": [{"asset_identifier": "blog.acme.com", "asset_type": "URL"}]}}],
    "bugcrowd": [{"name": "Acme", "url": "/engagements/acme", "targets": {
        "in_scope": [{"target": "https://*.acme.com", "type": "website"}], "out_of_scope": []}}],
    "intigriti": [{"handle": "acme", "name": "Acme", "targets": {
        "in_scope": [{"endpoint": "*.acme.com", "type": "url"}], "out_of_scope": [{"endpoint": "https://blog.acme.com/"}]}}],
    "yeswehack": [{"id": "acme", "name": "Acme", "targets": {
        "in_scope": [{"target": "https://app.acme.com/", "type": "web-application"},
                     {"target": "Any resource on the cloud, except yours", "type": "other"}], "out_of_scope": []}}],
}


@pytest.mark.parametrize("platform", list(DATA))
def test_scope_plan_each_platform(platform):
    from app.services import scope_sync
    plan = scope_sync.plan(scope_sync.find_program(DATA[platform], platform, "acme"), platform)
    root = "app.acme.com" if platform == "yeswehack" else "acme.com"
    assert root in plan and all(p.endswith(root) for p in plan[root]["in_scope"])


def test_scope_sync_writes_and_reports(tmp_path):
    from app.services import scope_sync
    (tmp_path / "acme.com.yaml").write_text("rate_limit: 5\nin_scope: [acme.com]\n")
    r1 = scope_sync.sync(DATA["hackerone"], "hackerone", "acme", tmp_path, rescan_hours=24)
    assert r1["new"] == ["shop.acme-store.io"]  # app id and CIDR skipped
    assert r1["changed"]["acme.com"]["added"] == ["*.acme.com", "api.acme.com"]
    acme = yaml.safe_load((tmp_path / "acme.com.yaml").read_text())
    assert acme["rate_limit"] == 5 and acme["synced_from"] == "hackerone/acme"   # kept other settings
    assert acme["in_scope"] == ["*.acme.com", "acme.com", "api.acme.com"] and acme["out_of_scope"] == ["blog.acme.com"]
    new = yaml.safe_load((tmp_path / f"{r1['new'][0]}.yaml").read_text())
    assert new["rescan_hours"] == 24
    prog = load_program("acme.com", tmp_path)
    assert prog.allows("x.acme.com") and not prog.allows("blog.acme.com")
    # second run: nothing changed; then the store domain leaves scope
    assert scope_sync.sync(DATA["hackerone"], "hackerone", "acme", tmp_path) == {"new": [], "changed": {}, "removed": []}
    smaller = json.loads(json.dumps(DATA["hackerone"]))
    smaller[0]["targets"]["in_scope"] = smaller[0]["targets"]["in_scope"][:2]
    assert scope_sync.sync(smaller, "hackerone", "acme", tmp_path)["removed"] == [r1["new"][0]]


@pytest.mark.parametrize("asset,pattern", [
    ("*.acme.com", "*.acme.com"), ("https://*.acme.com/path", "*.acme.com"), ("api.acme.com:8443", "api.acme.com"),
    ("com.acme.android", "com.acme.android"), ("10.0.0.0/8", None), ("Any resource, except", None), ("", None),
])
def test_host_pattern(asset, pattern):
    from app.services.scope_sync import host_pattern
    assert host_pattern(asset) == pattern


def test_unknown_program():
    from app.services import scope_sync
    with pytest.raises(ValueError, match="no hackerone program"):
        scope_sync.find_program(DATA["hackerone"], "hackerone", "nope")
