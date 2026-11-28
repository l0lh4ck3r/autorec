"""Regression tests for the Critical/High review findings (C1, H1-H7)."""
import asyncio
import importlib
import json
import os
import subprocess

import pytest
from fastapi.testclient import TestClient
from starlette.testclient import WebSocketDenialResponse
from starlette.websockets import WebSocketDisconnect

from app.core.context import ScanContext
from app.core.eventbus import EventBus
from app.core.program import Program, load_program
from app.core.toolrunner import ToolNotFound, ToolResult, ToolRunner
from app.db.database import Database
from app.db.repository import Repository

GOOD = "http://127.0.0.1:8081"
EVIL = "https://evil.example"
HDR = {"X-AutoRec-Client": "test"}


# ---------------- C1 / H1: the HTTP surface ----------------

@pytest.fixture(scope="module")
def api(tmp_path_factory):
    tmp = tmp_path_factory.mktemp("api")
    os.environ["AUTOREC_DB_PATH"] = str(tmp / "api.db")
    os.environ["AUTOREC_OUTPUT_DIR"] = str(tmp / "out")
    import app.main as main
    main = importlib.reload(main)  # pick up the env above
    with TestClient(main.app, base_url="http://127.0.0.1") as client:
        yield client, tmp / "out"


def test_cross_site_post_is_refused(api):
    client, _ = api
    body = {"target": "example.com", "profile": "no-such-profile"}  # 422 = got past the guards
    assert client.post("/api/scans", json=body).status_code == 403                       # no client header
    assert client.post("/api/scans", json=body, headers={**HDR, "Origin": EVIL}).status_code == 403
    assert client.post("/api/scans", json=body, headers=HDR).status_code == 422          # CLI / MCP
    assert client.post("/api/scans", json=body, headers={**HDR, "Origin": GOOD}).status_code == 422


def test_bodyless_post_needs_header(api):
    client, _ = api  # resume/validate have no body, so they skip CORS preflight
    assert client.post("/api/findings/1/validate").status_code == 403
    assert client.post("/api/findings/1/validate", headers=HDR).status_code == 404


def test_cross_site_read_and_cors(api):
    client, _ = api
    assert client.get("/api/scans", headers={"Origin": EVIL}).status_code == 403
    ok = client.get("/api/scans", headers={"Origin": GOOD})
    assert ok.status_code == 200 and ok.headers["access-control-allow-origin"] == GOOD
    pre = {"Origin": EVIL, "Access-Control-Request-Method": "POST", "Access-Control-Request-Headers": "x-autorec-client"}
    assert "access-control-allow-origin" not in client.options("/api/scans", headers=pre).headers


def test_dns_rebinding_host_refused(api):
    client, _ = api
    assert client.get("/api/health", headers={"Host": "attacker.example"}).status_code == 400
    assert client.get("/api/health", headers={"Host": "localhost:8000"}).status_code == 200


WS_URL = "ws://127.0.0.1/ws/scans/1"  # absolute: the test client otherwise sends Host: testserver


def test_websocket_origin(api):
    client, _ = api
    with pytest.raises((WebSocketDisconnect, WebSocketDenialResponse)):  # refused before accept
        with client.websocket_connect(WS_URL, headers={"Origin": EVIL}) as ws:
            ws.receive_text()
    with client.websocket_connect(WS_URL, headers={"Origin": GOOD}):
        pass  # accepted


def test_running_scan_cap(api):
    client, _ = api
    repo = Repository(client.app.state.db)
    ids = [client.portal.call(repo.create_scan, f"t{i}.example.com", "quick") for i in range(3)]
    try:
        r = client.post("/api/scans", json={"target": "example.com", "profile": "quick"}, headers=HDR)
        assert r.status_code == 429
    finally:
        for i in ids:
            client.portal.call(repo.complete_scan, i)


def test_only_screenshots_are_served(api):
    client, out = api
    ws = out / "example.com_20261121_000000_s1"
    for rel, data in [("screenshots/a.png", b"\x89PNG"), ("js/files/file_0.js", b"AKIA..."),
                      ("github/trufflehog.jsonl", b"{}"), ("state.json", b"{}"), ("http/b.png", b"x")]:
        (ws / rel).parent.mkdir(parents=True, exist_ok=True)
        (ws / rel).write_bytes(data)
    assert client.get(f"/screenshots/{ws.name}/screenshots/a.png").content == b"\x89PNG"
    for rel in ["js/files/file_0.js", "github/trufflehog.jsonl", "state.json", "http/b.png",
                "screenshots/../state.json", "../api.db"]:
        assert client.get(f"/screenshots/{ws.name}/{rel}").status_code == 404, rel


# ---------------- H2: github_dorker ----------------

def _ctx(tmp_path, repo=None, sid=1, **program):
    return ScanContext(target="example.com", profile="passive", workspace=tmp_path, repository=repo,
                       eventbus=EventBus(), scan_id=sid,
                       program=Program(target="example.com", in_scope=["example.com", "*.example.com"], **program))


SECRET_LINE = json.dumps({"DetectorName": "AWS", "Verified": False, "Raw": "AKIA" + "T4SQPRXJ7WVN2KMHSECRETPART",
                          "SourceMetadata": {"Data": {"Git": {"repository": "https://github.com/acme/app",
                                                               "file": "config.js"}}}})


def _dorker(tmp_path, monkeypatch, **program):
    from app.modules import github_dorker
    calls = []

    async def fake_run(argv, **kw):
        calls.append(argv)
        return ToolResult(cmd=argv, returncode=0, stdout=SECRET_LINE, stderr="", stdout_lines=[SECRET_LINE])
    monkeypatch.setattr(github_dorker.ToolRunner, "run", fake_run)

    async def go():
        db = await Database(str(tmp_path / "t.db")).connect()
        repo = Repository(db)
        sid = await repo.create_scan("example.com", "passive")
        ctx = _ctx(tmp_path, repo, sid, **program)
        out = await github_dorker.GithubDorkerModule().run(ctx)
        findings = [dict(r) for r in await repo.get_findings(sid)]
        await db.close()
        return calls, out, findings, ctx.eventbus.events
    return asyncio.run(go())


def test_github_dorker_never_guesses_orgs(tmp_path, monkeypatch):
    calls, out, findings, events = _dorker(tmp_path, monkeypatch)
    assert calls == [] and out["skipped"] and findings == []
    assert any("github_orgs" in e["payload"]["message"] for e in events)


def test_github_dorker_no_verification_and_redacted(tmp_path, monkeypatch):
    calls, out, findings, events = _dorker(tmp_path, monkeypatch, github_orgs=["acme"])
    assert "--org=acme" in calls[0] and "--no-verification" in calls[0]
    f = findings[0]
    assert f["title"] == "Possible Secret in GitHub Code, unverified (AWS)" and f["score"] == 50
    assert f["evidence"] == "https://github.com/acme/app/config.js · AKIA…PART"
    assert "SECRET" not in json.dumps(findings) + json.dumps(events)
    assert not (tmp_path / "github").exists()  # raw trufflehog output no longer written


def test_github_dorker_verifies_only_when_opted_in(tmp_path, monkeypatch):
    calls, *_ = _dorker(tmp_path, monkeypatch, github_orgs=["acme", "acme-labs"], verify_secrets=True)
    assert [c[2] for c in calls] == ["--org=acme", "--org=acme-labs"]
    assert all("--results=verified,unknown" in c and "--no-verification" not in c for c in calls)


@pytest.mark.parametrize("bad", ["github_orgs: acme", "github_orgs: ['acme/../x']", "github_orgs: [1]"])
def test_github_orgs_validated(tmp_path, bad):
    (tmp_path / "example.com.yaml").write_text(bad)
    with pytest.raises(ValueError):
        load_program("example.com", tmp_path)


# ---------------- H3: internal addresses ----------------

P = Program(target="example.com", in_scope=["example.com", "*.example.com"])


@pytest.mark.parametrize("value,ok", [
    ("http://169.254.169.254/latest/meta-data/", False), ("http://127.0.0.1:8000/api", False),
    ("http://10.0.0.5/", False), ("http://[::1]:8000/", False), ("http://100.64.1.1/", False),
    ("http://localhost:8000/", False), ("intranet", False),
    ("93.184.216.34", True), ("AS13335", True), ("api.example.com", True),
])
def test_scope_rejects_internal_addresses(value, ok):
    assert P.allows(value) is ok


def test_internal_range_allowed_when_listed():
    p = Program(target="example.com", in_scope=["*.example.com", "10.0.0.0/8"])
    assert p.allows("http://10.1.2.3/") and not p.allows("http://192.168.1.1/")


def _fake_dns(monkeypatch, table):
    async def getaddrinfo(self, host, port, *a, **kw):
        if host not in table:
            raise OSError("NXDOMAIN")
        return [(2, 1, 6, "", (ip, 0)) for ip in table[host]]
    monkeypatch.setattr(asyncio.BaseEventLoop, "getaddrinfo", getaddrinfo)


DNS = {"api.example.com": ["93.184.216.34"], "internal.example.com": ["10.0.0.7"],
       "meta.example.com": ["93.184.216.34", "169.254.169.254"]}


def test_internal_hosts(monkeypatch):
    _fake_dns(monkeypatch, DNS)
    hosts = ["api.example.com", "internal.example.com", "meta.example.com", "gone.example.com", "127.0.0.1"]
    assert asyncio.run(P.internal_hosts(hosts)) == {"internal.example.com", "meta.example.com", "127.0.0.1"}


def test_dnsx_drops_names_resolving_internal(tmp_path, monkeypatch):
    from app.modules import common, dnsx
    _fake_dns(monkeypatch, DNS)
    out = "api.example.com\ninternal.example.com\nmeta.example.com"

    async def fake_run(argv, **kw):
        return ToolResult(cmd=argv, returncode=0, stdout=out, stderr="", stdout_lines=out.splitlines())
    monkeypatch.setattr(common.ToolRunner, "run", fake_run)
    (tmp_path / "subdomains").mkdir()
    (tmp_path / "subdomains" / "subfinder.txt").write_text(out)

    async def go():
        db = await Database(str(tmp_path / "t.db")).connect()
        repo = Repository(db)
        sid = await repo.create_scan("example.com", "quick")
        ctx = _ctx(tmp_path, repo, sid)
        res = await dnsx.DnsxModule().run(ctx)
        assets = [r["asset_value"] for r in await repo.get_assets(sid)]
        await db.close()
        return res, assets, ctx.eventbus.events
    res, assets, events = asyncio.run(go())
    assert (tmp_path / "dns" / "resolved.txt").read_text() == "api.example.com"
    assert assets == ["api.example.com"] and res["internal_dropped"] == 2
    assert any("internal addresses" in e["payload"]["message"] for e in events)


def test_httpx_stays_on_host(tmp_path, monkeypatch):
    from app.modules import common, httpx_module
    calls = []

    async def fake_run(argv, **kw):
        calls.append(argv)
        return ToolResult(cmd=argv, returncode=0, stdout="", stderr="")
    monkeypatch.setattr(common.ToolRunner, "run", fake_run)
    (tmp_path / "dns").mkdir()
    (tmp_path / "dns" / "resolved.txt").write_text("api.example.com")
    asyncio.run(httpx_module.HttpxModule().run(_ctx(tmp_path)))
    assert "-follow-host-redirects" in calls[0] and "-follow-redirects" not in calls[0]


def test_validator_refuses_internal_resolution(monkeypatch):
    from app.services import validator
    _fake_dns(monkeypatch, DNS)
    r = asyncio.run(validator.check({"source": "correlation", "evidence": "https://internal.example.com/.env",
                                     "template": None}, P))
    assert r["verdict"] == "unverifiable" and "internal address" in r["note"]


# ---------------- H4: ToolRunner ----------------

def test_long_line_does_not_crash_or_orphan():
    marker = "sleep 0.31"
    r = asyncio.run(ToolRunner.run(
        ["sh", "-c", f"head -c 20000000 /dev/zero | tr '\\0' x; echo; echo after; {marker}"], timeout=30))
    assert r.stdout_lines[-1] == "after" and "skipped an output line" in r.stderr
    assert r.returncode == 0


def test_error_in_callback_kills_tool():
    async def boom(line):
        raise RuntimeError("callback failed")

    async def go():
        with pytest.raises(RuntimeError):
            await ToolRunner.run(["sh", "-c", "echo hi; exec sleep 31.9"], timeout=60, on_line=boom)
        await asyncio.sleep(0.2)
    asyncio.run(go())
    assert subprocess.run(["pgrep", "-f", "^sleep 31.9$"], capture_output=True).stdout == b""


# ---------------- H5: events and batched inserts ----------------

def test_eventbus_history_optional():
    bus = EventBus(keep_history=False)
    asyncio.run(bus.publish("tool_output", {"line": "x"}))
    assert bus.events == []


def test_add_urls_batch_and_scope(tmp_path):
    async def go():
        db = await Database(str(tmp_path / "t.db")).connect()
        mode = (await (await db.conn.execute("PRAGMA journal_mode")).fetchone())[0]
        repo = Repository(db, scope=P.allows)
        sid = await repo.create_scan("example.com", "quick")
        await repo.add_urls(sid, [f"https://a.example.com/{i}" for i in range(2000)] + ["https://evil.org/"], "gau")
        await repo.add_urls(sid, ["https://a.example.com/0"], "katana")  # duplicate keeps first source
        urls = await repo.get_urls(sid)
        for i in range(30):
            await repo.add_event(sid, "module_start", {"i": i})
        page1 = await repo.get_events(sid, after_id=0, limit=10)
        page2 = await repo.get_events(sid, after_id=page1[-1]["id"], limit=10)
        await db.close()
        return mode, urls, page1, page2
    mode, urls, page1, page2 = asyncio.run(go())
    assert mode == "wal" and len(urls) == 2000
    assert {u["source"] for u in urls} == {"gau"}
    assert len(page1) == 10 and page2[0]["id"] == page1[-1]["id"] + 1


def test_run_scan_does_not_store_tool_output(tmp_path, monkeypatch):
    from app.core.module import ReconModule
    from app.services import scan_service

    class Chatty(ReconModule):
        name, dependencies = "chatty", []

        async def run(self, context):
            for i in range(50):
                await context.eventbus.publish("tool_output", {"module": self.name, "line": f"url {i}"})
            await context.degrade(self.name, "fakebinary not installed")
            return {}

    monkeypatch.setattr(scan_service, "load_modules", lambda profile: [Chatty()])
    monkeypatch.setattr(scan_service, "OUTPUT_DIR", str(tmp_path / "out"))

    async def go():
        db = await Database(str(tmp_path / "t.db")).connect()
        repo = Repository(db)
        sid = await repo.create_scan("example.com", "quick")
        await scan_service.run_scan(scan_id=sid, target="example.com", profile="quick", repository=repo)
        events = [r["event"] for r in await repo.get_events(sid)]
        scan = dict(await repo.get_scan(sid))
        await db.close()
        return events, scan
    events, scan = asyncio.run(go())
    assert "tool_output" not in events and "module_warning" in events
    # H7: a missing tool makes the scan partial, with the reason recorded
    assert scan["status"] == "partial" and "chatty: fakebinary not installed" in scan["error"]


# ---------------- H6: WebSocket broadcast ----------------

class FakeWS:
    def __init__(self, hang=False, on_send=None):
        self.got, self.hang, self.on_send = [], hang, on_send

    async def send_json(self, msg):
        if self.on_send:
            self.on_send()
        if self.hang:
            await asyncio.sleep(3600)
        self.got.append(msg)


def test_broadcast_survives_stuck_and_joining_clients(monkeypatch):
    from app import ws_manager as wm
    monkeypatch.setattr(wm, "SEND_TIMEOUT", 0.1)
    mgr = wm.WSManager()
    late = FakeWS()
    joiner = FakeWS(on_send=lambda: mgr._clients[1].add(late))  # connects mid-broadcast
    stuck, healthy = FakeWS(hang=True), FakeWS()
    for ws in (joiner, stuck, healthy):
        mgr._clients[1].add(ws)

    async def go():
        await asyncio.wait_for(mgr.broadcast(1, {"event": "x"}), 2)
    asyncio.run(go())
    assert joiner.got and healthy.got
    assert stuck not in mgr._clients[1] and late in mgr._clients[1]


def test_eventbus_logs_subscriber_errors(caplog):
    bus = EventBus()

    async def bad(record):
        raise RuntimeError("db down")
    bus.subscribe("*", bad)
    asyncio.run(bus.publish("module_start", {}))
    assert "event subscriber failed" in caplog.text


# ---------------- H7: degraded tools ----------------

def _capture_ctx(tmp_path, monkeypatch, result=None, exc=None):
    from app.modules import common

    async def fake_run(argv, **kw):
        if exc:
            raise exc
        return result
    monkeypatch.setattr(common.ToolRunner, "run", fake_run)
    ctx = _ctx(tmp_path)
    asyncio.run(common.run_and_capture(ctx, "httpx", ["httpx"], tmp_path / "o.txt", 240))
    return ctx.degraded


def test_missing_tool_is_degraded(tmp_path, monkeypatch):
    assert "binary not found" in _capture_ctx(tmp_path, monkeypatch, exc=ToolNotFound("binary not found: httpx"))["httpx"]


def test_timeout_is_degraded(tmp_path, monkeypatch):
    r = ToolResult(cmd=["httpx"], returncode=-9, stdout="a", stderr="", timed_out=True, stdout_lines=["a"])
    assert "timed out after 240s" in _capture_ctx(tmp_path, monkeypatch, result=r)["httpx"]


def test_failed_exit_without_output_is_degraded(tmp_path, monkeypatch):
    r = ToolResult(cmd=["httpx"], returncode=2, stdout="", stderr="")
    assert "exited with code 2" in _capture_ctx(tmp_path, monkeypatch, result=r)["httpx"]


def test_clean_run_not_degraded(tmp_path, monkeypatch):
    r = ToolResult(cmd=["httpx"], returncode=0, stdout="", stderr="")
    assert _capture_ctx(tmp_path, monkeypatch, result=r) == {}


def test_scan_status_partial_when_degraded():
    from app.services.scan_service import scan_status
    assert scan_status({"failed": []}, {"dnsx": "not installed"}) == "partial"
    assert scan_status({"failed": []}, {}) == "completed"
