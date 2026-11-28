"""Regression tests for the second review's top-10 fixes (code-level items)."""
import asyncio
import os
from pathlib import Path

import httpx
import pytest

from app.core.context import ScanContext
from app.core.eventbus import EventBus
from app.core.program import Program
from app.core.toolrunner import ToolResult, ToolRunner
from app.db.database import Database
from app.db.repository import Repository

P = Program(target="example.com", in_scope=["example.com", "*.example.com"])


def _fake_dns(monkeypatch, table, slow=()):
    async def getaddrinfo(self, host, port, *a, **kw):
        if host in slow:
            await asyncio.sleep(3600)
        if host not in table:
            raise OSError("NXDOMAIN")
        return [(2, 1, 6, "", (ip, 0)) for ip in table[host]]
    monkeypatch.setattr(asyncio.BaseEventLoop, "getaddrinfo", getaddrinfo)


async def _db(tmp_path):
    db = await Database(str(tmp_path / "t.db")).connect()
    return db, Repository(db)


# ---------------- 1. takeover skips names that resolve internally ----------------

def test_takeover_skips_internal_names(tmp_path, monkeypatch):
    from app.modules import subdomain_takeover
    _fake_dns(monkeypatch, {"old.example.com": ["93.184.216.34"], "intra.example.com": ["10.0.0.9"]})

    async def fake_run(argv, **kw):
        return ToolResult(cmd=argv, returncode=0, stdout="", stderr="")
    monkeypatch.setattr(subdomain_takeover.ToolRunner, "run", fake_run)
    (tmp_path / "subdomains").mkdir()
    (tmp_path / "subdomains" / "merged.txt").write_text("old.example.com\nintra.example.com")
    ctx = ScanContext(target="example.com", profile="deep", workspace=tmp_path, repository=None,
                      eventbus=EventBus(), scan_id=1, program=P)
    out = asyncio.run(subdomain_takeover.SubdomainTakeoverModule().run(ctx))
    assert out["checked"] == 1
    assert (tmp_path / "takeover" / "targets.txt").read_text() == "old.example.com"
    assert (tmp_path / "takeover" / "nuclei_targets.txt").read_text() == "old.example.com"
    assert any("intra.example.com" in e["payload"]["message"] for e in ctx.eventbus.events)


def test_dns_timeout_fails_closed(monkeypatch):
    _fake_dns(monkeypatch, {}, slow={"slow.example.com"})
    real_wait_for = asyncio.wait_for
    monkeypatch.setattr(asyncio, "wait_for", lambda aw, t: real_wait_for(aw, 0.05))
    # timeout = treat as internal; NXDOMAIN = nothing to reach
    assert asyncio.run(P.internal_hosts(["slow.example.com", "gone.example.com"])) == {"slow.example.com"}


# ---------------- 9. scope: URL metacharacters and embedded IPv4 ----------------

@pytest.mark.parametrize("value,ok", [
    ("evil.com#.example.com", False), ("evil.com?x.example.com", False),
    ("evil.com\\.example.com", False), ("evil.com@x.example.com", False),
    ("64:ff9b::7f00:1", False), ("::127.0.0.1", False), ("::ffff:10.0.0.1", False),
    ("2002:7f00:1::", False),                     # 6to4 of 127.0.0.1
    ("64:ff9b::5db8:d822", True),                 # NAT64 of public 93.184.216.34
    ("2606:4700::6810:84e5", True), ("api.example.com", True), ("AS13335", True),
])
def test_scope_metachars_and_embedded_ipv4(value, ok):
    assert P.allows(value) is ok


def test_embedded_internal_allowed_when_listed():
    assert Program(target="example.com", in_scope=["*.example.com", "::ffff:10.0.0.1"]).allows("::ffff:10.0.0.1")


# ---------------- 4. target validation ----------------

@pytest.mark.parametrize("target,ok", [
    ("example.com", True), ("API.Example.COM.", True), ("a-b.co.uk", True), ("xn--80ak6aa92e.com", True),
    ("*", False), ("*.example.com", False), ("-h", False), ("--help", False), ("com", False),
    ("..", False), ("-x.example.com", False), ("a.-x.com", False), ("example.com-", False),
    ("ex ample.com", False), ("a" * 64 + ".com", False),
])
def test_target_validation(target, ok):
    from app.services.scan_service import validate_target
    if ok:
        assert validate_target(target) == target.strip().lower().rstrip(".")
    else:
        with pytest.raises(ValueError):
            validate_target(target)


# ---------------- 9. null byte in screenshot path ----------------

def test_screenshot_null_byte_is_404(tmp_path):
    import importlib

    from fastapi.testclient import TestClient
    os.environ["AUTOREC_DB_PATH"] = str(tmp_path / "n.db")
    os.environ["AUTOREC_OUTPUT_DIR"] = str(tmp_path / "out")
    import app.main as main
    main = importlib.reload(main)
    with TestClient(main.app, base_url="http://127.0.0.1", raise_server_exceptions=False) as c:
        assert c.get("/screenshots/ws1/screenshots/%00.png").status_code == 404


# ---------------- 5. size limits ----------------

def _stream_client(chunks, delay=0.0):
    async def body():
        for c in chunks:
            if delay:
                await asyncio.sleep(delay)
            yield c
    return httpx.AsyncClient(transport=httpx.MockTransport(lambda r: httpx.Response(200, content=body())))


def test_get_capped_stops_reading():
    from app.modules.common import get_capped

    async def go():
        async with _stream_client([b"x" * 1024] * 10_000) as c:  # 10 MB offered
            return await get_capped(c, "https://a.example.com/big.js", 4096)
    r = asyncio.run(go())
    assert r.truncated and len(r.content) == 4096 and r.status_code == 200


def test_get_capped_total_timeout():
    from app.modules.common import get_capped

    async def go():
        async with _stream_client([b"x"] * 100, delay=0.05) as c:  # drip-feed
            await get_capped(c, "https://a.example.com/slow", 10**6, total_timeout=0.3)
    with pytest.raises(asyncio.TimeoutError):
        asyncio.run(go())


def test_toolrunner_capture_cap(monkeypatch):
    from app.core import toolrunner
    monkeypatch.setattr(toolrunner, "CAPTURE_LIMIT", 10_000)
    r = asyncio.run(ToolRunner.run(["sh", "-c", "yes line | head -n 100000; echo done-ok >&2"], timeout=30))
    assert sum(len(l) + 1 for l in r.stdout_lines) <= 10_000
    assert "the rest was discarded" in r.stderr and "done-ok" in r.stderr and r.returncode == 0


# ---------------- 6. atomic cap and resume ----------------

def test_cap_is_atomic_under_concurrency(tmp_path):
    async def go():
        db, repo = await _db(tmp_path)
        ids = await asyncio.gather(*[repo.create_scan_if_capacity(f"t{i}.example.com", "quick", 3)
                                     for i in range(10)])
        running = await repo.count_running()
        await db.close()
        return ids, running
    ids, running = asyncio.run(go())
    assert sum(i is not None for i in ids) == 3 and running == 3


def test_resume_claim_only_once(tmp_path):
    async def go():
        db, repo = await _db(tmp_path)
        sid = await repo.create_scan("example.com", "quick")
        await repo.complete_scan(sid, "partial")
        results = await asyncio.gather(*[repo.claim_for_resume(sid, 3) for _ in range(5)])
        await db.close()
        return results
    assert sorted(asyncio.run(go())) == [False] * 4 + [True]


def test_scheduler_respects_cap(tmp_path, monkeypatch):
    from app.services import scheduler
    progs = tmp_path / "programs"
    progs.mkdir()
    for t in ("a.com", "b.com"):
        (progs / f"{t}.yaml").write_text("rescan_hours: 1")
    started = []

    async def fake_run_scan(**kw):
        started.append(kw["target"])
    monkeypatch.setattr(scheduler, "run_scan", fake_run_scan)
    monkeypatch.setattr(scheduler, "MAX_RUNNING_SCANS", 1)

    async def go():
        db, repo = await _db(tmp_path)
        await repo.create_scan("busy.example.com", "quick")  # already at the cap of 1
        out = await scheduler.run_due(repo, progs)
        await db.close()
        return out
    assert asyncio.run(go()) == [] and started == []


# ---------------- 10. scan lifecycle ----------------

def _run_scan(tmp_path, monkeypatch, module=None, output_dir=None):
    from app.services import scan_service
    if module:
        monkeypatch.setattr(scan_service, "load_modules", lambda profile: [module])
    monkeypatch.setattr(scan_service, "OUTPUT_DIR", str(output_dir or tmp_path / "out"))

    async def go():
        db, repo = await _db(tmp_path)
        sid = await repo.create_scan("example.com", "quick")
        task = asyncio.create_task(scan_service.run_scan(scan_id=sid, target="example.com",
                                                         profile="quick", repository=repo))
        await asyncio.sleep(0.2)
        if not task.done():
            task.cancel()
        try:
            await task
        except asyncio.CancelledError:
            pass
        scan = dict(await repo.get_scan(sid))
        await db.close()
        return scan
    return asyncio.run(go())


def test_unwritable_output_marks_scan_failed(tmp_path, monkeypatch):
    blocker = tmp_path / "file-not-dir"
    blocker.write_text("x")  # OUTPUT_DIR under a regular file: mkdir fails
    scan = _run_scan(tmp_path, monkeypatch, output_dir=blocker / "out")
    assert scan["status"] == "failed" and scan["error"]


def test_cancelled_scan_is_not_left_running(tmp_path, monkeypatch):
    from app.core.module import ReconModule

    class Slow(ReconModule):
        name, dependencies, timeout = "slow", [], None

        async def run(self, context):
            await asyncio.sleep(3600)

    scan = _run_scan(tmp_path, monkeypatch, module=Slow())
    assert scan["status"] == "failed" and "cancelled" in scan["error"]


# ---------------- 8. .env kept out of Docker images ----------------

def test_dockerignore_excludes_env():
    root = Path(__file__).resolve().parents[2]
    if not (root / "backend" / ".dockerignore").exists():
        pytest.skip("repository files aren't present (running inside the image)")
    for f in ("backend/.dockerignore", "frontend/.dockerignore"):
        assert ".env*" in (root / f).read_text().split()


# ---------------- httpx parsing against the real binary ----------------

def test_httpx_module_parses_real_output(tmp_path, monkeypatch):
    """Runs the module's own command line against a local page with the real
    ProjectDiscovery httpx, so colour codes or a wrong `httpx` on PATH show up."""
    import shutil
    import socket
    import subprocess
    import sys
    exe = shutil.which("httpx")
    if not exe or open(exe, "rb").read(2) == b"#!":
        pytest.skip("ProjectDiscovery httpx not on PATH")
    from app.modules import httpx_module
    (tmp_path / "site").mkdir()
    (tmp_path / "site" / "index.html").write_text("<title>autorec-test</title>")
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        port = s.getsockname()[1]
    server = subprocess.Popen([sys.executable, "-m", "http.server", str(port), "--bind", "127.0.0.1"],
                              cwd=tmp_path / "site", stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    try:
        import time
        time.sleep(0.5)
        (tmp_path / "dns").mkdir()
        (tmp_path / "dns" / "resolved.txt").write_text(f"127.0.0.1:{port}")
        prog = Program(target="example.com", in_scope=["*.example.com", "127.0.0.1"])

        async def go():
            db, repo = await _db(tmp_path)
            sid = await repo.create_scan("example.com", "quick")
            ctx = ScanContext(target="example.com", profile="quick", workspace=tmp_path,
                              repository=Repository(db, scope=prog.allows), eventbus=EventBus(),
                              scan_id=sid, program=prog)
            out = await httpx_module.HttpxModule().run(ctx)
            urls = [dict(r) for r in await repo.get_urls(sid)]
            await db.close()
            return out, urls
        out, urls = asyncio.run(go())
    finally:
        server.terminate()
    assert out["alive"] == 1
    assert urls[0]["url"] == f"http://127.0.0.1:{port}" and urls[0]["status_code"] == 200
    assert "\x1b" not in (tmp_path / "http" / "alive.txt").read_text()
