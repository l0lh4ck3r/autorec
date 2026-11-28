"""Data sources that used to fail silently: Wayback (429 -> visible failure,
not 0 URLs), gau (no Wayback, subdomains, filtered warnings) and ASN lookups
(RIPEstat instead of the dead BGPView API)."""
import asyncio

import httpx
import pytest

from app.core.context import ScanContext
from app.core.eventbus import EventBus
from app.core.program import Program
from app.core.toolrunner import ToolResult
from app.db.database import Database
from app.db.repository import Repository
from app.modules import asn_discovery, common, gau_module, waybackurls_module as wb


def _client(handler):
    return httpx.AsyncClient(transport=httpx.MockTransport(handler))


def _fetch(handler, **kw):
    sleeps = []

    async def fake_sleep(s):
        sleeps.append(s)

    async def go():
        async with _client(handler) as c:
            return await wb.fetch_archive_urls(c, "example.com", sleep=fake_sleep, **kw)
    return asyncio.run(go()), sleeps


# ---------------- Wayback ----------------

def test_wayback_ok_and_query_shape():
    seen = []

    def handler(req):
        seen.append(req.url.params)
        return httpx.Response(200, text="https://a.example.com/x\n\nhttps://example.com/y\n")
    urls, sleeps = _fetch(handler)
    assert urls == ["https://a.example.com/x", "https://example.com/y"] and sleeps == []
    p = seen[0]
    assert p["url"] == "example.com" and p["matchType"] == "domain" and p["limit"] == str(wb.MAX_URLS)


def test_wayback_retries_429_honouring_retry_after():
    answers = iter([httpx.Response(429, headers={"Retry-After": "7"}), httpx.Response(200, text="https://example.com/a")])
    urls, sleeps = _fetch(lambda req: next(answers))
    assert urls == ["https://example.com/a"] and sleeps == [7.0]


def test_wayback_persistent_429_fails_loudly():
    calls = []

    def handler(req):
        calls.append(1)
        return httpx.Response(429)
    with pytest.raises(wb.ArchiveUnavailable, match=r"HTTP 429.*NOT collected"):
        _fetch(handler)
    assert len(calls) == wb.RETRIES + 1


def test_wayback_backoff_without_retry_after():
    sleeps = []

    async def fake_sleep(s):
        sleeps.append(s)

    async def go():
        async with _client(lambda r: httpx.Response(503)) as c:
            await wb.fetch_archive_urls(c, "example.com", sleep=fake_sleep)
    with pytest.raises(wb.ArchiveUnavailable):
        asyncio.run(go())
    assert sleeps == [10, 20, 40]


def test_wayback_4xx_is_not_retried():
    calls = []

    def handler(req):
        calls.append(1)
        return httpx.Response(404)
    with pytest.raises(wb.ArchiveUnavailable, match="HTTP 404"):
        _fetch(handler)
    assert len(calls) == 1


def test_wayback_network_error_retried():
    answers = iter([httpx.ConnectError("boom"), httpx.Response(200, text="https://example.com/a")])

    def handler(req):
        a = next(answers)
        if isinstance(a, Exception):
            raise a
        return a
    urls, _ = _fetch(handler)
    assert urls == ["https://example.com/a"]


def _ctx(tmp_path, repo=None, sid=1):
    return ScanContext(target="example.com", profile="passive", workspace=tmp_path, repository=repo,
                       eventbus=EventBus(), scan_id=sid,
                       program=Program(target="example.com", in_scope=["example.com", "*.example.com"]))


def _mock_module_http(monkeypatch, module, handler):
    real = httpx.AsyncClient
    monkeypatch.setattr(module.httpx, "AsyncClient",
                        lambda **kw: real(transport=httpx.MockTransport(handler), **kw))


def test_wayback_module_stores_in_scope_urls(tmp_path, monkeypatch):
    _mock_module_http(monkeypatch, wb, lambda r: httpx.Response(
        200, text="https://api.example.com/.git/config\nhttps://evil.org/x\n"))

    async def go():
        db = await Database(str(tmp_path / "t.db")).connect()
        repo = Repository(db)
        sid = await repo.create_scan("example.com", "passive")
        out = await wb.WaybackUrlsModule().run(_ctx(tmp_path, repo, sid))
        urls = [r["url"] for r in await repo.get_urls(sid)]
        findings = [r["title"] for r in await repo.get_findings(sid)]
        await db.close()
        return out, urls, findings
    out, urls, findings = asyncio.run(go())
    assert out == {"collected": 1, "capped": False}
    assert urls == ["https://api.example.com/.git/config"] and findings == ["Exposed Git Repository"]


def test_wayback_module_rate_limited_fails_the_module(tmp_path, monkeypatch):
    from app.core.engine import Engine
    _mock_module_http(monkeypatch, wb, lambda r: httpx.Response(429))
    monkeypatch.setattr(wb, "RETRIES", 0)
    ctx = _ctx(tmp_path)
    module = wb.WaybackUrlsModule()
    module.dependencies = []  # run it alone, without subfinder
    out = asyncio.run(Engine([module]).run(ctx))
    assert out["failed"] == ["waybackurls"]
    failed = [e for e in ctx.eventbus.events if e["event"] == "module_failed"][0]
    assert "ArchiveUnavailable" in failed["payload"]["error"] and "429" in failed["payload"]["error"]


# ---------------- gau ----------------

def test_gau_argv_skips_wayback_and_includes_subdomains():
    argv = gau_module.gau_argv("example.com")
    providers = argv[argv.index("--providers") + 1].split(",")
    assert "wayback" not in providers and set(providers) == {"commoncrawl", "otx", "urlscan"}
    assert "--subs" in argv and "--verbose" in argv and argv[-1] == "example.com"


def test_gau_stderr_filter_keeps_only_problems():
    lines = [  # real lines from a gau --verbose run
        'time="2026-11-21T18:09:37+05:30" level=warning msg="error reading config: Config file /root/.gau.toml not found, using default config"',
        'time="2026-11-21T18:09:40+05:30" level=warning msg="error instantiating commoncrawl: dial tcp4 54.237.141.66:80: connect: connection refused\\n"',
        'time="2026-11-21T18:09:40+05:30" level=info msg="fetching example.com" page=0 provider=otx',
        'time="2026-11-21T18:09:41+05:30" level=error msg="otx: 429 Too Many Requests"',
    ]
    kept = [l for l in lines if gau_module.is_gau_problem(l)]
    assert len(kept) == 2 and "commoncrawl" in kept[0] and "429" in kept[1]


def test_gau_zero_urls_warns_and_filters_stderr(tmp_path, monkeypatch):
    noisy = "\n".join(['level=info msg="fetching example.com" page=%d' % i for i in range(500)]
                      + ['level=warning msg="error instantiating commoncrawl: connection refused"'])

    async def fake_run(argv, **kw):
        return ToolResult(cmd=argv, returncode=0, stdout="", stderr=noisy, stdout_lines=[])
    monkeypatch.setattr(common.ToolRunner, "run", fake_run)
    ctx = _ctx(tmp_path)
    out = asyncio.run(gau_module.GauModule().run(ctx))
    warnings = [e["payload"]["message"] for e in ctx.eventbus.events if e["event"] == "module_warning"]
    assert out == {"collected": 0}
    assert warnings[0] == 'level=warning msg="error instantiating commoncrawl: connection refused"'  # info lines dropped
    assert "returned no URLs" in warnings[1]


def test_run_and_capture_without_filter_unchanged(tmp_path, monkeypatch):
    async def fake_run(argv, **kw):
        return ToolResult(cmd=argv, returncode=0, stdout="a\nb", stderr="some note", stdout_lines=["a", "b"])
    monkeypatch.setattr(common.ToolRunner, "run", fake_run)
    ctx = _ctx(tmp_path)
    asyncio.run(common.run_and_capture(ctx, "x", ["x"], tmp_path / "o.txt"))
    assert (tmp_path / "o.txt").read_text() == "a\nb"
    assert [e["payload"]["message"] for e in ctx.eventbus.events if e["event"] == "module_warning"] == ["some note"]


# ---------------- ASN via RIPEstat ----------------

def _ripestat(network=None, fail=False):
    def handler(req):
        if fail:
            return httpx.Response(503)
        ep = req.url.path.split("/")[2]
        assert req.url.params["sourceapp"] == "autorec"
        data = {
            "network-info": network if network is not None else {"asns": ["13335"], "prefix": "104.20.16.0/20"},
            "as-overview": {"holder": "CLOUDFLARENET - Cloudflare, Inc."},
            "announced-prefixes": {"prefixes": [{"prefix": "104.20.16.0/20"}, {"prefix": "2400:cb00::/32"}]},
        }[ep]
        return httpx.Response(200, json={"status": "ok", "data": data})
    return handler


def _asn(tmp_path, monkeypatch, handler):
    monkeypatch.setattr(asn_discovery.socket, "gethostbyname", lambda h: "104.20.23.154")
    _mock_module_http(monkeypatch, asn_discovery, handler)

    async def go():
        db = await Database(str(tmp_path / "t.db")).connect()
        repo = Repository(db)
        sid = await repo.create_scan("example.com", "passive")
        ctx = _ctx(tmp_path, repo, sid)
        out = await asn_discovery.AsnDiscoveryModule().run(ctx)
        assets = [dict(r) for r in await repo.get_assets(sid)]
        findings = [dict(r) for r in await repo.get_findings(sid)]
        await db.close()
        return out, assets, findings, ctx.eventbus.events
    return asyncio.run(go())


def test_asn_found(tmp_path, monkeypatch):
    out, assets, findings, _ = _asn(tmp_path, monkeypatch, _ripestat())
    assert out == {"found": True, "asn": 13335, "prefixes": 2}
    assert assets[0]["asset_value"] == "AS13335" and "Cloudflare" in assets[0]["extra"]
    assert findings[0]["evidence"].startswith("AS13335 (CLOUDFLARENET - Cloudflare, Inc.) - 2 announced prefixes")
    assert (tmp_path / "asn" / "prefixes.txt").read_text() == "104.20.16.0/20\n2400:cb00::/32"


def test_asn_no_asn_for_ip(tmp_path, monkeypatch):
    out, assets, findings, _ = _asn(tmp_path, monkeypatch, _ripestat(network={"asns": [], "prefix": ""}))
    assert out == {"found": False, "ip": "104.20.23.154"} and assets == [] and findings == []


def test_asn_api_failure_is_a_warning(tmp_path, monkeypatch):
    out, assets, _, events = _asn(tmp_path, monkeypatch, _ripestat(fail=True))
    assert out["found"] is False and assets == []
    assert any("RIPEstat lookup failed" in e["payload"]["message"] for e in events if e["event"] == "module_warning")
