"""Custom headers can hold session cookies, so a tool that would send them to another host, or
can't send them at all, must not run that way. Tools are faked: no network."""
import asyncio

import httpx
import pytest

from app.core.context import ScanContext
from app.core.eventbus import EventBus
from app.core.program import Program
from app.core.toolrunner import ToolResult
from app.db.database import Database
from app.db.repository import Repository
from app.modules import (cloud_bucket_enum, common, gowitness_module, graphql_cop, katana_module, nuclei_module, param_discovery,
                         subdomain_takeover)
from app.services import validator

HEADERS = {"Cookie": "session=abc"}


def _run(tmp_path, monkeypatch, module, headers):
    """Runs one module with a fake tool and a pretend Chrome. Returns (tool argvs, warnings)."""
    (tmp_path / "http").mkdir()
    (tmp_path / "http" / "alive_urls.txt").write_text("https://a.example.com")
    calls = []

    async def fake_run(argv, **kw):
        calls.append(argv)
        return ToolResult(cmd=argv, returncode=0, stdout="", stderr="", stdout_lines=[])
    monkeypatch.setattr(common.ToolRunner, "run", fake_run)  # the same class both modules use
    monkeypatch.setattr(katana_module, "_chrome", lambda: "/bin/chromium")

    async def go():
        db = await Database(str(tmp_path / "t.db")).connect()
        try:
            repo = Repository(db)
            bus = EventBus()
            ctx = ScanContext(
                target="example.com", profile="deep", workspace=tmp_path, repository=repo, eventbus=bus,
                scan_id=await repo.create_scan("example.com", "deep"),
                program=Program(target="example.com", in_scope=["*.example.com"], headers=dict(headers)))
            await module.run(ctx)
            return calls, " ".join(e["payload"]["message"] for e in bus.events if e["event"] == "module_warning")
        finally:
            await db.close()
    return asyncio.run(go())


def test_gowitness_is_skipped_with_custom_headers(tmp_path, monkeypatch):
    calls, warnings = _run(tmp_path, monkeypatch, gowitness_module.GowitnessModule(), HEADERS)
    assert calls == [] and "headers" in warnings


def test_gowitness_runs_without_custom_headers(tmp_path, monkeypatch):
    calls, _ = _run(tmp_path, monkeypatch, gowitness_module.GowitnessModule(), {})
    assert [c[0] for c in calls] == ["gowitness"]


def test_katana_with_headers_follows_no_redirects_and_skips_headless(tmp_path, monkeypatch):
    calls, warnings = _run(tmp_path, monkeypatch, katana_module.KatanaModule(), HEADERS)
    assert len(calls) == 1 and "-headless" not in calls[0]
    assert "-dr" in calls[0] and "Cookie: session=abc" in calls[0] and "headless" in warnings


def test_katana_without_headers_is_unchanged(tmp_path, monkeypatch):
    calls, _ = _run(tmp_path, monkeypatch, katana_module.KatanaModule(), {})
    assert len(calls) == 2 and "-headless" in calls[1] and not any("-dr" in c for c in calls)


# ---------------- tools that follow redirects or call outside services ----------------

def test_nuclei_with_headers_follows_no_redirects_and_skips_outside_templates():
    args = Program(target="example.com", in_scope=[], headers=dict(HEADERS)).nuclei_header_args()
    assert args[:2] == ["-H", "Cookie: session=abc"] and "-dr" in args
    excluded = args[args.index("-eid") + 1].split(",")
    assert {"rdap-whois", "intercom-identity-misconfiguration", "google-gemini-key-exposure"} <= set(excluded)


def test_nuclei_without_headers_is_unchanged():
    assert Program(target="example.com", in_scope=[]).nuclei_header_args() == []


@pytest.mark.parametrize("module", [nuclei_module.NucleiModule(), subdomain_takeover.SubdomainTakeoverModule()])
def test_every_nuclei_run_uses_the_safe_header_args(tmp_path, monkeypatch, module):
    (tmp_path / "subdomains").mkdir()
    (tmp_path / "subdomains" / "merged.txt").write_text("a.example.com")

    async def resolves_publicly(self, hosts, concurrency=50):
        return set()
    monkeypatch.setattr(Program, "internal_hosts", resolves_publicly)  # no DNS
    calls, _ = _run(tmp_path, monkeypatch, module, HEADERS)
    argv = next(c for c in calls if c[0] == "nuclei")
    assert "-dr" in argv and "-eid" in argv


def test_validator_nuclei_run_uses_the_safe_header_args(monkeypatch):
    calls = []

    async def fake_run(argv, **kw):
        calls.append(argv)
        return ToolResult(cmd=argv, returncode=0, stdout="", stderr="", stdout_lines=[])
    monkeypatch.setattr(validator.ToolRunner, "run", fake_run)
    program = Program(target="example.com", in_scope=[], headers=dict(HEADERS))
    asyncio.run(validator._nuclei({"template": "t"}, "https://a.example.com", program))
    assert "-dr" in calls[0]


@pytest.mark.parametrize("headers,expected", [(HEADERS, True), ({}, False)])
def test_arjun_follows_no_redirects_only_with_headers(tmp_path, monkeypatch, headers, expected):
    calls, _ = _run(tmp_path, monkeypatch, param_discovery.ParamDiscoveryModule(), headers)
    assert ("--disable-redirects" in calls[0]) is expected


def test_graphql_cop_is_skipped_with_custom_headers(tmp_path, monkeypatch):
    calls, warnings = _run(tmp_path, monkeypatch, graphql_cop.GraphqlCopModule(), HEADERS)
    assert calls == [] and "redirect" in warnings


def test_graphql_cop_runs_without_custom_headers(tmp_path, monkeypatch):
    calls, _ = _run(tmp_path, monkeypatch, graphql_cop.GraphqlCopModule(), {})
    assert [c[0] for c in calls] == ["graphql-cop"]


def test_cloud_providers_never_get_the_custom_headers(tmp_path, monkeypatch):
    """Bucket probes go to Amazon, Google and Microsoft, not to the target."""
    sent = []

    def handler(request):
        sent.append(request)
        return httpx.Response(404)
    real = httpx.AsyncClient
    monkeypatch.setattr(cloud_bucket_enum.httpx, "AsyncClient",
                        lambda **kw: real(**{**kw, "transport": httpx.MockTransport(handler)}))
    _run(tmp_path, monkeypatch, cloud_bucket_enum.CloudBucketEnumModule(),
         {"Cookie": "session=abc", "X-Api-Key": "k"})
    assert sent and not any("cookie" in r.headers or "x-api-key" in r.headers for r in sent)
    assert all(r.headers["user-agent"].startswith("AutoRec") for r in sent)
