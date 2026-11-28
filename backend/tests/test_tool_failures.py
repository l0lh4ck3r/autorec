"""A tool that fails must never read as a clean "0 found", and the commands must be ones
the pinned versions accept. Tools are faked: no network."""
import asyncio
import json

import pytest

from app.core.context import ScanContext
from app.core.eventbus import EventBus
from app.core.program import Program
from app.core.toolrunner import ToolResult
from app.db.database import Database
from app.db.repository import Repository
from app.modules import (alterx, common, dalfox, ffuf_bruteforce, github_dorker, gowitness_module, nerva,
                         param_discovery, retire_js, subdomain_takeover, tls_audit, waymore)


def _run(tmp_path, monkeypatch, module, returncode=0, **program):
    """Runs one module with every tool faked. Returns (argvs, context, warnings)."""
    for d in ("http", "urls", "dns", "ports", "subdomains", "js/files"):
        (tmp_path / d).mkdir(parents=True, exist_ok=True)
    (tmp_path / "http" / "alive_urls.txt").write_text("https://a.example.com")
    (tmp_path / "urls" / "katana.txt").write_text("https://a.example.com/s?q=1")
    (tmp_path / "dns" / "resolved.txt").write_text("a.example.com")
    (tmp_path / "ports" / "naabu.txt").write_text("93.184.216.34:443")
    (tmp_path / "subdomains" / "merged.txt").write_text("a.example.com")
    (tmp_path / "js" / "files" / "a.js").write_text("x=1")
    calls = []

    async def fake_run(argv, **kw):
        calls.append(argv)
        return ToolResult(cmd=argv, returncode=returncode, stdout="", stderr="", stdout_lines=[])
    monkeypatch.setattr(common.ToolRunner, "run", fake_run)

    async def resolves_publicly(self, hosts, concurrency=50):
        return set()
    monkeypatch.setattr(Program, "internal_hosts", resolves_publicly)

    async def go():
        db = await Database(str(tmp_path / "t.db")).connect()
        try:
            repo = Repository(db)
            bus = EventBus()
            program.setdefault("github_orgs", ["acme"])
            ctx = ScanContext(
                target="example.com", profile="deep", workspace=tmp_path, repository=repo, eventbus=bus,
                scan_id=await repo.create_scan("example.com", "deep"),
                program=Program(target="example.com", in_scope=["*.example.com"], **program))
            await module.run(ctx)
            return calls, ctx, " ".join(e["payload"]["message"] for e in bus.events
                                        if e["event"] == "module_warning")
        finally:
            await db.close()
    return asyncio.run(go())


MODULES = [ffuf_bruteforce.FfufBruteforceModule, dalfox.DalfoxModule, param_discovery.ParamDiscoveryModule,
           gowitness_module.GowitnessModule, tls_audit.TlsAuditModule, retire_js.RetireJsModule,
           github_dorker.GithubDorkerModule, alterx.AlterxModule, waymore.WaymoreModule,
           subdomain_takeover.SubdomainTakeoverModule]


@pytest.mark.parametrize("cls", MODULES)
def test_a_failing_tool_marks_the_module_partial(tmp_path, monkeypatch, cls):
    _, ctx, _ = _run(tmp_path, monkeypatch, cls(), returncode=2)
    assert "exited with code 2" in ctx.degraded[cls.name]


@pytest.mark.parametrize("cls", MODULES)
def test_a_healthy_tool_does_not(tmp_path, monkeypatch, cls):
    _, ctx, _ = _run(tmp_path, monkeypatch, cls())
    assert cls.name not in ctx.degraded


def test_dalfox_exit_1_means_findings_not_failure(tmp_path, monkeypatch):
    _, ctx, _ = _run(tmp_path, monkeypatch, dalfox.DalfoxModule(), returncode=1)
    assert "dalfox" not in ctx.degraded


def test_ffuf_and_dalfox_use_options_the_pinned_versions_accept(tmp_path, monkeypatch):
    calls, *_ = _run(tmp_path, monkeypatch, ffuf_bruteforce.FfufBruteforceModule())
    assert "-s" in calls[0] and "-silent" not in calls[0]
    calls, *_ = _run(tmp_path / "d", monkeypatch, dalfox.DalfoxModule())
    assert "--skip-headless" not in calls[0] and "--follow-redirects" not in calls[0]


def test_dalfox_sends_blind_callbacks_to_the_self_hosted_server(tmp_path, monkeypatch):
    monkeypatch.setenv("AUTOREC_INTERACTSH_SERVER", "https://oast.mine.example")
    monkeypatch.setenv("AUTOREC_INTERACTSH_TOKEN", "t0k")
    calls, *_ = _run(tmp_path, monkeypatch, dalfox.DalfoxModule())
    assert "--blind-oob=oast.mine.example" in calls[0] and "-b" not in calls[0]
    assert calls[0][calls[0].index("--blind-oob-secret") + 1] == "t0k"


@pytest.mark.parametrize("rule", [{"headers": {"X-Bug-Bounty": "me"}}, {"rate_limit": 5}])
def test_subzy_is_skipped_when_it_cannot_follow_the_program(tmp_path, monkeypatch, rule):
    calls, _, warnings = _run(tmp_path, monkeypatch, subdomain_takeover.SubdomainTakeoverModule(), **rule)
    assert [c[0] for c in calls] == ["nuclei"] and "subzy" in warnings  # nuclei still checks takeovers
