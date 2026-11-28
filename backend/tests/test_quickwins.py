"""Tier 5 quick wins: dnsx resolvers, ffuf auto-calibration, naabu -verify,
passive port data, and the nuclei takeover check next to subzy."""
import asyncio
import json

import pytest

from app.core.context import ScanContext
from app.core.eventbus import EventBus
from app.core.program import Program
from app.core.toolrunner import ToolNotFound, ToolResult
from app.db.database import Database
from app.db.repository import Repository
from app.modules import common, dnsx, ffuf_bruteforce, naabu, subdomain_takeover
from app.registry import load_modules


def _ctx(tmp_path, repo=None, sid=1, **program):
    return ScanContext(target="example.com", profile="deep", workspace=tmp_path, repository=repo,
                       eventbus=EventBus(), scan_id=sid,
                       program=Program(target="example.com", in_scope=["example.com", "*.example.com"], **program))


async def _db(tmp_path):
    db = await Database(str(tmp_path / "t.db")).connect()
    repo = Repository(db)
    return db, repo, await repo.create_scan("example.com", "deep")


def _capture(monkeypatch, target, stdout=""):
    """Replace ToolRunner.run in `target` (a module) and record every argv."""
    calls = []

    async def fake_run(argv, **kw):
        calls.append(argv)
        return ToolResult(cmd=argv, returncode=0, stdout=stdout, stderr="",
                          stdout_lines=stdout.splitlines())
    monkeypatch.setattr(target.ToolRunner, "run", fake_run)
    return calls


# ---------------- dnsx ----------------

def test_resolver_list_spans_providers():
    ips = [l for l in dnsx.RESOLVERS.read_text().splitlines() if l and not l.startswith("#")]
    providers = {ip.split(".")[0] for ip in ips}
    assert len(ips) >= 6 and {"8", "9", "1", "208"} <= providers


def test_dnsx_uses_resolvers_and_retries(tmp_path, monkeypatch):
    calls = _capture(monkeypatch, common)
    (tmp_path / "subdomains").mkdir()
    (tmp_path / "subdomains" / "subfinder.txt").write_text("api.example.com\nevil.org")

    async def go():
        db, repo, sid = await _db(tmp_path)
        await dnsx.DnsxModule().run(_ctx(tmp_path, repo, sid))
        await db.close()
    asyncio.run(go())
    argv = calls[0]
    assert argv[argv.index("-wd") + 1] == "example.com"
    assert argv[argv.index("-r") + 1] == str(dnsx.RESOLVERS) and argv[argv.index("-retry") + 1] == "3"
    assert (tmp_path / "subdomains" / "merged.txt").read_text() == "api.example.com"  # scope still applied


# ---------------- ffuf ----------------

def test_ffuf_autocalibrates_per_host(tmp_path, monkeypatch):
    calls = _capture(monkeypatch, ffuf_bruteforce)
    (tmp_path / "http").mkdir()
    (tmp_path / "http" / "alive_urls.txt").write_text("https://api.example.com")
    asyncio.run(ffuf_bruteforce.FfufBruteforceModule().run(_ctx(tmp_path)))
    assert "-ac" in calls[0] and "-ach" in calls[0]


# ---------------- naabu / passive ports ----------------

def _ports(tmp_path, monkeypatch, module, **program):
    calls = _capture(monkeypatch, common, stdout="api.example.com:443\napi.example.com:8443")
    (tmp_path / "dns").mkdir(exist_ok=True)
    (tmp_path / "dns" / "resolved.txt").write_text("api.example.com")

    async def go():
        db, repo, sid = await _db(tmp_path)
        out = await module.run(_ctx(tmp_path, repo, sid, **program))
        assets = [dict(r) for r in await repo.get_assets(sid)]
        await db.close()
        return out, assets
    out, assets = asyncio.run(go())
    return calls[0], out, assets


def test_naabu_verifies_ports(tmp_path, monkeypatch):
    argv, out, assets = _ports(tmp_path, monkeypatch, naabu.NaabuModule(), port_rate=100)
    assert "-verify" in argv and "-passive" not in argv and argv[argv.index("-rate") + 1] == "100"
    assert (tmp_path / "ports" / "naabu.txt").exists()  # httpx reads this file
    assert out == {"open_ports": 2} and '"source": "naabu"' in assets[0]["extra"]


def test_passive_ports_sends_nothing_to_target(tmp_path, monkeypatch):
    module = naabu.PassivePortsModule()
    argv, out, assets = _ports(tmp_path, monkeypatch, module, port_rate=100)
    assert module.active is False
    assert "-passive" in argv and "-verify" not in argv and "-top-ports" not in argv
    assert "-rate" not in argv  # no packets to rate-limit
    assert (tmp_path / "ports" / "passive_ports.txt").exists()
    assert not (tmp_path / "ports" / "naabu.txt").exists()  # httpx input stays active-only
    assert out == {"open_ports": 2} and '"source": "passive_ports"' in assets[0]["extra"]


def test_passive_profile_includes_passive_ports():
    names = [m.name for m in load_modules("passive")]  # also runs the no-active-modules guard
    assert "passive_ports" in names and "naabu" not in names


# ---------------- takeover: subzy + nuclei ----------------

def _takeover(tmp_path, monkeypatch, hosts, missing=(), **rules):
    calls = []

    async def no_internal(self, names, concurrency=50):  # unit test: no real DNS lookups
        return set()
    monkeypatch.setattr(Program, "internal_hosts", no_internal)

    async def fake_run(argv, **kw):
        calls.append(argv)
        if argv[0] in missing:
            raise ToolNotFound(f"binary not found: {argv[0]}")
        if argv[0] == "subzy":
            out = argv[argv.index("--output") + 1]
            open(out, "w").write(json.dumps([
                {"subdomain": "old.example.com", "status": "\x1b[32m[ VULNERABLE ]\x1b[0m", "engine": "GitHub Pages"},
                {"subdomain": "api.example.com", "status": "[ NOT VULNERABLE ]", "engine": ""}]))
        if argv[0] == "nuclei":
            out = argv[argv.index("-o") + 1]
            open(out, "w").write(json.dumps({"template-id": "heroku-takeover", "matched-at": "shop.example.com",
                                             "info": {"name": "Heroku Takeover Detection", "severity": "high"}}) + "\n")
        return ToolResult(cmd=argv, returncode=0, stdout="", stderr="")
    monkeypatch.setattr(subdomain_takeover.ToolRunner, "run", fake_run)
    (tmp_path / "subdomains").mkdir(exist_ok=True)
    (tmp_path / "subdomains" / "merged.txt").write_text("\n".join(hosts))

    async def go():
        db, repo, sid = await _db(tmp_path)
        ctx = _ctx(tmp_path, repo, sid, **rules)
        out = await subdomain_takeover.SubdomainTakeoverModule().run(ctx)
        findings = [dict(r) for r in await repo.get_findings(sid)]
        await db.close()
        return calls, out, findings, ctx.eventbus.events
    return asyncio.run(go())


def test_takeover_merges_subzy_and_nuclei(tmp_path, monkeypatch):
    calls, out, findings, _ = _takeover(tmp_path, monkeypatch, ["old.example.com", "shop.example.com", "evil.org"])
    assert out == {"checked": 2, "subzy_vulnerable": 1, "nuclei_takeovers": 1}
    by_source = {f["source"]: f for f in findings}
    assert by_source["subdomain_takeover"]["evidence"] == "old.example.com -> GitHub Pages"
    n = by_source["nuclei"]
    assert n["title"] == "Subdomain Takeover: Heroku Takeover Detection" and n["template"] == "heroku-takeover"
    assert n["score"] == 75  # high
    assert calls[1][calls[1].index("-tags") + 1] == "takeover"
    assert (tmp_path / "takeover" / "nuclei_targets.txt").read_text() == "old.example.com\nshop.example.com"


def test_takeover_nuclei_follows_the_program_rules(tmp_path, monkeypatch):
    calls, out, _, _ = _takeover(tmp_path, monkeypatch, ["shop.example.com"], rate_limit=5,
                                 headers={"X-Bug-Bounty": "alice"})
    assert [c[0] for c in calls] == ["nuclei"] and out["nuclei_takeovers"] == 1
    assert calls[0][calls[0].index("-rl") + 1] == "5" and "X-Bug-Bounty: alice" in calls[0]


def test_takeover_one_tool_missing_still_runs_other(tmp_path, monkeypatch):
    _, out, findings, events = _takeover(tmp_path, monkeypatch, ["old.example.com"], missing=("subzy",))
    assert out["subzy_vulnerable"] == 0 and out["nuclei_takeovers"] == 1
    assert [f["source"] for f in findings] == ["nuclei"]
    assert any("subzy" in e["payload"]["message"] for e in events if e["event"] == "module_warning")


def test_takeover_nuclei_capped_with_warning(tmp_path, monkeypatch):
    monkeypatch.setattr(subdomain_takeover.SubdomainTakeoverModule, "nuclei_max_hosts", 3)
    hosts = [f"h{i}.example.com" for i in range(5)]
    _, _, _, events = _takeover(tmp_path, monkeypatch, hosts)
    assert len((tmp_path / "takeover" / "nuclei_targets.txt").read_text().splitlines()) == 3
    assert any("first 3 of 5" in e["payload"]["message"] for e in events if e["event"] == "module_warning")


# ---------------- nuclei that can't run (exits 0!) ----------------

# exact line nuclei printed in a fresh container (with its ANSI colour codes)
FTL = "[\x1b[1;31mFTL\x1b[0m] Could not run nuclei: no templates provided for scan"


def _nuclei_run(stderr):
    async def fake_run(argv, **kw):
        return ToolResult(cmd=argv, returncode=0, stdout="", stderr=stderr)
    return fake_run


def test_nuclei_error_parses_real_ftl_line():
    from app.modules.nuclei_module import nuclei_error
    assert nuclei_error(ToolResult(cmd=[], returncode=0, stdout="", stderr=FTL)) == \
        "[FTL] Could not run nuclei: no templates provided for scan"
    assert nuclei_error(ToolResult(cmd=[], returncode=0, stdout="", stderr="[INF] Templates loaded: 86")) is None


def test_nuclei_module_fails_visibly_without_templates(tmp_path, monkeypatch):
    from app.core.engine import Engine
    from app.modules import nuclei_module
    monkeypatch.setattr(nuclei_module.ToolRunner, "run", _nuclei_run(FTL))
    (tmp_path / "http").mkdir()
    (tmp_path / "http" / "alive_urls.txt").write_text("https://api.example.com")
    module = nuclei_module.NucleiModule()
    module.dependencies = []
    ctx = _ctx(tmp_path)
    out = asyncio.run(Engine([module]).run(ctx))
    assert out["failed"] == ["nuclei"]
    err = [e for e in ctx.eventbus.events if e["event"] == "module_failed"][0]["payload"]["error"]
    assert "no templates were checked" in err and "no templates provided" in err


def test_nuclei_args_allow_template_auto_install(tmp_path, monkeypatch):
    calls = _capture(monkeypatch, __import__("app.modules.nuclei_module", fromlist=["x"]))
    (tmp_path / "http").mkdir()
    (tmp_path / "http" / "alive_urls.txt").write_text("https://api.example.com")
    asyncio.run(__import__("app.modules.nuclei_module", fromlist=["x"]).NucleiModule().run(_ctx(tmp_path)))
    assert "-duc" not in calls[0]


def test_takeover_warns_when_nuclei_cannot_run(tmp_path, monkeypatch):
    async def fake_run(argv, **kw):
        if argv[0] == "nuclei":
            return ToolResult(cmd=argv, returncode=0, stdout="", stderr=FTL)
        raise ToolNotFound("binary not found: subzy")
    monkeypatch.setattr(subdomain_takeover.ToolRunner, "run", fake_run)
    (tmp_path / "subdomains").mkdir()
    (tmp_path / "subdomains" / "merged.txt").write_text("old.example.com")
    ctx = _ctx(tmp_path)
    out = asyncio.run(subdomain_takeover.SubdomainTakeoverModule().run(ctx))
    assert out["nuclei_takeovers"] == 0
    assert any("did not run" in e["payload"]["message"] for e in ctx.eventbus.events if e["event"] == "module_warning")


def test_validator_unverifiable_when_nuclei_cannot_run(monkeypatch):
    from app.services import validator
    monkeypatch.setattr(validator.ToolRunner, "run", _nuclei_run(FTL))
    prog = Program(target="example.com", in_scope=["*.example.com"])
    r = asyncio.run(validator.check({"source": "nuclei", "evidence": "https://api.example.com/x",
                                     "template": "git-config"}, prog))
    assert r["verdict"] == "unverifiable" and "no templates provided" in r["note"]
