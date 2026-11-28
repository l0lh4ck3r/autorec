"""Tier 1: program file (scope, rate limit, headers, active_allowed), scoped
storage, tool flags, serialized active modules and correlation matching."""
import asyncio
import time

import pytest

from app.core.context import ScanContext
from app.core.engine import Engine
from app.core.eventbus import EventBus
from app.core.module import ReconModule
from app.core.program import Program, host_of, load_program
from app.core.toolrunner import ToolNotFound
from app.correlation.scorer import Scorer
from app.db.database import Database
from app.db.repository import Repository
from app.modules.nuclei_module import NucleiModule
from app.registry import load_modules
from app.services.scan_service import check_program_allows

PROGRAM_YAML = """
in_scope: [example.com, "*.example.com"]
out_of_scope: ["blog.example.com", "*.corp.example.com", "10.0.0.0/8"]
rate_limit: 5
port_rate: 100
headers:
  X-Bug-Bounty: alice
active_allowed: true
"""


@pytest.fixture
def program(tmp_path):
    (tmp_path / "example.com.yaml").write_text(PROGRAM_YAML)
    return load_program("example.com", tmp_path)


@pytest.mark.parametrize("value,expected", [
    ("example.com", True),
    ("api.example.com", True),
    ("https://api.example.com:8443/login?x=1", True),
    ("api.example.com:443", True),
    ("blog.example.com", False),                     # explicitly out of scope
    ("https://vpn.corp.example.com/", False),         # out-of-scope wildcard
    ("evil-example.com", False),                      # look-alike domain
    ("example.com.attacker.net", False),
    ("10.1.2.3", False),                              # out-of-scope CIDR
    ("93.184.216.34", True),                          # other IPs: only out_of_scope applies
    ("AS13335", True),                                # not a network location
    ("", False),
])
def test_scope(program, value, expected):
    assert program.allows(value) is expected


def test_host_of():
    assert host_of("HTTPS://API.Example.com.:8443/x") == "api.example.com"
    assert host_of("api.example.com/path") == "api.example.com"
    assert host_of("[2001:db8::1]") == "2001:db8::1"


def test_default_program_is_target_and_subdomains(tmp_path):
    p = load_program("example.com", tmp_path)
    assert p.allows("a.b.example.com") and p.allows("example.com")
    assert not p.allows("example.org")
    assert p.rate_limit is None and p.headers == {}


@pytest.mark.parametrize("bad", ["rate_limit: 0", "rate_limit: fast", "headers: {'X-A': \"a\\nb\"}",
                                 "headers: {'X:A': b}"])
def test_bad_program_file_is_rejected(tmp_path, bad):
    (tmp_path / "example.com.yaml").write_text(bad)
    with pytest.raises(ValueError):
        load_program("example.com", tmp_path)


def test_tool_args(program):
    assert program.rate_args("-rl") == ["-rl", "5"]
    assert program.header_args("-H") == ["-H", "X-Bug-Bounty: alice"]
    assert program.http_headers()["X-Bug-Bounty"] == "alice"
    assert "User-Agent" in program.http_headers()


def test_throttle_spaces_requests():
    p = Program(target="example.com", in_scope=["example.com"], rate_limit=20)

    async def go():
        start = time.monotonic()
        await asyncio.gather(*[p.throttle() for _ in range(5)])
        return time.monotonic() - start
    assert asyncio.run(go()) >= 0.19  # 5 requests at 20/s span 4 gaps of 50ms


def test_storage_drops_out_of_scope(tmp_path, program):
    async def go():
        db = await Database(str(tmp_path / "t.db")).connect()
        repo = Repository(db, scope=program.allows)
        sid = await repo.create_scan("example.com", "quick")
        for v in ["api.example.com", "blog.example.com", "other.org"]:
            await repo.add_asset(sid, "subdomain", v)
        await repo.add_url(sid, "https://api.example.com/x")
        await repo.add_url(sid, "https://blog.example.com/x")
        assets = [r["asset_value"] for r in await repo.get_assets(sid)]
        urls = [r["url"] for r in await repo.get_urls(sid)]
        await db.close()
        return assets, urls
    assets, urls = asyncio.run(go())
    assert assets == ["api.example.com"]
    assert urls == ["https://api.example.com/x"]


def test_active_forbidden_refuses_active_profile():
    p = Program(target="example.com", in_scope=["example.com"], active_allowed=False)
    with pytest.raises(ValueError, match="forbids active"):
        check_program_allows(p, load_modules("quick"))
    check_program_allows(p, load_modules("passive"))  # passive is fine


def test_nuclei_gets_rate_and_header(tmp_path, program, monkeypatch):
    seen = {}

    async def fake_run(argv, **kw):
        seen["argv"] = argv
        raise ToolNotFound("x")
    monkeypatch.setattr("app.modules.nuclei_module.ToolRunner.run", fake_run)
    (tmp_path / "http").mkdir()
    (tmp_path / "http" / "alive_urls.txt").write_text("https://api.example.com")
    ctx = ScanContext(target="example.com", profile="quick", workspace=tmp_path,
                      repository=None, eventbus=EventBus(), scan_id=1, program=program)
    asyncio.run(NucleiModule().run(ctx))
    argv = seen["argv"]
    assert argv[argv.index("-rl") + 1] == "5"
    assert argv[argv.index("-H") + 1] == "X-Bug-Bounty: alice"


def test_active_modules_run_one_at_a_time(tmp_path):
    running, peak = 0, 0

    class M(ReconModule):
        active = True

        async def run(self, context):
            nonlocal running, peak
            running += 1
            peak = max(peak, running)
            await asyncio.sleep(0.02)
            running -= 1
            return {}

    mods = []
    for n in "abc":
        m = M()
        m.name, m.dependencies = n, []
        mods.append(m)

    class Ctx:
        workspace, eventbus = tmp_path, EventBus()
    asyncio.run(Engine(mods, serialize_active=True).run(Ctx()))
    assert peak == 1


@pytest.mark.parametrize("url,title", [
    ("https://x.com/badminton", None),
    ("https://x.com/.environment", None),
    ("https://x.com/.github/workflows", None),
    ("https://x.com/mysql-guide", None),
    ("https://x.com/.env.local", "Environment File Exposure"),
    ("https://x.com/.git/config", "Exposed Git Repository"),
    ("https://x.com/admin/backup.sql", "Backup File Exposure"),   # highest score wins
    ("https://x.com/administrator/", "Administrative Interface Found"),
])
def test_correlation(url, title):
    m = Scorer().match(url)
    assert (m and m["title"]) == title
