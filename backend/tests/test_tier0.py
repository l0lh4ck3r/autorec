"""Regression tests for the Tier 0 fixes: transitive skip, stall status,
resume, shared correlation dedup, DB migration and the passive-profile guard.
Plain asyncio.run() so no pytest-asyncio dependency is needed."""
import asyncio
import json
import sqlite3

import pytest

from app import registry
from app.core.context import ScanContext
from app.core.engine import Engine
from app.core.eventbus import EventBus
from app.core.module import ReconModule
from app.db.database import Database
from app.db.repository import Repository
from app.services.scan_service import scan_status


def mod(name, deps=(), fail=False, calls=None):
    class M(ReconModule):
        async def run(self, context):
            if calls is not None:
                calls.append(name)
            if fail:
                raise RuntimeError("boom")
            return {}
    m = M()
    m.name, m.dependencies = name, list(deps)
    return m


class Ctx:
    def __init__(self, workspace):
        self.workspace = workspace
        self.eventbus = EventBus()


def test_skip_cascades_to_dependents(tmp_path):
    calls = []
    mods = [mod("a", fail=True, calls=calls), mod("b", ["a"], calls=calls),
            mod("c", ["b"], calls=calls), mod("d", calls=calls)]
    out = asyncio.run(Engine(mods).run(Ctx(tmp_path)))
    assert sorted(calls) == ["a", "d"]  # b and c never ran
    assert out["failed"] == ["a", "b", "c"]
    assert scan_status(out) == "partial"


def test_cycle_reports_stalled(tmp_path):
    out = asyncio.run(Engine([mod("x", ["y"]), mod("y", ["x"])]).run(Ctx(tmp_path)))
    assert out["stalled"] is True
    assert scan_status(out) == "stalled"


def test_clean_run_is_completed(tmp_path):
    out = asyncio.run(Engine([mod("a"), mod("b", ["a"])]).run(Ctx(tmp_path)))
    assert scan_status(out) == "completed"


def test_resume_reruns_only_unfinished(tmp_path):
    (tmp_path / "state.json").write_text(
        json.dumps({"completed": ["a"], "failed": ["b", "c"], "results": {}})
    )
    calls = []
    mods = [mod("a", calls=calls), mod("b", ["a"], calls=calls), mod("c", ["b"], calls=calls)]
    out = asyncio.run(Engine(mods).run(Ctx(tmp_path)))
    assert calls == ["b", "c"]
    assert out["failed"] == [] and scan_status(out) == "completed"


def test_findings_dedup_across_modules(tmp_path):
    async def go():
        db = await Database(str(tmp_path / "t.db")).connect()
        repo = Repository(db)
        scan_id = await repo.create_scan("example.com", "deep")
        ctx = ScanContext(target="example.com", profile="deep", workspace=tmp_path,
                          repository=repo, eventbus=EventBus(), scan_id=scan_id)
        url = "https://example.com/.git/config"
        await ctx.correlation.analyze_url(scan_id, url)  # as gau
        await ctx.correlation.analyze_url(scan_id, url)  # as waybackurls
        await repo.add_finding(scan_id, "Critical", 100, "Exposed Git Repository", url)  # after a resume
        n = await repo.count_findings(scan_id)
        await db.close()
        return n
    assert asyncio.run(go()) == 1


def test_old_db_gets_workspace_column(tmp_path):
    path = tmp_path / "old.db"
    con = sqlite3.connect(path)
    con.execute("CREATE TABLE scans (id INTEGER PRIMARY KEY AUTOINCREMENT, target TEXT NOT NULL, "
                "profile TEXT NOT NULL, status TEXT NOT NULL DEFAULT 'running', "
                "started_at TEXT NOT NULL, completed_at TEXT, error TEXT)")
    con.commit(); con.close()

    async def go():
        db = await Database(str(path)).connect()
        repo = Repository(db)
        scan_id = await repo.create_scan("example.com", "quick")
        await repo.set_workspace(scan_id, "output/x")
        row = await repo.get_scan(scan_id)
        await db.close()
        return row["workspace"]
    assert asyncio.run(go()) == "output/x"


def test_passive_profile_has_no_active_modules():
    assert all(not m.active for m in registry.load_modules("passive"))


def test_passive_guard_rejects_active_module(monkeypatch):
    profiles = registry.load_profiles()
    profiles["passive"]["modules"].append("nuclei")
    monkeypatch.setattr(registry, "load_profiles", lambda: profiles)
    with pytest.raises(ValueError, match="nuclei"):
        registry.load_modules("passive")


def test_same_second_scans_get_separate_workspaces(tmp_path):
    from app.core.workspace import Workspace
    ws = Workspace(base_dir=str(tmp_path))
    assert ws.create("example.com", 1) != ws.create("example.com", 2)


def test_cancelled_tool_is_killed():
    """Engine timeouts cancel the module; the subprocess must die with it."""
    import os
    from app.core.toolrunner import ToolRunner

    async def go():
        task = asyncio.create_task(ToolRunner.run(["sleep", "31.7"], timeout=60))
        await asyncio.sleep(0.3)
        pids = [int(p) for p in os.popen("pgrep -f '^sleep 31.7$'").read().split()]
        task.cancel()
        with pytest.raises(asyncio.CancelledError):
            await task
        return pids
    pids = asyncio.run(go())
    assert pids
    for pid in pids:
        assert not os.path.exists(f"/proc/{pid}") or open(f"/proc/{pid}/stat").read().split()[2] == "Z"
