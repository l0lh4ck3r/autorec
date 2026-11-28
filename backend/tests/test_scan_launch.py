"""How scans get started: concurrently, never after Stop, never blocking the scheduler."""
import asyncio
import time
from contextlib import asynccontextmanager

import pytest

from app.db.database import Database
from app.db.repository import Repository
from app.services import scan_service, scheduler


@pytest.fixture(autouse=True)
def no_real_modules(tmp_path, monkeypatch):
    """Safety net: whatever reaches the real pipeline runs no modules, so no network."""
    monkeypatch.setattr(scan_service, "load_modules", lambda profile: [])
    monkeypatch.setattr(scan_service, "OUTPUT_DIR", str(tmp_path / "out"))


@asynccontextmanager
async def _db(tmp_path):
    db = await Database(str(tmp_path / "t.db")).connect()
    try:
        yield Repository(db)
    finally:
        await db.close()  # an unclosed aiosqlite thread would hang a failing test


def _fake_pipeline(monkeypatch, seconds=2):
    """Stands in for the whole pipeline. Returns what started and what ended."""
    started, ended = [], []

    async def fake(*, scan_id, **kw):
        started.append(scan_id)
        try:
            await asyncio.sleep(seconds)
        finally:
            ended.append(scan_id)
    monkeypatch.setattr(scan_service, "_run_scan", fake)
    return started, ended


def test_api_bulk_scans_run_at_the_same_time_and_stop_at_shutdown(tmp_path, monkeypatch):
    from fastapi.testclient import TestClient
    import app.main as main
    started, ended = _fake_pipeline(monkeypatch, seconds=10)
    monkeypatch.setattr(main, "DB_PATH", str(tmp_path / "api.db"))
    with TestClient(main.app, base_url="http://127.0.0.1") as client:
        began = time.monotonic()
        r = client.post("/api/scans", headers={"X-AutoRec-Client": "t"},
                        json={"mode": "bulk", "lines": "a.com\nb.com\nc.com", "profile": "quick"})
        client.get("/api/health")
        assert time.monotonic() - began < 8  # the request doesn't wait for the scans
        assert sorted(started) == sorted(r.json()["scans"]) and ended == []  # all three at once
    assert sorted(ended) == sorted(started)  # shutdown cancelled them before the DB closed


def test_stopped_scan_never_starts(tmp_path):
    async def go():
        async with _db(tmp_path) as repo:
            sid = await repo.create_scan("example.com", "quick")
            await repo.complete_scan(sid, status="stopped")  # stopped before its task got to run
            await scan_service.run_scan(scan_id=sid, target="example.com", profile="quick", repository=repo)
            return dict(await repo.get_scan(sid))
    row = asyncio.run(go())
    assert row["status"] == "stopped" and row["workspace"] is None


def test_stop_right_after_start_is_recorded(tmp_path):
    async def go():
        async with _db(tmp_path) as repo:
            sid = await repo.create_scan("example.com", "quick")
            outer = asyncio.create_task(scan_service.run_scan(
                scan_id=sid, target="example.com", profile="quick", repository=repo))
            await asyncio.sleep(0)  # the work task exists but has not run its first line
            assert scan_service.request_stop(sid) is True
            await outer
            return dict(await repo.get_scan(sid))
    row = asyncio.run(go())
    assert row["status"] == "stopped" and row["workspace"] is None


def test_scheduled_scan_does_not_block_the_queue(tmp_path, monkeypatch):
    progs = tmp_path / "programs"
    progs.mkdir()
    (progs / "a.com.yaml").write_text("rescan_hours: 24")
    (progs / "b.com.yaml").write_text("rescan_hours: 24")
    monkeypatch.setattr(scheduler, "PROGRAMS_DIR", progs)
    started, _ = _fake_pipeline(monkeypatch, seconds=30)  # outlasts the test: nothing finishes on its own

    async def until(count):
        for _ in range(1000):
            if len(started) >= count:
                break
            await asyncio.sleep(0.01)

    async def go():
        async with _db(tmp_path) as repo:
            loop = asyncio.create_task(scheduler.scheduler_loop(repo, tick=0.01))
            try:
                await until(1)
                await asyncio.sleep(0.1)  # a second scheduled scan would show up here
                scheduled = list(started)
                queued = await repo.create_queued_scan("c.com", "quick", {})
                await until(2)
                return scheduled, queued, list(started)
            finally:
                loop.cancel()
                await asyncio.gather(loop, return_exceptions=True)
                if hasattr(scan_service, "shutdown"):
                    await scan_service.shutdown()
    scheduled, queued, after = asyncio.run(go())
    assert len(scheduled) == 1  # still one scheduled scan at a time
    assert after == scheduled + [queued]
