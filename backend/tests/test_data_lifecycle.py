"""Deleting scans, automatic cleanup, and not keeping login headers longer than needed."""
import asyncio
import json
import os
import stat
import time
from contextlib import asynccontextmanager
from datetime import datetime, timedelta, timezone

import pytest

from app.db.database import Database
from app.db.repository import Repository
from app.services import cleanup, scan_service

HEADERS = {"Cookie": "session=SECRETVALUE"}


@asynccontextmanager
async def _db(tmp_path, monkeypatch):
    out = tmp_path / "out"
    monkeypatch.setattr(scan_service, "OUTPUT_DIR", str(out))
    monkeypatch.setattr(scan_service, "load_modules", lambda profile: [])  # no tools, no network
    db = await Database(str(tmp_path / "t.db")).connect()
    try:
        yield Repository(db)
    finally:
        await db.close()


async def _scan(repo, target="example.com", options=None, status="completed", days_old=0, workspace=True):
    sid = await repo.create_scan_if_capacity(target, "quick", 99, options)
    path = None
    if workspace:
        path = __import__("pathlib").Path(scan_service.OUTPUT_DIR) / f"{target}_s{sid}"
        path.mkdir(parents=True)
        (path / "dump.txt").write_text("raw output")
        await repo.set_workspace(sid, str(path))
    if status != "running":
        await repo.complete_scan(sid, status=status)
        when = (datetime.now(timezone.utc) - timedelta(days=days_old)).isoformat()
        await repo.db.execute("UPDATE scans SET started_at = ?, completed_at = ? WHERE id = ?", (when, when, sid))
    return sid, path


def _run(tmp_path, monkeypatch, body):
    async def go():
        async with _db(tmp_path, monkeypatch) as repo:
            return await body(repo)
    return asyncio.run(go())


# ---------------- delete ----------------

def test_delete_removes_rows_and_output_folder(tmp_path, monkeypatch):
    async def body(repo):
        sid, path = await _scan(repo)
        await repo.add_finding(sid, "High", 80, "t", "e")
        assert await cleanup.delete_scan(repo, sid) is True
        assert await repo.get_scan(sid) is None and await repo.get_findings(sid) == []
        assert not path.exists()
    _run(tmp_path, monkeypatch, body)


@pytest.mark.parametrize("status", ["running", "queued"])
def test_an_active_scan_is_not_deleted(tmp_path, monkeypatch, status):
    async def body(repo):
        sid, path = await _scan(repo, status="running")
        await repo.db.execute("UPDATE scans SET status = ? WHERE id = ?", (status, sid))
        assert await cleanup.delete_scan(repo, sid) is False
        assert await repo.get_scan(sid) and path.exists()
    _run(tmp_path, monkeypatch, body)


@pytest.mark.parametrize("bad", ["outside", "root", "nested"])
def test_delete_never_removes_anything_but_a_scan_folder(tmp_path, monkeypatch, bad):
    victim = tmp_path / "precious"
    victim.mkdir()
    (victim / "keep").write_text("x")

    async def body(repo):
        sid, path = await _scan(repo)
        target = {"outside": str(victim), "root": scan_service.OUTPUT_DIR, "nested": str(path / "..")}[bad]
        await repo.set_workspace(sid, target)
        await cleanup.delete_scan(repo, sid)
        assert (victim / "keep").exists() and path.exists()
    _run(tmp_path, monkeypatch, body)


# ---------------- automatic cleanup ----------------

def test_cleanup_removes_old_scans_but_keeps_baselines_and_monitored(tmp_path, monkeypatch):
    async def body(repo):
        old, _ = await _scan(repo, days_old=40)
        baseline, _ = await _scan(repo, days_old=35)               # newest of its target
        watched, _ = await _scan(repo, "watched.com", {"monitor_hours": 24}, days_old=90)
        recent, _ = await _scan(repo, "new.com", days_old=1)
        assert await cleanup.purge_old(repo, days=30) == [old]
        return [bool(await repo.get_scan(i)) for i in (old, baseline, watched, recent)]
    assert _run(tmp_path, monkeypatch, body) == [False, True, True, True]


@pytest.mark.parametrize("value,expected", [("", None), ("0", None), ("abc", None), ("-3", None), ("30", 30)])
def test_cleanup_is_off_unless_a_positive_number_of_days_is_set(monkeypatch, value, expected):
    monkeypatch.setenv("AUTOREC_RETENTION_DAYS", value)
    assert cleanup.retention_days() == expected


# ---------------- login headers ----------------

async def _finish(repo, options, tmp_path):
    sid = await repo.create_scan_if_capacity("example.com", "quick", 99, options)
    await scan_service.run_scan(scan_id=sid, target="example.com", profile="quick", repository=repo)
    return dict(await repo.get_scan(sid))


def test_headers_are_removed_once_a_scan_completes(tmp_path, monkeypatch):
    async def body(repo):
        row = await _finish(repo, {"headers": HEADERS}, tmp_path)
        assert row["status"] == "completed"
        assert "SECRETVALUE" not in row["options"]
        assert json.loads(row["options"])["headers_removed"] == ["Cookie"]
    _run(tmp_path, monkeypatch, body)


def test_headers_are_kept_while_monitoring_needs_them(tmp_path, monkeypatch):
    async def body(repo):
        first = await _finish(repo, {"headers": HEADERS, "monitor_hours": 6}, tmp_path)
        assert "SECRETVALUE" in first["options"]
        copy = await repo.copy_scan(first["id"])
        await repo.claim_scan(copy, 99)
        await scan_service.run_scan(scan_id=copy, target="example.com", profile="quick", repository=repo)
        assert "SECRETVALUE" not in (await repo.get_scan(first["id"]))["options"]  # superseded
        assert "SECRETVALUE" in (await repo.get_scan(copy))["options"]
    _run(tmp_path, monkeypatch, body)


def test_headers_are_kept_for_a_scan_that_can_be_resumed(tmp_path, monkeypatch):
    from app.core.module import ReconModule

    class Fails(ReconModule):
        name, dependencies = "fails", []

        async def run(self, context):
            raise RuntimeError("boom")

    async def body(repo):
        monkeypatch.setattr(scan_service, "load_modules", lambda profile: [Fails()])
        row = await _finish(repo, {"headers": HEADERS}, tmp_path)
        assert row["status"] == "partial" and "SECRETVALUE" in row["options"]
    _run(tmp_path, monkeypatch, body)


def test_database_and_scan_folders_are_private(tmp_path, monkeypatch):
    from app.core.workspace import Workspace
    old = os.umask(0o022)
    try:
        async def body(repo):
            folder = Workspace(base_dir=str(tmp_path / "ws")).create("example.com", 1)
            assert stat.S_IMODE(folder.stat().st_mode) == 0o700
            assert stat.S_IMODE((tmp_path / "t.db").stat().st_mode) == 0o600
        _run(tmp_path, monkeypatch, body)
    finally:
        os.umask(old)


# ---------------- API ----------------

def test_api_delete_and_rescan_without_headers(tmp_path, monkeypatch):
    from fastapi.testclient import TestClient
    import app.main as main
    monkeypatch.setattr(main, "DB_PATH", str(tmp_path / "api.db"))
    monkeypatch.setattr(scan_service, "OUTPUT_DIR", str(tmp_path / "out"))
    monkeypatch.setattr(scan_service, "load_modules", lambda profile: [])
    hdr = {"X-AutoRec-Client": "t"}
    with TestClient(main.app, base_url="http://127.0.0.1") as client:
        sid = client.post("/api/scans", headers=hdr, json={
            "target": "example.com", "options": {"headers": HEADERS}}).json()["scan_id"]
        deadline = time.monotonic() + 30
        while client.get(f"/api/scans/{sid}").json()["status"] == "running" and time.monotonic() < deadline:
            time.sleep(0.02)
        body = client.get(f"/api/scans/{sid}").json()
        assert body["options"]["headers_removed"] == ["Cookie"]
        for url, json_body in ((f"/api/scans/{sid}/rescan", None), (f"/api/scans/{sid}/monitor", {"hours": 24})):
            r = client.post(url, headers=hdr, json=json_body)
            assert r.status_code == 409 and "headers" in r.json()["detail"], url
        assert client.delete(f"/api/scans/{sid}").status_code == 403  # no client header
        assert client.delete(f"/api/scans/{sid}", headers=hdr).status_code == 200
        assert client.get(f"/api/scans/{sid}").status_code == 404
        assert client.delete(f"/api/scans/{sid}", headers=hdr).status_code == 404
