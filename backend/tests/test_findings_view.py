"""All-scans findings: grouping, open/resolved status, filters and the overview numbers."""
import asyncio
from datetime import datetime, timezone

from fastapi.testclient import TestClient

from app.services import findings_view as fv
from tests.test_js_intel import _db


async def _seed(repo):
    """Two completed deep scans and a later partial one of example.com, plus a quick scan."""
    s1 = await repo.create_scan("example.com", "deep")
    await repo.add_finding(s1, "High", 80, "Fixed bug", "https://a.example.com/x", source="nuclei")
    await repo.add_finding(s1, "Medium", 50, "Still there", "https://a.example.com/y", source="cors_checker")
    await repo.add_finding(s1, "Low", 20, "Dismissed", "https://a.example.com/z", source="correlation")
    await repo.complete_scan(s1)
    s2 = await repo.create_scan("example.com", "deep")
    await repo.add_finding(s2, "medium", 55, "Still there", "https://a.example.com/y", source="cors_checker")
    await repo.add_finding(s2, "Low", 20, "Dismissed", "https://a.example.com/z", source="correlation")
    await repo.complete_scan(s2)
    s3 = await repo.create_scan("example.com", "deep")  # partial: must not resolve "Still there"
    await repo.add_finding(s3, "info", 0, "Inventory", "https://a.example.com", source="nuclei")
    await repo.complete_scan(s3, "partial")
    q = await repo.create_scan("example.com", "quick")  # another profile: must not resolve deep findings
    await repo.complete_scan(q)
    other = await repo.create_scan("other.com", "quick")
    await repo.add_finding(other, "Critical", 100, "Secret", "https://other.com/app.js · AKIA…", source="trufflehog")
    await repo.complete_scan(other)
    dismissed = (await repo.get_findings(s2))[-1]["id"]
    await repo.set_triage(dismissed, "false_positive")
    return s1, s2, s3


def test_grouping_and_status(tmp_path):
    async def go():
        db, repo = await _db(tmp_path)
        s1, s2, s3 = await _seed(repo)
        rows = await fv.grouped(repo)
        await db.close()
        return {r["title"]: r for r in rows}, s1, s2
    rows, s1, s2 = asyncio.run(go())
    assert list(rows) == ["Secret", "Fixed bug", "Still there", "Dismissed", "Inventory"]  # severity order
    assert rows["Fixed bug"]["status"] == "resolved"
    assert rows["Still there"]["status"] == "open" and rows["Still there"]["scans"] == [s1, s2]
    assert rows["Still there"]["severity"] == "Medium" and rows["Still there"]["score"] == 55  # newest occurrence
    assert rows["Dismissed"]["status"] == "false_positive"
    assert rows["Inventory"]["severity"] == "Info" and rows["Inventory"]["status"] == "open"
    assert rows["Secret"]["category"] == "Secrets" and rows["Fixed bug"]["category"] == "Vulnerabilities"
    assert rows["Still there"]["first_seen"] < rows["Still there"]["last_seen"]


def test_every_kind_of_scan_must_drop_it(tmp_path):
    """Reported by deep and quick scans; a later deep scan without it isn't enough while quick still sees it."""
    async def go():
        db, repo = await _db(tmp_path)
        d1 = await repo.create_scan("example.com", "deep")
        await repo.add_finding(d1, "High", 80, "Bug", "https://a.example.com/x", source="nuclei")
        await repo.complete_scan(d1)
        q1 = await repo.create_scan("example.com", "quick")
        await repo.add_finding(q1, "High", 80, "Bug", "https://a.example.com/x", source="nuclei")
        await repo.complete_scan(q1)
        d2 = await repo.create_scan("example.com", "deep")
        await repo.complete_scan(d2)
        first = (await fv.grouped(repo))[0]
        q2 = await repo.create_scan("example.com", "quick")
        await repo.complete_scan(q2)
        second = (await fv.grouped(repo))[0]
        when = (await repo.get_scan(q2))["started_at"]
        await db.close()
        return first, second, when
    first, second, when = asyncio.run(go())
    assert first["status"] == "open" and first["resolved_at"] is None
    assert second["status"] == "resolved" and second["resolved_at"] == when  # the later of the two drops


def test_overview_numbers(tmp_path):
    async def go():
        db, repo = await _db(tmp_path)
        await _seed(repo)
        data = fv.overview(await fv.grouped(repo), [dict(s) for s in await repo.list_scans()], 30)
        await db.close()
        return data
    o = asyncio.run(go())
    assert o["open"] == 3 and o["critical_high"] == 1
    assert o["open_by_severity"] == {"Critical": 1, "High": 0, "Medium": 1, "Low": 0, "Info": 1}
    assert o["resolved_in_period"] == 1 and o["new_in_period"] == 5
    assert o["age"]["0-7d"] == 3
    assert [t["target"] for t in o["targets"]] == ["other.com", "example.com"]  # Critical first

    assert o["scans"] == {"total": 5, "running": 0, "problems": 1}


def test_age_buckets():
    now = datetime(2026, 11, 28, tzinfo=timezone.utc)
    rows = [{"status": "open", "severity": "Low", "category": "Other", "target": "t", "first_seen": f,
             "last_seen": f} for f in ("2026-11-27T00:00:00+00:00", "2026-11-01T00:00:00+00:00",
                                       "2026-09-15T00:00:00+00:00", "2025-01-01T00:00:00+00:00")]
    assert fv.overview(rows, [], 30, now)["age"] == {"0-7d": 1, "7-30d": 1, "30-90d": 1, "90d+": 1}


def test_api_filters(tmp_path, monkeypatch):
    async def seed():
        db, repo = await _db(tmp_path)
        await _seed(repo)
        await db.close()
    asyncio.run(seed())  # same file the app opens below
    import app.main as main
    monkeypatch.setattr(main, "DB_PATH", str(tmp_path / "t.db"))
    monkeypatch.delenv("AUTOREC_API_TOKEN", raising=False)
    with TestClient(main.app, base_url="http://127.0.0.1") as client:
        get = lambda url: client.get(url, headers={"X-AutoRec-Client": "t"})
        assert get("/api/findings").json()["total"] == 5
        assert [r["title"] for r in get("/api/findings?status=open").json()["rows"]] == ["Secret", "Still there", "Inventory"]
        assert get("/api/findings?status=dismissed").json()["total"] == 1
        assert get("/api/findings?target=other&q=secret").json()["total"] == 1
        assert get("/api/findings?category=Vulnerabilities&severity=High").json()["rows"][0]["status"] == "resolved"
        assert get("/api/findings?status=nope").status_code == 422
        assert get("/api/findings?severity=high").json()["total"] == 1  # any case
        assert get("/api/findings?severity=huge").status_code == 422
        assert get("/api/findings?category=nope").status_code == 422
        assert get("/api/overview?days=7").json()["open"] == 3


def test_info_only_target_is_not_listed():
    rows = [{"status": "open", "severity": "Info", "category": "Other", "target": "quiet.com",
             "first_seen": "2026-11-27T00:00:00+00:00", "last_seen": "2026-11-27T00:00:00+00:00"}]
    assert fv.overview(rows, [], 30)["targets"] == []


def test_old_url_guesses_are_read_with_todays_rules(tmp_path):
    """Scans before the scoring fix stored URL keyword matches as High; they must not count as High now."""
    async def go():
        db, repo = await _db(tmp_path)
        sid = await repo.create_scan("example.com", "deep")
        await repo.add_finding(sid, "High", 90, "Backup File Exposure", "https://a.example.com/admin/backup/list/")
        await repo.add_finding(sid, "Critical", 100, "Environment File Exposure", "https://a.example.com/.env")
        await repo.add_finding(sid, "High", 80, "CORS Misconfiguration", "https://a.example.com/x", source="cors_checker")
        rows = {r["title"]: r for r in await fv.grouped(repo)}
        await db.close()
        return rows
    rows = asyncio.run(go())
    assert (rows["Backup File Exposure"]["severity"], rows["Backup File Exposure"]["score"]) == ("Low", 45)
    assert rows["Environment File Exposure"]["severity"] == "Medium"
    assert rows["CORS Misconfiguration"]["severity"] == "High"  # checked findings keep theirs


def test_scan_list_counts(tmp_path, monkeypatch):
    async def seed():
        db, repo = await _db(tmp_path)
        a = await repo.create_scan("example.com", "deep")
        await repo.add_url(a, "https://example.com/a")
        await repo.add_url(a, "https://example.com/b")
        await repo.add_finding(a, "High", 80, "x", "1")
        await repo.add_finding(a, "info", 0, "y", "2")
        await repo.add_finding(a, "Info", 0, "z", "3")
        await repo.create_scan("other.com", "quick")
        await db.close()
    asyncio.run(seed())
    import app.main as main
    monkeypatch.setattr(main, "DB_PATH", str(tmp_path / "t.db"))
    monkeypatch.delenv("AUTOREC_API_TOKEN", raising=False)
    with TestClient(main.app, base_url="http://127.0.0.1") as client:
        rows = client.get("/api/scans?counts=true", headers={"X-AutoRec-Client": "t"}).json()
        plain = client.get("/api/scans", headers={"X-AutoRec-Client": "t"}).json()
    by = {r["target"]: r for r in rows}
    assert by["example.com"]["urls"] == 2 and by["example.com"]["findings"] == {"high": 1, "info": 2}
    assert by["other.com"]["urls"] == 0 and by["other.com"]["findings"] == {}
    assert "urls" not in plain[0]  # unchanged without the flag
