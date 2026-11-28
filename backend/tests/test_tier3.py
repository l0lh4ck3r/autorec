"""Tier 3: program schedule/webhook fields, scheduler timing, interrupted-scan
cleanup, diff alerts and webhook shapes, and the assets API `new` flag."""
import asyncio
import json
from datetime import datetime, timedelta, timezone
from types import SimpleNamespace

import httpx
import pytest

from app.api.scans import get_assets
from app.core.eventbus import EventBus
from app.core.program import Program, load_program
from app.db.database import Database
from app.db.repository import Repository
from app.services import notifier, scheduler


async def _repo(tmp_path):
    db = await Database(str(tmp_path / "t.db")).connect()
    return db, Repository(db)


def _program_file(dir_, target, body):
    (dir_ / f"{target}.yaml").write_text(body)


# ---------------- program fields ----------------

def test_schedule_and_webhook_fields(tmp_path):
    _program_file(tmp_path, "example.com", "rescan_hours: 24\nrescan_profile: passive\n"
                                           "webhook: https://hooks.slack.com/services/T/B/x\n")
    p = load_program("example.com", tmp_path)
    assert (p.rescan_hours, p.rescan_profile, p.webhook) == (24, "passive", "https://hooks.slack.com/services/T/B/x")


@pytest.mark.parametrize("bad", ["webhook: http://plain.example/hook", "rescan_hours: -1"])
def test_bad_schedule_fields_rejected(tmp_path, bad):
    _program_file(tmp_path, "example.com", bad)
    with pytest.raises(ValueError):
        load_program("example.com", tmp_path)


# ---------------- scheduler ----------------

def test_due_programs(tmp_path):
    progs = tmp_path / "programs"
    progs.mkdir()
    _program_file(progs, "never.com", "rescan_hours: 24")
    _program_file(progs, "fresh.com", "rescan_hours: 24")
    _program_file(progs, "stale.com", "rescan_hours: 24")
    _program_file(progs, "busy.com", "rescan_hours: 24")
    _program_file(progs, "manual.com", "rate_limit: 5")            # no schedule
    _program_file(progs, "broken.com", "rescan_hours: soon")       # invalid -> skipped
    _program_file(progs, "bad target!", "rescan_hours: 1")         # invalid name -> skipped

    async def go():
        db, repo = await _repo(tmp_path)
        for t in ("fresh.com", "stale.com", "busy.com"):
            await repo.create_scan(t, "quick")
        await repo.complete_scan(1)
        await repo.complete_scan(2)
        old = (datetime.now(timezone.utc) - timedelta(hours=25)).isoformat()
        await db.execute("UPDATE scans SET started_at = ? WHERE target = 'stale.com'", (old,))
        due = await scheduler.due_programs(repo, progs)
        await db.close()
        return sorted(p.target for p in due)
    assert asyncio.run(go()) == ["never.com", "stale.com"]


def test_run_due_starts_scans_with_profile(tmp_path, monkeypatch):
    progs = tmp_path / "programs"
    progs.mkdir()
    _program_file(progs, "example.com", "rescan_hours: 6\nrescan_profile: passive")
    calls = []

    async def fake_run_scan(**kw):
        calls.append(kw)
    monkeypatch.setattr(scheduler, "run_scan", fake_run_scan)

    async def go():
        db, repo = await _repo(tmp_path)
        started = await scheduler.run_due(repo, progs)
        scan = await repo.get_scan(started[0])
        await db.close()
        return started, scan["profile"]
    started, profile = asyncio.run(go())
    assert len(started) == 1 and profile == "passive"
    assert calls[0]["target"] == "example.com" and calls[0]["profile"] == "passive"


def test_mark_interrupted(tmp_path):
    async def go():
        db, repo = await _repo(tmp_path)
        a = await repo.create_scan("example.com", "quick")
        b = await repo.create_scan("example.com", "quick")
        await repo.complete_scan(b)
        n = await repo.mark_interrupted()
        row = await repo.get_scan(a)
        await db.close()
        return n, row["status"], row["error"]
    n, status, error = asyncio.run(go())
    assert n == 1 and status == "failed" and "interrupted" in error


# ---------------- alerts ----------------

async def _two_scans(repo):
    a = await repo.create_scan("example.com", "quick")
    await repo.add_asset(a, "resolved_host", "api.example.com")
    await repo.add_finding(a, "High", 80, "Old finding", "https://api.example.com/x")
    await repo.complete_scan(a)
    b = await repo.create_scan("example.com", "quick")
    await repo.add_asset(b, "resolved_host", "api.example.com")
    await repo.add_asset(b, "resolved_host", "new.example.com")
    await repo.add_asset(b, "subdomain", "junk123.example.com")    # never alerted
    await repo.add_asset(b, "open_port", "new.example.com:8443")
    await repo.add_finding(b, "High", 80, "Old finding", "https://api.example.com/x")
    await repo.add_finding(b, "Critical", 100, "Exposed Git Repository", "https://new.example.com/.git/")
    await repo.add_finding(b, "Low", 20, "Login Portal Found", "https://new.example.com/login")  # below 70
    await repo.add_technology(b, "https://new.example.com", "Jenkins")
    await repo.complete_scan(b, "partial")
    return a, b


def test_build_alert_reports_only_new_signal(tmp_path):
    async def go():
        db, repo = await _repo(tmp_path)
        a, b = await _two_scans(repo)
        scan, prev = await repo.get_scan(b), await repo.get_previous_scan("example.com", b)
        text = await notifier.build_alert(repo, scan, prev)
        again = await notifier.build_alert(repo, await repo.get_scan(a), None)
        await db.close()
        return prev["id"], text, again
    prev_id, text, baseline = asyncio.run(go())
    assert prev_id == 1 and "new since #1" in text
    assert "Exposed Git Repository" in text and "Old finding" not in text and "Login Portal" not in text
    assert "resolved_host: new.example.com" in text and "open_port: new.example.com:8443" in text
    assert "api.example.com" not in text.split("New live")[1].split("New tech")[0]
    assert "junk123" not in text and "Jenkins" in text
    assert baseline.startswith("AutoRec · example.com · scan #1") and "Baseline scan: 1 live" in baseline


def test_build_alert_nothing_new_is_silent(tmp_path):
    async def go():
        db, repo = await _repo(tmp_path)
        for _ in range(2):
            s = await repo.create_scan("example.com", "quick")
            await repo.add_asset(s, "resolved_host", "api.example.com")
            await repo.complete_scan(s)
        text = await notifier.build_alert(repo, await repo.get_scan(2), await repo.get_scan(1))
        await db.close()
        return text
    assert asyncio.run(go()) is None


def test_alert_is_truncated_for_discord():
    assert notifier.MAX_CHARS < 2000
    lines = notifier._section("New findings", [f"x{i}" * 50 for i in range(30)])
    assert len(lines) == 1 + notifier.MAX_ITEMS + 1 and lines[-1].endswith("+20 more")


def test_webhook_shapes():
    assert notifier.webhook_request("https://discord.com/api/webhooks/1/abc", "hi") == \
        ("https://discord.com/api/webhooks/1/abc", {"content": "hi"})
    assert notifier.webhook_request("https://hooks.slack.com/services/T/B/x", "hi")[1] == {"text": "hi"}
    url, body = notifier.webhook_request("https://api.telegram.org/bot123:ABC/sendMessage?chat_id=-1001", "hi")
    assert url == "https://api.telegram.org/bot123:ABC/sendMessage" and body == {"chat_id": "-1001", "text": "hi"}


def _mock_http(monkeypatch, handler):
    real = httpx.AsyncClient
    monkeypatch.setattr(notifier.httpx, "AsyncClient",
                        lambda **kw: real(transport=httpx.MockTransport(handler), **kw))


def test_notify_scan_posts(tmp_path, monkeypatch):
    sent = []

    def handler(request):
        sent.append((str(request.url), json.loads(request.content)))
        return httpx.Response(204)
    _mock_http(monkeypatch, handler)
    program = Program(target="example.com", in_scope=["example.com"], webhook="https://discord.com/api/webhooks/1/abc")

    async def go():
        db, repo = await _repo(tmp_path)
        _, b = await _two_scans(repo)
        bus = EventBus()
        ok = await notifier.notify_scan(repo, b, program, bus)
        await db.close()
        return ok, [e["event"] for e in bus.events]
    ok, events = asyncio.run(go())
    assert ok and events == ["notify_sent"]
    assert sent[0][0] == "https://discord.com/api/webhooks/1/abc" and "Exposed Git" in sent[0][1]["content"]


def test_notify_failure_never_raises_or_leaks_url(tmp_path, monkeypatch):
    _mock_http(monkeypatch, lambda r: httpx.Response(500))
    secret_url = "https://hooks.slack.com/services/T000/B000/SECRETTOKEN"
    program = Program(target="example.com", in_scope=["example.com"], webhook=secret_url)

    async def go():
        db, repo = await _repo(tmp_path)
        _, b = await _two_scans(repo)
        bus = EventBus()
        ok = await notifier.notify_scan(repo, b, program, bus)
        await db.close()
        return ok, bus.events
    ok, events = asyncio.run(go())
    assert not ok and events[0]["event"] == "notify_failed"
    assert "SECRETTOKEN" not in json.dumps(events)


def test_no_webhook_no_request(tmp_path, monkeypatch):
    _mock_http(monkeypatch, lambda r: pytest.fail("should not send"))
    program = Program(target="example.com", in_scope=["example.com"])
    assert asyncio.run(notifier.notify_scan(None, 1, program, EventBus())) is False


# ---------------- assets API ----------------

def test_assets_api_marks_new(tmp_path):
    async def go():
        db, repo = await _repo(tmp_path)
        a, b = await _two_scans(repo)
        req = SimpleNamespace(app=SimpleNamespace(state=SimpleNamespace(db=db)))
        first = await get_assets(req, a)
        second = await get_assets(req, b)
        await db.close()
        return first, {r["asset_value"]: r["new"] for r in second}
    first, second = asyncio.run(go())
    assert not any(r["new"] for r in first)  # baseline: nothing flagged
    assert second == {"api.example.com": False, "new.example.com": True,
                      "junk123.example.com": True, "new.example.com:8443": True}
