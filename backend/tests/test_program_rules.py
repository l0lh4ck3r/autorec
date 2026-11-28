"""Program rules reach every tool (or the tool is skipped), and IP targets are scoped safely.
Every tool and HTTP call is faked: no network."""
import asyncio
from pathlib import Path

import pytest

from app.core.context import ScanContext
from app.core.eventbus import EventBus
from app.core.program import Program, load_program
from app.core.toolrunner import ToolResult
from app.db.database import Database
from app.db.repository import Repository
from app.modules import git_dumper, tls_audit, wafw00f
from app.scan_options import group_urls, program_target_for


def _run(tmp_path, module, monkeypatch, py_module, returncode=0, **program):
    """Runs one module with a fake tool. Returns (calls, context, events, finding titles)."""
    (tmp_path / "http").mkdir()
    (tmp_path / "http" / "alive_urls.txt").write_text("https://a.example.com")
    (tmp_path / "dns").mkdir()
    (tmp_path / "dns" / "resolved.txt").write_text("a.example.com")
    calls = []

    async def fake_run(argv, **kw):
        call = {"argv": argv}
        if argv[0] == "wafw00f" and "-H" in argv:
            call["headers_file"] = Path(argv[argv.index("-H") + 1])
            call["headers_text"] = call["headers_file"].read_text()
        calls.append(call)
        return ToolResult(cmd=argv, returncode=returncode, stdout="", stderr="", stdout_lines=[])
    monkeypatch.setattr(py_module.ToolRunner, "run", fake_run)

    async def go():
        db = await Database(str(tmp_path / "t.db")).connect()
        try:
            repo = Repository(db)
            sid = await repo.create_scan("example.com", "deep")
            bus = EventBus()
            ctx = ScanContext(target="example.com", profile="deep", workspace=tmp_path, repository=repo,
                              eventbus=bus, scan_id=sid,
                              program=Program(target="example.com", in_scope=["*.example.com"], **program))
            await module.run(ctx)
            return calls, ctx, bus.events, [f["title"] for f in await repo.get_findings(sid)]
        finally:
            await db.close()
    return asyncio.run(go())


def _warnings(events):
    return " ".join(e["payload"]["message"] for e in events if e["event"] == "module_warning")


# ---------------- wafw00f: no rate limit option ----------------

def test_wafw00f_is_skipped_under_a_rate_limit(tmp_path, monkeypatch):
    calls, _, events, _ = _run(tmp_path, wafw00f.Wafw00fModule(), monkeypatch, wafw00f, rate_limit=5)
    assert calls == [] and "rate_limit" in _warnings(events)


def test_wafw00f_sends_program_headers_without_following_redirects(tmp_path, monkeypatch):
    calls, *_ = _run(tmp_path, wafw00f.Wafw00fModule(), monkeypatch, wafw00f,
                     headers={"X-Bug-Bounty": "me"})
    assert "X-Bug-Bounty: me\n" in calls[0]["headers_text"] and "User-Agent: AutoRec" in calls[0]["headers_text"]
    assert "-r" in calls[0]["argv"]  # headers must not travel to wherever a redirect points
    assert not calls[0]["headers_file"].exists()  # it can hold session cookies


@pytest.mark.parametrize("headers", [{"Referer": "https://example.com/"}, {"user-agent": "me"}])
def test_wafw00f_is_skipped_when_it_cannot_send_a_header(tmp_path, monkeypatch, headers):
    calls, _, events, _ = _run(tmp_path, wafw00f.Wafw00fModule(), monkeypatch, wafw00f, headers=headers)
    assert calls == [] and "header" in _warnings(events)


# ---------------- tlsx ----------------

def test_tlsx_follows_the_rate_limit(tmp_path, monkeypatch):
    calls, *_ = _run(tmp_path, tls_audit.TlsAuditModule(), monkeypatch, tls_audit, rate_limit=3)
    argv = calls[0]["argv"]
    assert argv[argv.index("-c") + 1] == "1" and argv[argv.index("-delay") + 1] == "334ms"  # rounded up


def test_tlsx_is_unchanged_without_a_rate_limit(tmp_path, monkeypatch):
    calls, *_ = _run(tmp_path, tls_audit.TlsAuditModule(), monkeypatch, tls_audit)
    assert "-c" not in calls[0]["argv"] and "-delay" not in calls[0]["argv"]


# ---------------- git-dumper ----------------

def _exposed_git(monkeypatch):
    async def fake_get(client, url, **kw):
        return type("R", (), {"status_code": 200, "text": "ref: refs/heads/main"})()
    monkeypatch.setattr(git_dumper, "get_capped", fake_get)


def test_git_dumper_sends_program_headers(tmp_path, monkeypatch):
    _exposed_git(monkeypatch)
    calls, *_ = _run(tmp_path, git_dumper.GitDumperModule(), monkeypatch, git_dumper,
                     headers={"X-Bug-Bounty": "me"})
    argv = next(c["argv"] for c in calls if c["argv"][0] == "git-dumper")
    sent = [argv[i + 1] for i, a in enumerate(argv) if a == "-H"]
    assert "X-Bug-Bounty=me" in sent and any(h.startswith("User-Agent=AutoRec") for h in sent)


def test_git_dumper_reports_but_does_not_download_under_a_rate_limit(tmp_path, monkeypatch):
    _exposed_git(monkeypatch)
    calls, _, events, findings = _run(tmp_path, git_dumper.GitDumperModule(), monkeypatch, git_dumper,
                                      rate_limit=5)
    assert calls == [] and findings == ["Exposed .git directory"] and "rate_limit" in _warnings(events)


def test_git_dumper_failure_marks_the_scan_partial(tmp_path, monkeypatch):
    _exposed_git(monkeypatch)
    _, ctx, _, _ = _run(tmp_path, git_dumper.GitDumperModule(), monkeypatch, git_dumper, returncode=2)
    assert "git-dumper exited with code 2" in ctx.degraded["git_dumper"]


# ---------------- IP targets ----------------

def test_ip_urls_are_grouped_by_the_whole_address():
    assert program_target_for("93.184.216.34") == "93.184.216.34"
    assert len(group_urls(["http://93.184.216.34/", "http://8.8.216.34/"])) == 2


@pytest.mark.parametrize("internal", ["127.0.0.1", "192.168.1.1", "10.1.2.3", "169.254.169.254", "100.64.0.1"])
def test_internal_ip_target_is_not_in_scope_by_default(tmp_path, internal):
    assert not load_program(program_target_for(internal), tmp_path).allows(internal)


def test_public_ip_target_and_explicit_internal_scope_still_work(tmp_path):
    public = load_program("93.184.216.34", tmp_path)
    assert public.allows("93.184.216.34") and public.in_scope == ["93.184.216.34"]
    (tmp_path / "10.1.2.3.yaml").write_text('in_scope: ["10.1.2.3"]\n')
    assert load_program("10.1.2.3", tmp_path).allows("10.1.2.3")
