"""New tool modules (JS intel follow-up): nuclei OAST routing, the intrusive
safety class, and the retire.js / nerva / wafw00f / alterx / dalfox / dast
argv + parsing. External binaries are faked, as in test_quickwins."""
import asyncio
import json

import pytest

from app.core.context import ScanContext
from app.core.eventbus import EventBus
from app.core.program import Program, load_program
from app.core.toolrunner import ToolResult
from app.db.database import Database
from app.db.repository import Repository
from app.modules import nerva, retire_js, wafw00f, alterx, dalfox, nuclei_module, common


def _ctx(tmp_path, repo=None, sid=1, **program):
    return ScanContext(target="example.com", profile="deep", workspace=tmp_path, repository=repo,
                       eventbus=EventBus(), scan_id=sid,
                       program=Program(target="example.com", in_scope=["example.com", "*.example.com"], **program))


async def _db(tmp_path):
    db = await Database(str(tmp_path / "t.db")).connect()
    repo = Repository(db)
    return db, repo, await repo.create_scan("example.com", "deep")


def _capture(monkeypatch, target, stdout="", lines=None):
    calls = []

    async def fake_run(argv, **kw):
        calls.append(argv)
        out = stdout if lines is None else "\n".join(lines)
        return ToolResult(cmd=argv, returncode=0, stdout=out, stderr="",
                          stdout_lines=out.splitlines())
    monkeypatch.setattr(target.ToolRunner, "run", fake_run)
    return calls


async def _findings(repo, sid):
    return await repo.get_findings(sid)


# ---------------- intrusive safety class ----------------

def test_intrusive_off_by_default_and_opt_in(tmp_path):
    (tmp_path / "x.yaml").write_text("in_scope: [example.com]\n")
    assert load_program("x", tmp_path).intrusive_allowed is False
    (tmp_path / "y.yaml").write_text("in_scope: [example.com]\nintrusive_allowed: true\n")
    assert load_program("y", tmp_path).intrusive_allowed is True


def test_deep_has_two_intrusive_leaf_modules():
    from app.registry import load_modules
    deep = load_modules("deep")
    intr = [m for m in deep if m.intrusive]
    assert {m.name for m in intr} == {"nuclei_dast", "dalfox"}
    # leaf: nothing depends on them, so dropping them can't stall the engine
    for m in intr:
        assert all(m.name not in other.dependencies for other in deep)


# ---------------- nuclei OAST routing ----------------

def test_nuclei_uses_self_hosted_interactsh(monkeypatch):
    monkeypatch.setenv("AUTOREC_INTERACTSH_SERVER", "https://oast.mine.test")
    monkeypatch.setenv("AUTOREC_INTERACTSH_TOKEN", "tok")
    args = nuclei_module.interactsh_args()
    assert args == ["-iserver", "https://oast.mine.test", "-itoken", "tok"]
    monkeypatch.setenv("AUTOREC_INTERACTSH_SERVER", "off")
    assert nuclei_module.interactsh_args() == ["-ni"]
    monkeypatch.delenv("AUTOREC_INTERACTSH_SERVER", raising=False)
    assert nuclei_module.interactsh_args() == []  # default: public servers, no flag


def test_dast_is_intrusive_and_safe_tags(monkeypatch):
    monkeypatch.delenv("AUTOREC_DAST_TAGS", raising=False)
    m = nuclei_module.NucleiDastModule()
    assert m.intrusive and "-dast" in m.extra_args and "-dut" in m.extra_args
    tags = m.extra_args[m.extra_args.index("-tags") + 1]
    assert "xss" in tags and "sqli" not in tags  # risky classes are opt-in


def test_dast_targets_are_parameterized_urls(tmp_path):
    urls = tmp_path / "urls"; urls.mkdir()
    (urls / "gau.txt").write_text(
        "https://a.example.com/x?id=1\nhttps://a.example.com/x?id=2\nhttps://a.example.com/static/app.js")
    f = nuclei_module.NucleiDastModule()._targets_file(_ctx(tmp_path))
    out = f.read_text().splitlines()
    assert out == ["https://a.example.com/x?id=1"]  # deduped by param names, no-param URL dropped


# ---------------- nerva ----------------

def test_nerva_parses_services(tmp_path, monkeypatch):
    (tmp_path / "ports").mkdir()
    (tmp_path / "ports" / "naabu.txt").write_text("a.example.com:6379")
    rec = {"ip": "203.0.113.7", "port": 6379, "protocol": "redis", "version": "7.2", "transport": "tcp"}
    calls = _capture(monkeypatch, nerva)

    async def fake_ipv4(combos):  # no DNS in tests
        return {"203.0.113.7:6379": "a.example.com:6379"}
    monkeypatch.setattr(nerva, "ipv4_targets", fake_ipv4)

    async def go():
        db, repo, sid = await _db(tmp_path)
        (tmp_path / "services").mkdir(exist_ok=True)
        (tmp_path / "services" / "nerva.jsonl").write_text(json.dumps(rec))
        out = await nerva.NervaModule().run(_ctx(tmp_path, repo, sid))
        assets = await repo.get_assets(sid)
        await db.close()
        return out, assets
    out, assets = asyncio.run(go())
    assert out == {"services": 1}
    svc = [a for a in assets if a["asset_type"] == "service"]
    assert svc[0]["asset_value"] == "a.example.com:6379" and "redis 7.2" in svc[0]["extra"]  # mapped back to the name
    assert "--json" in calls[0] and calls[0][calls[0].index("-l") + 1].endswith("targets.txt")


# ---------------- retire.js ----------------

def test_retire_reports_vulnerable_lib(tmp_path, monkeypatch):
    files = tmp_path / "js" / "files"; files.mkdir(parents=True)
    (files / "app.js").write_text("// jquery")
    report = {"data": [{"file": "app.js", "results": [
        {"component": "jquery", "version": "1.7.2", "vulnerabilities": [
            {"severity": "medium", "identifiers": {"CVE": ["CVE-2012-6708"], "summary": "XSS"}}]}]}]}

    async def fake_run(argv, **kw):
        # retire writes to the --outputpath file
        out = argv[argv.index("--outputpath") + 1]
        from pathlib import Path
        Path(out).write_text(json.dumps(report))
        return ToolResult(cmd=argv, returncode=0, stdout="", stderr="", stdout_lines=[])
    monkeypatch.setattr(retire_js.ToolRunner, "run", fake_run)

    async def go():
        db, repo, sid = await _db(tmp_path)
        out = await retire_js.RetireJsModule().run(_ctx(tmp_path, repo, sid))
        f = await _findings(repo, sid)
        await db.close()
        return out, f
    out, f = asyncio.run(go())
    assert out == {"vulnerable": 1}
    assert f and "jquery" in f[0]["title"] and f[0]["cve"] == "CVE-2012-6708"


# ---------------- wafw00f ----------------

def test_wafw00f_records_detected(tmp_path, monkeypatch):
    (tmp_path / "http").mkdir()
    (tmp_path / "http" / "alive_urls.txt").write_text("https://a.example.com")
    rows = [{"url": "https://a.example.com", "detected": True, "firewall": "Cloudflare",
             "manufacturer": "Cloudflare Inc."},
            {"url": "https://b.example.com", "detected": False}]

    async def fake_run(argv, **kw):
        out = argv[argv.index("-o") + 1]
        from pathlib import Path
        Path(out).write_text(json.dumps(rows))
        return ToolResult(cmd=argv, returncode=0, stdout="", stderr="", stdout_lines=[])
    monkeypatch.setattr(wafw00f.ToolRunner, "run", fake_run)

    async def go():
        db, repo, sid = await _db(tmp_path)
        out = await wafw00f.Wafw00fModule().run(_ctx(tmp_path, repo, sid))
        assets = await repo.get_assets(sid)
        await db.close()
        return out, assets
    out, assets = asyncio.run(go())
    assert out == {"waf": 1}  # only the detected row
    assert any(a["asset_type"] == "waf" and "Cloudflare" in a["extra"] for a in assets)


# ---------------- alterx ----------------

def test_alterx_adds_only_new_in_scope(tmp_path, monkeypatch):
    (tmp_path / "dns").mkdir()
    (tmp_path / "dns" / "resolved.txt").write_text("api.example.com")
    order = {"n": 0}

    async def fake_run(argv, **kw):
        order["n"] += 1
        out = argv[argv.index("-o") + 1]
        from pathlib import Path
        if order["n"] == 1:  # alterx candidates
            Path(out).write_text("api.example.com\ndev-api.example.com\nevil.org")
        else:               # dnsx resolution: only these resolve
            Path(out).write_text("api.example.com\ndev-api.example.com")
        return ToolResult(cmd=argv, returncode=0, stdout="", stderr="", stdout_lines=[])
    monkeypatch.setattr(alterx.ToolRunner, "run", fake_run)

    async def go():
        db, repo, sid = await _db(tmp_path)
        out = await alterx.AlterxModule().run(_ctx(tmp_path, repo, sid))
        assets = await repo.get_assets(sid)
        await db.close()
        return out, assets
    out, assets = asyncio.run(go())
    assert out["added"] == 1  # dev-api is new; api was a seed; evil.org didn't resolve
    assert any(a["asset_value"] == "dev-api.example.com" for a in assets)


# ---------------- dalfox ----------------

def test_dalfox_file_mode_and_parsing(tmp_path, monkeypatch):
    urls = tmp_path / "urls"; urls.mkdir()
    (urls / "gau.txt").write_text("https://a.example.com/s?q=1")
    hit = {"type": "R", "severity": "high", "data": "https://a.example.com/s?q=<script>"}
    calls = []

    async def fake_run(argv, **kw):
        calls.append(argv)
        out = argv[argv.index("-o") + 1]
        from pathlib import Path
        Path(out).write_text(json.dumps(hit))
        return ToolResult(cmd=argv, returncode=0, stdout="", stderr="", stdout_lines=[])
    monkeypatch.setattr(dalfox.ToolRunner, "run", fake_run)

    async def go():
        db, repo, sid = await _db(tmp_path)
        out = await dalfox.DalfoxModule().run(_ctx(tmp_path, repo, sid, rate_limit=5))
        f = await _findings(repo, sid)
        await db.close()
        return out, f
    out, f = asyncio.run(go())
    assert out == {"findings": 1}
    argv = calls[0]
    assert argv[:4] == ["dalfox", "scan", "-i", "file"] and "jsonl" in argv
    assert argv[argv.index("-r") + 1] == "5"
    assert f and "XSS" in f[0]["title"]


# ---------------- vulnx (version -> possible CVEs) ----------------

def test_vulnx_maps_tech_to_product_and_flags(tmp_path, monkeypatch):
    from app.modules import vulnx
    res = {"results": [
        {"cve_id": "CVE-2021-23017", "severity": "high", "epss_score": 0.53, "is_kev": False,
         "is_vkev": False, "is_poc": True, "is_template": False, "name": "nginx - Buffer Overflow"},
        {"cve_id": "CVE-2022-41741", "severity": "high", "epss_score": 0.005, "is_kev": False,
         "is_vkev": False, "is_poc": False, "is_template": False, "name": "NGINX - Memory Corruption"}]}
    calls = _capture(monkeypatch, vulnx, stdout=json.dumps(res))

    async def go():
        db, repo, sid = await _db(tmp_path)
        await repo.add_technology(sid, "https://a.example.com", "Nginx:1.18.0")
        await repo.add_technology(sid, "https://a.example.com", "HSTS")           # no version: skipped
        await repo.add_technology(sid, "https://a.example.com", "MadeUpTech:2.0")  # no CPE: skipped
        out = await vulnx.VulnxModule().run(_ctx(tmp_path, repo, sid))
        f = await _findings(repo, sid)
        await db.close()
        return out, f
    out, f = asyncio.run(go())
    assert len(calls) == 1
    argv = calls[0]
    assert argv[argv.index("-p") + 1] == "f5:nginx" and argv[argv.index("--version") + 1] == "1.18.0"
    assert out == {"lookups": 1, "possible_cves": 2}
    by_title = {x["title"]: x for x in f}
    poc = by_title["Possible CVE-2021-23017 in Nginx 1.18.0 (version match)"]
    assert poc["severity"] == "Medium" and "public PoC" in poc["evidence"]  # high + PoC
    assert by_title["Possible CVE-2022-41741 in Nginx 1.18.0 (version match)"]["severity"] == "Low"
    assert all(not x["cve"] for x in f)  # unconfirmed: kept out of KEV/EPSS re-scoring


# ---------------- waymore (archived JS) ----------------

def test_waymore_index_parsing_and_scope(tmp_path, monkeypatch):
    from app.modules import waymore

    async def fake_run(argv, **kw):
        resp = __import__("pathlib").Path(argv[argv.index("-oR") + 1])
        (resp / "aaa.js").write_text("fetch('/api/old')")
        (resp / "bbb.js").write_text("x")
        (resp / "ccc.html").write_text("<html>")  # waymore's -mt filter leaks pages; dropped here
        (resp / "waymore_index.txt").write_text(
            "ccc,https://web.archive.org/web/20020524041628/http://www.example.com:80/ ,2026-11-26\n"
            "aaa,https://web.archive.org/web/20190101000000/https://app.example.com/main.js ,2026-11-26\n"
            "bbb,https://web.archive.org/web/20190101000000id_/https://cdn.evil.org/x.js ,2026-11-26\n")
        return ToolResult(cmd=argv, returncode=0, stdout="", stderr="", stdout_lines=[])
    monkeypatch.setattr(waymore.ToolRunner, "run", fake_run)
    out = asyncio.run(waymore.WaymoreModule().run(_ctx(tmp_path)))
    assert out == {"archived_js": 1}  # out-of-scope host dropped
    files = tmp_path / "js" / "files"
    assert (files / "wayback_0.js").read_text() == "fetch('/api/old')"
    labels = json.loads((tmp_path / "js" / "labels.json").read_text())
    assert labels == {"wayback_0.js": "https://app.example.com/main.js (Wayback 20190101000000)"}


def test_javascript_waits_for_waymore():
    from app.registry import load_modules
    js = next(m for m in load_modules("deep") if m.name == "javascript")
    assert "waymore" in js.optional_dependencies


# ---------------- graphql-cop ----------------

def test_graphql_cop_excludes_dos_and_parses(tmp_path, monkeypatch):
    from app.modules import graphql_cop
    (tmp_path / "http").mkdir()
    (tmp_path / "http" / "alive_urls.txt").write_text("https://api.example.com")
    out_lines = ["https://api.example.com/ does not seem to be running GraphQL.", json.dumps([
        {"result": True, "title": "Introspection", "severity": "HIGH", "description": "Introspection enabled",
         "curl_verify": "curl ..."},
        {"result": False, "title": "Trace Mode", "severity": "INFO", "description": "x", "curl_verify": ""}])]
    calls = _capture(monkeypatch, graphql_cop, lines=out_lines)

    async def go():
        db, repo, sid = await _db(tmp_path)
        out = await graphql_cop.GraphqlCopModule().run(_ctx(tmp_path, repo, sid))
        f = await _findings(repo, sid)
        await db.close()
        return out, f
    out, f = asyncio.run(go())
    argv = calls[0]
    excluded = argv[argv.index("-e") + 1].split(",")
    assert {"alias_overloading", "batch_query", "directive_overloading", "circular_query_introspection", "field_duplication"} <= set(excluded)
    assert out == {"checked": 1, "issues": 1}  # only result: true counts
    assert f[0]["title"] == "GraphQL: Introspection" and f[0]["severity"] == "High"


# ---------------- bbscope ----------------

def test_bbscope_output_feeds_scope_sync(tmp_path):
    from app.services import scope_sync
    text = ("[INF] polling hackerone\n"
            "*.acme.com\twildcard\thttps://hackerone.com/acme\n"
            "api.acme.com\turl\thttps://hackerone.com/acme\n"
            "com.acme.app\tandroid\thttps://hackerone.com/acme\n"
            "[OOS] blog.acme.com\turl\thttps://hackerone.com/acme\n"
            "*.other.io\twildcard\thttps://hackerone.com/other\n")
    data = scope_sync.parse_bbscope(text, "hackerone")
    assert len(data) == 2
    report = scope_sync.sync(data, "hackerone", "acme", tmp_path)
    assert report["new"] == ["acme.com"]
    import yaml
    prog = yaml.safe_load((tmp_path / "acme.com.yaml").read_text())
    assert prog["in_scope"] == ["*.acme.com", "acme.com", "api.acme.com"]  # android app id dropped
    assert prog["out_of_scope"] == ["blog.acme.com"]
    # a literal backslash-t delimiter (shell `-d '\t'`) parses the same
    assert scope_sync.parse_bbscope(text.replace("\t", "\\t"), "hackerone") == data


# ---------------- dashboard review fixes ----------------

def test_timeout_marks_module_partial(tmp_path, monkeypatch):
    """A tool that runs out of time must not read as a clean "0 found"."""
    (tmp_path / "http").mkdir()
    (tmp_path / "http" / "alive_urls.txt").write_text("https://a.example.com")

    async def fake_run(argv, **kw):
        return ToolResult(cmd=argv, returncode=-9, stdout="", stderr="", timed_out=True, stdout_lines=[])
    monkeypatch.setattr(wafw00f.ToolRunner, "run", fake_run)
    ctx = _ctx(tmp_path)
    asyncio.run(wafw00f.Wafw00fModule().run(ctx))
    assert "timed out after 600s" in ctx.degraded["wafw00f"]


def test_stop_cancels_only_that_scan(tmp_path, monkeypatch):
    """The real run_scan: Stop ends the scan as "stopped" (resumable), kills its
    work, and the caller's task (scheduler loop / request) is not cancelled."""
    from app.core.module import ReconModule
    from app.services import scan_service

    class Slow(ReconModule):
        name, dependencies, timeout = "slow", [], None

        async def run(self, context):
            await asyncio.sleep(3600)
    monkeypatch.setattr(scan_service, "load_modules", lambda profile: [Slow()])
    monkeypatch.setattr(scan_service, "OUTPUT_DIR", str(tmp_path / "out"))

    async def go():
        db, repo, sid = await _db(tmp_path)
        outer = asyncio.create_task(scan_service.run_scan(scan_id=sid, target="example.com",
                                                          profile="quick", repository=repo))
        await asyncio.sleep(0.2)
        assert scan_service.request_stop(sid) is True
        await outer  # returns normally: a CancelledError here would kill the scheduler loop
        row = dict(await repo.get_scan(sid))
        again = scan_service.request_stop(sid)
        await db.close()
        return row, again, outer.cancelled()
    row, again, cancelled = asyncio.run(go())
    assert row["status"] == "stopped" and "Resume" in row["error"]
    assert again is False and cancelled is False


def test_stop_endpoint_marks_queued_scan(tmp_path, monkeypatch):
    from app.services import scan_service

    async def go():
        db, repo, _ = await _db(tmp_path)
        qid = await repo.create_queued_scan("example.com", "quick", {})
        assert scan_service.request_stop(qid) is False  # nothing running for it
        await repo.complete_scan(qid, status="stopped", error=scan_service.STOPPED_MESSAGE)
        claimed = await repo.claim_queued(3)
        await db.close()
        return claimed
    assert asyncio.run(go()) is None  # a stopped queued scan is never started later


def test_schedules_lists_program_timers(tmp_path):
    from app.services import scheduler
    progs = tmp_path / "programs"; progs.mkdir()
    (progs / "example.com.yaml").write_text("rescan_hours: 24\nrescan_profile: deep\ncve_watch_hours: 6\n")
    (progs / "other.org.yaml").write_text("rate_limit: 5\n")  # no timers: not listed

    async def go():
        db, repo, sid = await _db(tmp_path)  # a deep scan of example.com exists
        out = await scheduler.schedules(repo, progs)
        await db.close()
        return out, sid
    out, sid = asyncio.run(go())
    kinds = {r["kind"]: r for r in out}
    assert set(kinds) == {"rescan", "cve_watch"} and all(r["target"] == "example.com" for r in out)
    assert kinds["rescan"]["profile"] == "deep" and kinds["rescan"]["last_scan"]["id"] == sid
    assert kinds["rescan"]["next_due"] and kinds["cve_watch"]["last_scan"] is None


def test_failed_module_explains_partial_scan(tmp_path, monkeypatch):
    """A module that fails outright makes the scan partial AND says why."""
    from app.core.module import ReconModule
    from app.services import scan_service

    class Broken(ReconModule):
        name, dependencies = "broken", []

        async def run(self, context):
            raise RuntimeError("boom")
    monkeypatch.setattr(scan_service, "load_modules", lambda profile: [Broken()])
    monkeypatch.setattr(scan_service, "OUTPUT_DIR", str(tmp_path / "out"))

    async def go():
        db, repo, sid = await _db(tmp_path)
        await scan_service.run_scan(scan_id=sid, target="example.com", profile="quick", repository=repo)
        row = dict(await repo.get_scan(sid))
        await db.close()
        return row
    row = asyncio.run(go())
    assert row["status"] == "partial" and "broken: failed:" in row["error"] and "boom" in row["error"]
