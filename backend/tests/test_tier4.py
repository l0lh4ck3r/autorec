"""Tier 4: the finding validator (against local fake targets), the triage and
validate API routes, and the MCP server end to end over stdio."""
import asyncio
import json
import os
import socket
import subprocess
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from types import SimpleNamespace

import httpx
import pytest

from app.api.scans import get_triage
from app.core.program import Program
from app.core.toolrunner import ToolResult
from app.db.database import Database
from app.db.repository import Repository
from app.services import validator

BACKEND = Path(__file__).resolve().parents[1]
# A made-up key, split so no complete key appears in the source (secret scanners would flag it).
KEY_JS = 'const k = "AKIA' + 'T4SQPRXJ7WVN2KMH";'


class Target(BaseHTTPRequestHandler):
    """Fake target. soft404=True answers 200 with one page for every path."""
    soft404 = False

    def log_message(self, *a):
        pass

    def _send(self, code, body, headers=()):
        self.send_response(code)
        for k, v in headers:
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(body.encode())

    def do_GET(self):
        if self.soft404:
            return self._send(200, "<html>welcome to our site</html>" * 20)
        routes = {
            "/.git/config": (200, "[core]\n\trepositoryformatversion = 0\n"),
            "/app.js": (200, KEY_JS),
            "/old.js": (200, "const k = process.env.KEY;"),
            "/api": (200, "{}", [("Access-Control-Allow-Origin", self.headers.get("Origin", ""))]),
            "/fixed": (200, "{}", [("Access-Control-Allow-Origin", "https://trusted.example.com")]),
            "/bucket": (403, "AccessDenied"),
        }
        code, body, *hdrs = routes.get(self.path, (404, "not found"))
        self.seen = getattr(Target, "seen", [])
        Target.seen = self.seen + [dict(self.headers)]
        self._send(code, body, hdrs[0] if hdrs else ())


def _serve(soft404=False):
    handler = type("H", (Target,), {"soft404": soft404})
    srv = ThreadingHTTPServer(("127.0.0.1", 0), handler)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return srv, f"http://127.0.0.1:{srv.server_port}"


@pytest.fixture(scope="module")
def target():
    srv, url = _serve()
    soft, soft_url = _serve(soft404=True)
    yield url, soft_url
    srv.shutdown()
    soft.shutdown()


# The fake targets run on 127.0.0.1, which is only in scope when listed explicitly.
PROGRAM = Program(target="example.com", in_scope=["example.com", "*.example.com", "127.0.0.1"],
                  headers={"X-Bug-Bounty": "alice"})


def _check(source, evidence, program=PROGRAM, template=None):
    return asyncio.run(validator.check({"source": source, "evidence": evidence, "template": template}, program))


def test_exposed_file_still_served(target):
    url, _ = target
    r = _check("correlation", f"{url}/.git/config")
    assert r["verdict"] == "confirmed", r
    assert Target.seen[-1].get("X-Bug-Bounty") == "alice"  # program headers sent


def test_gone_file(target):
    url, _ = target
    assert _check("correlation", f"{url}/.env")["verdict"] == "not_reproduced"


def test_soft_404_is_not_a_finding(target):
    _, soft = target
    r = _check("correlation", f"{soft}/.git/config")
    assert r["verdict"] == "not_reproduced" and "soft 404" in r["note"]


def test_httpx_line_evidence(target):
    url, _ = target
    assert _check("correlation", f"{url}/.git/config [200] [Index] [nginx]")["verdict"] == "confirmed"


def test_cors(target):
    url, _ = target
    assert _check("cors_checker", f"{url}/api reflects arbitrary Origin (ACAO=x, credentials=True)")["verdict"] == "confirmed"
    r = _check("cors_checker", f"{url}/fixed reflects arbitrary Origin")
    assert r["verdict"] == "not_reproduced" and "trusted.example.com" in r["note"]


def test_secret_still_in_file(target):
    url, _ = target
    assert _check("trufflehog", f"{url}/app.js · AKIA…2KMH")["verdict"] == "confirmed"
    assert _check("trufflehog", f"{url}/old.js · AKIA…2KMH")["verdict"] == "not_reproduced"
    assert _check("trufflehog", f"{url}/app.js · ****")["verdict"] == "unverifiable"


def test_bucket_status(target):
    url, _ = target
    assert _check("cloud_bucket_enum", f"{url}/bucket (HTTP 403)")["verdict"] == "confirmed"
    assert _check("cloud_bucket_enum", f"{url}/bucket (HTTP 200)")["verdict"] == "not_reproduced"


def test_unreachable_host():
    r = _check("correlation", "http://127.0.0.1:9/.env")  # discard port, nothing listens
    assert r["verdict"] == "not_reproduced" and "request failed" in r["note"]


@pytest.mark.parametrize("source,evidence,program,reason", [
    ("asn_discovery", "AS13335 (Cloudflare)", PROGRAM, "not tied to a live URL"),
    ("correlation", "no url here", PROGRAM, "no URL"),
    ("correlation", "https://evil.org/.env", PROGRAM, "out of scope"),
    ("correlation", "https://api.example.com/.env",
     Program(target="example.com", in_scope=["*.example.com"], active_allowed=False), "forbids active"),
])
def test_unverifiable(source, evidence, program, reason):
    r = _check(source, evidence, program)
    assert r["verdict"] == "unverifiable" and reason in r["note"]


def test_nuclei_rerun(monkeypatch):
    calls = []

    def fake(stdout):
        async def run(argv, **kw):
            calls.append(argv)
            return ToolResult(cmd=argv, returncode=0, stdout="", stderr="", stdout_lines=stdout)
        return run
    monkeypatch.setattr(validator.ToolRunner, "run", fake(['{"template-id": "git-config"}']))
    r = _check("nuclei", "https://api.example.com/.git/config", template="git-config")
    assert r["verdict"] == "confirmed"
    assert calls[0][calls[0].index("-id") + 1] == "git-config" and "X-Bug-Bounty: alice" in calls[0]
    monkeypatch.setattr(validator.ToolRunner, "run", fake([]))
    assert _check("nuclei", "https://api.example.com/x", template="t")["verdict"] == "not_reproduced"
    assert _check("nuclei", "https://api.example.com/x")["verdict"] == "unverifiable"


def test_validate_finding_stores_verdict(tmp_path, target):
    url, _ = target

    async def go():
        db = await Database(str(tmp_path / "t.db")).connect()
        repo = Repository(db)
        sid = await repo.create_scan("example.com", "quick")
        await repo.add_finding(sid, "Critical", 100, "Exposed Git Repository", f"{url}/.git/config")
        (tmp_path / "example.com.yaml").write_text("in_scope: [example.com, '*.example.com', 127.0.0.1]")
        out = await validator.validate_finding(repo, 1, tmp_path)
        row = await repo.get_finding(1)
        with pytest.raises(LookupError):
            await validator.validate_finding(repo, 99, tmp_path)
        await db.close()
        return out, row
    out, row = asyncio.run(go())
    assert out["verdict"] == "confirmed" and row["validation"] == "confirmed"


def test_triage_groups_by_title(tmp_path):
    async def go():
        db = await Database(str(tmp_path / "t.db")).connect()
        repo = Repository(db)
        sid = await repo.create_scan("example.com", "quick")
        for i in range(5):
            await repo.add_finding(sid, "Medium", 50, "Administrative Interface Found", f"https://a{i}.example.com/admin")
        await repo.add_finding(sid, "Critical", 100, "Exposed Git Repository", "https://x.example.com/.git/config")
        req = SimpleNamespace(app=SimpleNamespace(state=SimpleNamespace(db=db)))
        rows = await get_triage(req, sid, limit=10)
        await db.close()
        return rows
    rows = asyncio.run(go())
    assert [(r["title"], r["similar"]) for r in rows] == [
        ("Exposed Git Repository", 0), ("Administrative Interface Found", 4)]


# ---------------- end to end: uvicorn API + MCP server over stdio ----------------

def _free_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def test_mcp_end_to_end(tmp_path, target):
    from mcp import ClientSession
    from mcp.client.stdio import StdioServerParameters, stdio_client

    url, soft = target
    db_path, programs = tmp_path / "e2e.db", tmp_path / "programs"
    programs.mkdir()
    (programs / "example.com.yaml").write_text("in_scope: [example.com, '*.example.com', 127.0.0.1]")

    async def seed():
        db = await Database(str(db_path)).connect()
        repo = Repository(db)
        sid = await repo.create_scan("example.com", "quick")
        await repo.add_finding(sid, "Critical", 100, "Exposed Git Repository", f"{url}/.git/config")
        await repo.add_finding(sid, "High", 80, "Spring Boot Actuator Exposed", f"{soft}/actuator/env")
        await repo.add_finding(sid, "Info", 10, "ASN / Prefix Range Identified", "AS13335 (Cloudflare)", "asn_discovery")
        await repo.complete_scan(sid)
        await db.close()
    asyncio.run(seed())

    port = _free_port()
    env = {**os.environ, "AUTOREC_DB_PATH": str(db_path), "AUTOREC_PROGRAMS_DIR": str(programs),
           "AUTOREC_OUTPUT_DIR": str(tmp_path / "out")}
    api = subprocess.Popen([sys.executable, "-m", "uvicorn", "app.main:app", "--port", str(port)],
                           cwd=BACKEND, env=env, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    try:
        for _ in range(100):
            try:
                httpx.get(f"http://127.0.0.1:{port}/api/health", timeout=1)
                break
            except httpx.HTTPError:
                time.sleep(0.1)

        async def drive():
            params = StdioServerParameters(command=sys.executable, args=["-m", "app.mcp_server"], cwd=str(BACKEND),
                                           env={**env, "AUTOREC_API_URL": f"http://127.0.0.1:{port}"})
            async with stdio_client(params) as (read, write), ClientSession(read, write) as s:
                await s.initialize()
                prompt = await s.get_prompt("triage_scan", {"scan_id": "1"})
                res = await s.call_tool("get_triage", {"scan_id": 1})
                triage = [json.loads(c.text) for c in res.content]  # lists come back one block per item
                verdicts = {}
                for f in triage:
                    res = await s.call_tool("validate_finding", {"finding_id": f["id"]})
                    verdicts[f["title"]] = json.loads(res.content[0].text)["verdict"]
                missing = await s.call_tool("get_scan", {"scan_id": 999})
                return prompt, verdicts, missing
        prompt, verdicts, missing = asyncio.run(drive())
    finally:
        api.terminate()
        api.wait(timeout=10)

    assert "validate_finding" in prompt.messages[0].content.text
    assert verdicts == {"Exposed Git Repository": "confirmed",
                        "Spring Boot Actuator Exposed": "not_reproduced",
                        "ASN / Prefix Range Identified": "unverifiable"}
    assert missing.isError and "404" in missing.content[0].text
