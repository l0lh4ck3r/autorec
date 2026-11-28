"""Finding triage that survives rescans, and the optional API token."""
import asyncio
from contextlib import asynccontextmanager

import pytest
from starlette.websockets import WebSocketDisconnect

from app.db.database import Database
from app.db.repository import Repository
from app.services import notifier, trackers


@asynccontextmanager
async def _db(tmp_path):
    db = await Database(str(tmp_path / "t.db")).connect()
    try:
        yield Repository(db)
    finally:
        await db.close()


async def _scan(repo, target="example.com"):
    sid = await repo.create_scan(target, "quick")
    await repo.add_finding(sid, "High", 80, "Exposed .git directory", "https://a.example.com/.git/")
    await repo.complete_scan(sid)
    return sid


def test_triage_follows_the_same_finding_across_scans_of_a_target(tmp_path):
    async def go():
        async with _db(tmp_path) as repo:
            first = await _scan(repo)
            finding = (await repo.get_findings(first))[0]
            assert await repo.set_triage(finding["id"], "false_positive") is True
            second, other = await _scan(repo), await _scan(repo, "other.com")
            assert (await repo.get_findings(second))[0]["triage"] == "false_positive"
            assert (await repo.get_findings(other))[0]["triage"] is None
            await repo.delete_finished_scan(first)  # the decision outlives the scan
            assert (await repo.get_findings(second))[0]["triage"] == "false_positive"
            # a triaged finding never alerts or opens an issue again, even with no older scan left
            assert await trackers.new_findings(repo, await repo.get_scan(second)) == []
            assert await notifier.build_alert(repo, await repo.get_scan(second), await repo.get_scan(other)) is None \
                or "Exposed .git" not in await notifier.build_alert(repo, await repo.get_scan(second),
                                                                    await repo.get_scan(other))
            await repo.set_triage((await repo.get_findings(second))[0]["id"], None)
            assert (await repo.get_findings(second))[0]["triage"] is None
            assert await repo.set_triage(999999, "reported") is False
    asyncio.run(go())


def _client(tmp_path, monkeypatch, token):
    from fastapi.testclient import TestClient
    import app.main as main
    monkeypatch.setattr(main, "DB_PATH", str(tmp_path / "api.db"))
    if token is None:
        monkeypatch.delenv("AUTOREC_API_TOKEN", raising=False)
    else:
        monkeypatch.setenv("AUTOREC_API_TOKEN", token)
    return TestClient(main.app, base_url="http://127.0.0.1")


HDR = {"X-AutoRec-Client": "t"}
TOKEN = "test-token-0123456789abcdef"


def test_api_triage_and_top_findings_skip_triaged(tmp_path, monkeypatch):
    with _client(tmp_path, monkeypatch, None) as client:
        repo = Repository(client.app.state.db)
        sid = client.portal.call(_scan, repo)
        fid = client.get(f"/api/scans/{sid}/findings").json()[0]["id"]
        assert client.post(f"/api/findings/{fid}/triage", headers=HDR, json={"status": "nonsense"}).status_code == 422
        assert client.post(f"/api/findings/{fid}/triage", headers=HDR,
                           json={"status": "duplicate"}).status_code == 200
        assert client.get(f"/api/scans/{sid}/triage").json() == []
        assert client.get(f"/api/scans/{sid}/findings").json()[0]["triage"] == "duplicate"
        assert "duplicate" in client.get(f"/api/scans/{sid}/export?kind=findings").text
        assert client.post("/api/findings/999/triage", headers=HDR, json={"status": None}).status_code == 404


def test_without_a_token_nothing_changes(tmp_path, monkeypatch):
    with _client(tmp_path, monkeypatch, None) as client:
        assert client.get("/api/scans").status_code == 200


@pytest.mark.parametrize("path", ["/api/scans", "/api/rules", "/api/search?q=ab", "/api/scans/1/export",
                                  "/screenshots/w/screenshots/a.png"])
def test_with_a_token_everything_but_health_needs_it(tmp_path, monkeypatch, path):
    with _client(tmp_path, monkeypatch, TOKEN) as client:
        assert client.get(path).status_code == 401
        assert client.get(path, headers={"Authorization": "Bearer wrong"}).status_code == 401
        assert client.get(path, headers={"Authorization": "Bearer \xfc".encode("latin-1")}).status_code == 401
        assert client.get(path, headers={"Authorization": f"Bearer {TOKEN}"}).status_code != 401
        assert client.get("/api/health").status_code == 200


def test_login_sets_a_cookie_that_works_for_requests_and_websockets(tmp_path, monkeypatch):
    with _client(tmp_path, monkeypatch, TOKEN) as client:
        assert client.post("/api/login", headers=HDR, json={"token": "wrong"}).status_code == 401
        assert client.post("/api/login", json={"token": TOKEN}).status_code == 403  # no client header
        with pytest.raises(WebSocketDisconnect):
            with client.websocket_connect("ws://127.0.0.1/ws/scans/1", headers={"host": "127.0.0.1"}) as ws:
                ws.receive_text()
        r = client.post("/api/login", headers=HDR, json={"token": TOKEN})
        cookie = r.headers["set-cookie"].lower()
        assert r.status_code == 200 and "httponly" in cookie and "samesite=strict" in cookie
        assert TOKEN not in cookie  # other local web apps receive localhost cookies
        assert client.get("/api/scans").status_code == 200
        with client.websocket_connect("ws://127.0.0.1/ws/scans/1", headers={"host": "127.0.0.1"}):
            pass


def test_mcp_server_sends_the_token(monkeypatch):
    from app import mcp_server
    monkeypatch.setenv("AUTOREC_API_TOKEN", TOKEN)
    assert mcp_server._headers()["Authorization"] == f"Bearer {TOKEN}"
    monkeypatch.delenv("AUTOREC_API_TOKEN")
    assert "Authorization" not in mcp_server._headers()
