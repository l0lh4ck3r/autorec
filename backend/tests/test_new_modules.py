"""EOL software, client-side sinks, frontend env vars and GCS buckets. No network."""
import asyncio
from datetime import date

import httpx
import pytest

from app.js_intel import extract
from app.modules import eol_check, js_exposure
from tests.test_js_intel import _ctx, _db

TODAY = date(2026, 11, 28)
PHP = [{"cycle": "8.3", "eol": "2027-12-31"}, {"cycle": "7.4", "eol": "2022-11-28"}, {"cycle": "7", "eol": True}]


@pytest.mark.parametrize("version,expected", [
    ("7.4.33", ("7.4", "2022-11-28")),   # the longest matching line wins
    ("7.3.1", ("7", "yes")),
    ("8.3.2", None),                    # still supported
    ("8.30.1", None),                   # 8.3 must not match 8.30
    ("9.0", None),
])
def test_eol_cycle(version, expected):
    assert eol_check.eol_cycle(version, PHP, TODAY) == expected


def test_eol_module(tmp_path, monkeypatch):
    asked = []

    def handler(request):
        asked.append(request.url.path)
        if request.url.path.endswith("/php.json"):
            return httpx.Response(200, json=PHP)
        return httpx.Response(404)
    real = httpx.AsyncClient
    monkeypatch.setattr(eol_check.httpx, "AsyncClient", lambda **kw: real(transport=httpx.MockTransport(handler), **kw))

    async def go():
        db, repo = await _db(tmp_path)
        sid = await repo.create_scan("example.com", "deep")
        for host, tech in [("https://a.example.com", "PHP:7.4.33"), ("https://b.example.com", "PHP:7.4.33"),
                           ("https://a.example.com", "Nginx:1.25.1"), ("https://a.example.com", "jQuery"),
                           ("https://a.example.com", "Unknown:1.0")]:
            await repo.add_technology(sid, host, tech)
        result = await eol_check.EolCheckModule().run(_ctx(tmp_path, repo, sid))
        rows = [dict(f) for f in await repo.get_findings(sid)]
        await db.close()
        return result, rows
    result, rows = asyncio.run(go())
    assert result == {"checked": 2, "eol": 2}
    assert sorted(asked) == ["/api/nginx.json", "/api/php.json"]  # only versioned, known products
    assert {f["title"] for f in rows} == {"End-of-life software: PHP 7.4"}
    assert all(f["severity"] == "Low" and f["score"] < 70 for f in rows)
    assert sorted(f["evidence"] for f in rows) == [  # one per host, so the evidence is stable across scans
        "https://a.example.com · PHP 7.4.33, support ended 2022-11-28",
        "https://b.example.com · PHP 7.4.33, support ended 2022-11-28"]


def test_eol_server_error_is_partial_not_clean(tmp_path, monkeypatch):
    real = httpx.AsyncClient
    monkeypatch.setattr(eol_check.httpx, "AsyncClient", lambda **kw: real(
        transport=httpx.MockTransport(lambda r: httpx.Response(503)), **kw))

    async def no_sleep(_):
        pass
    monkeypatch.setattr("app.modules.common.asyncio.sleep", no_sleep)

    async def go():
        db, repo = await _db(tmp_path)
        sid = await repo.create_scan("example.com", "deep")
        await repo.add_technology(sid, "https://a.example.com", "PHP:7.4.33")
        ctx = _ctx(tmp_path, repo, sid)
        await eol_check.EolCheckModule().run(ctx)
        await db.close()
        return ctx.degraded
    assert "eol_check" in asyncio.run(go())


def test_eol_lookup_failure_is_partial(tmp_path, monkeypatch):
    real = httpx.AsyncClient
    monkeypatch.setattr(eol_check.httpx, "AsyncClient", lambda **kw: real(
        transport=httpx.MockTransport(lambda r: (_ for _ in ()).throw(httpx.ConnectError("down"))), **kw))

    async def no_sleep(_):
        pass
    monkeypatch.setattr("app.modules.common.asyncio.sleep", no_sleep)

    async def go():
        db, repo = await _db(tmp_path)
        sid = await repo.create_scan("example.com", "deep")
        await repo.add_technology(sid, "https://a.example.com", "PHP:7.4.33")
        ctx = _ctx(tmp_path, repo, sid)
        result = await eol_check.EolCheckModule().run(ctx)
        await db.close()
        return result, ctx.degraded
    result, degraded = asyncio.run(go())
    assert result == {"checked": 1, "eol": 0} and "eol_check" in degraded


def test_client_side_leads():
    out = extract('''
      el.innerHTML = "<b>" + decodeURIComponent(location.hash.slice(1));
      safe.innerHTML = "<b>static</b>"; var u = location.hash;
      window.addEventListener("message", function(e){ run(e.data) });
      window.addEventListener('message', e => { if (e.origin !== "https://a.example.com") return; });
      $(".x").html(document.referrer);
    ''')
    leads = sorted(out["client_side"])
    assert len(leads) == 3
    assert leads[0].startswith("DOM XSS lead: .html(document.referrer")
    assert leads[1].startswith('DOM XSS lead: .innerHTML = "<b>" + decodeURIComponent(location.hash')
    assert leads[2].startswith('message listener, no origin check seen: addEventListener("message"')


def test_sink_regex_stays_linear_on_hostile_input():
    import time
    for text in ("setTimeout(" * 200_000, "setTimeout(a" + "+b" * 300_000, "x.innerHTML=" * 200_000):
        start = time.monotonic()
        extract(text)
        assert time.monotonic() - start < 20, text[:20]  # quadratic would take minutes


def test_frontend_env_vars():
    out = extract('{NEXT_PUBLIC_API_URL:"https://api.example.com",VITE_STRIPE_SECRET_KEY:"sk_live_abcdefgh12345678",'
                  'REACT_APP_NAME: "shop", NODE_ENV:"production", VITE_AWS_ACCESS_KEY_ID:"AKIAABCDEFGHIJKLMNOP",'
                  'NEXT_PUBLIC_MAPS:"AIzaSyA1234567890abcdefghijk", VITE_BUILD:"3f9a8c7d6e5b4a3f2e1d0c9b8a7f"}')
    assert out["env_vars"] == {"NEXT_PUBLIC_API_URL=https://api.example.com", "VITE_STRIPE_SECRET_KEY=sk_l…5678",
                               "REACT_APP_NAME=shop", "VITE_AWS_ACCESS_KEY_ID=AKIA…MNOP",
                               "NEXT_PUBLIC_MAPS=AIza…hijk", "VITE_BUILD=3f9a…8a7f"}


def test_gcs_buckets(tmp_path, monkeypatch):
    def handler(request):
        url = str(request.url)
        if "storage.googleapis.com/dead-gcs" in url:
            return httpx.Response(404, text="<Error><Code>NoSuchBucket</Code></Error>")
        if "storage.googleapis.com/open-gcs" in url:
            return httpx.Response(200, text="<ListBucketResult><Contents/></ListBucketResult>")
        return httpx.Response(403, text="<Error><Code>AccessDenied</Code></Error>")
    real = httpx.AsyncClient
    monkeypatch.setattr(js_exposure.httpx, "AsyncClient", lambda **kw: real(transport=httpx.MockTransport(handler), **kw))

    async def go():
        db, repo = await _db(tmp_path)
        sid = await repo.create_scan("example.com", "deep")
        await repo.add_intel(sid, [("cloud_assets", "gs://dead-gcs", "a.js"), ("cloud_assets", "gs://open-gcs", "b.js"),
                                   ("cloud_assets", "gs://private-gcs", "c.js"), ("cloud_assets", "azure://acct", "d.js")])
        result = await js_exposure.JsExposureModule().run(_ctx(tmp_path, repo, sid))
        rows = sorted((f["title"], f["evidence"]) for f in await repo.get_findings(sid))
        await db.close()
        return result, rows
    result, rows = asyncio.run(go())
    assert result["bucket_issues"] == 2
    assert rows == [("GCS bucket lists its contents publicly: open-gcs", "https://storage.googleapis.com/open-gcs · in b.js"),
                    ("GCS bucket referenced in JS does not exist (takeover): dead-gcs", "gs://dead-gcs · in a.js")]
