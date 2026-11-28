"""Found by running the whole pipeline against a local app. Tools and HTTP are faked: no network."""
import asyncio

import pytest

from app.core.program import Program
from app.modules.common import CappedResponse
from app.modules.cors_checker import reflection_evidence
from app.modules.dalfox import stable_poc
from app.services import validator


def test_cors_evidence_is_the_same_on_every_scan():
    first = reflection_evidence("https://a.example.com", "https://1111.evil-test.example",
                                "https://1111.evil-test.example", True)
    second = reflection_evidence("https://a.example.com", "https://2222.evil-test.example",
                                 "https://2222.evil-test.example", True)
    assert first == second and "evil-test" not in first and "credentials=True" in first
    assert "ACAO=*" in reflection_evidence("https://a.example.com", "*", "https://x.evil-test.example", True)


def test_dalfox_poc_is_the_same_on_every_scan():
    a = "http://a.example.com/s?q=%3Csvg%20onload%3Dalert%281%29%20class%3Ddlxcae674e0%3E"
    assert stable_poc(a) == stable_poc(a.replace("cae674e0", "68b81fc8"))
    assert "alert%281%29" in stable_poc(a)


def _validate(monkeypatch, finding, answers):
    asked = []

    async def fake_get(client, url, max_bytes, **kw):
        asked.append(url)
        status, body = answers.get(url, (404, b"not found"))
        return CappedResponse(status, {}, body, False)
    monkeypatch.setattr(validator, "get_capped", fake_get)

    async def resolves_publicly(self, hosts, concurrency=50):
        return set()
    monkeypatch.setattr(Program, "internal_hosts", resolves_publicly)
    program = Program(target="example.com", in_scope=["*.example.com"])
    return asyncio.run(validator.check(finding, program)), asked


GIT = {"source": "git_dumper", "title": "Exposed .git directory", "evidence": "https://a.example.com/.git/"}


@pytest.mark.parametrize("listing_status", [403, 404])
def test_exposed_git_is_confirmed_by_its_head_file(monkeypatch, listing_status):
    result, asked = _validate(monkeypatch, GIT, {
        "https://a.example.com/.git/": (listing_status, b"no"),
        "https://a.example.com/.git/HEAD": (200, b"ref: refs/heads/main\n")})
    assert result["verdict"] == "confirmed" and asked == ["https://a.example.com/.git/HEAD"]


@pytest.mark.parametrize("answer", [(404, b"gone"), (200, b"<html>soft 404</html>")])
def test_removed_git_is_not_confirmed(monkeypatch, answer):
    result, _ = _validate(monkeypatch, GIT, {"https://a.example.com/.git/HEAD": answer})
    assert result["verdict"] == "not_reproduced"


def test_a_secret_from_a_dumped_repo_is_not_confirmed_by_the_home_page(monkeypatch):
    finding = {"source": "git_dumper", "title": "Secret in dumped .git: AWS",
               "evidence": "https://a.example.com · AKIA…2KMH"}
    result, asked = _validate(monkeypatch, finding, {"https://a.example.com": (200, b"welcome")})
    assert result["verdict"] == "unverifiable" and asked == []
