"""
Files an issue in Jira and/or Linear for every new finding scored 70+.
"New" means no earlier scan of the target made
the same finding, so each one is filed once. At most MAX_ISSUES per scan.

Tokens come from the environment variable the program file names. A tracker
problem is published as a `notify_failed` event and never fails the scan; the
error names the tracker and status code only (responses can echo the token).
"""
from __future__ import annotations

import os

import httpx

MIN_SCORE = 70
MAX_ISSUES = 10
LINEAR_API = "https://api.linear.app/graphql"
_LINEAR_CREATE = ("mutation($input: IssueCreateInput!) "
                  "{ issueCreate(input: $input) { success issue { identifier } } }")


class TrackerError(Exception):
    """A tracker refused or failed the request; message is safe to show."""


def _text(finding, target: str, scan_id: int) -> tuple[str, str]:
    title = f"[AutoRec] {finding['severity']}: {finding['title']}"[:250]
    body = (f"Target: {target} (scan #{scan_id})\n"
            f"Severity: {finding['severity']} · score {finding['score']}\n"
            f"Source: {finding['source']}\n\nEvidence:\n{finding['evidence']}\n\n"
            "Found by AutoRec. Validate it before acting on it.")
    return title, body


async def new_findings(repo, scan) -> list:
    prior = await repo.get_prior_findings(scan["target"], scan["id"])
    return [f for f in await repo.get_findings(scan["id"])
            if f["score"] >= MIN_SCORE and not f["triage"]
            and (f["title"], f["evidence"]) not in prior][:MAX_ISSUES]


async def _jira(client, cfg: dict, token: str, title: str, body: str) -> str:
    resp = await client.post(
        f"{cfg['url'].rstrip('/')}/rest/api/2/issue", auth=(cfg["email"], token),
        json={"fields": {"project": {"key": cfg["project"]}, "summary": title, "description": body,
                         "issuetype": {"name": cfg.get("issue_type") or "Bug"}}})
    if resp.status_code >= 300:
        raise TrackerError(f"jira answered {resp.status_code}")
    return resp.json().get("key", "")


async def _linear(client, cfg: dict, token: str, title: str, body: str) -> str:
    resp = await client.post(LINEAR_API, headers={"Authorization": token}, json={
        "query": _LINEAR_CREATE,
        "variables": {"input": {"teamId": cfg["team_id"], "title": title, "description": body}}})
    data = resp.json() if resp.headers.get("content-type", "").startswith("application/json") else {}
    created = (data.get("data") or {}).get("issueCreate") or {}
    if resp.status_code >= 300 or data.get("errors") or not created.get("success"):
        raise TrackerError(f"linear answered {resp.status_code}")
    return created["issue"]["identifier"]


async def file_issues(repo, scan_id: int, program, eventbus) -> int:
    trackers = [(name, cfg, fn) for name, cfg, fn in
                (("jira", program.jira, _jira), ("linear", program.linear, _linear)) if cfg]
    if not trackers:
        return 0
    filed = 0
    try:
        scan = await repo.get_scan(scan_id)
        findings = await new_findings(repo, scan)
        if not findings:
            return 0
        async with httpx.AsyncClient(timeout=20) as client:
            for name, cfg, create in trackers:
                token = os.environ.get(cfg["token_env"], "")
                if not token:
                    await eventbus.publish("notify_failed", {"tracker": name, "error": f"{cfg['token_env']} is not set"})
                    continue
                keys = []
                for f in findings:
                    try:
                        keys.append(await create(client, cfg, token, *_text(f, scan["target"], scan_id)))
                    except (TrackerError, httpx.HTTPError, ValueError, KeyError) as exc:
                        await eventbus.publish("notify_failed", {"tracker": name, "error": str(exc)
                                               if isinstance(exc, TrackerError) else type(exc).__name__})
                        break  # same config will fail the same way for the rest
                filed += len(keys)
                if keys:
                    await eventbus.publish("issues_filed", {"tracker": name, "issues": keys})
    except Exception as exc:  # noqa: BLE001 - an alert problem must not fail the scan
        await eventbus.publish("notify_failed", {"tracker": "all", "error": type(exc).__name__})
    return filed
