"""
Posts "what's new since the last scan" to the program's webhook.

Only signal goes out: new live hosts, open ports and HTTP services, new
technologies, and new findings scored 70+. Raw subdomain names are left out
(subfinder can return thousands of wildcard junk names). Nothing new -> no
message. Alert failures are reported as events and never fail the scan.
"""
from __future__ import annotations

from urllib.parse import parse_qs, urlsplit

import httpx

ALERT_ASSET_TYPES = ("resolved_host", "open_port", "http_service")
MIN_SCORE = 70
MAX_ITEMS = 10
MAX_CHARS = 1900  # Discord rejects messages over 2000


def _section(title: str, items: list[str]) -> list[str]:
    if not items:
        return []
    lines = [f"{title} ({len(items)}):"] + [f"  • {i}" for i in items[:MAX_ITEMS]]
    if len(items) > MAX_ITEMS:
        lines.append(f"  … +{len(items) - MAX_ITEMS} more")
    return lines


async def build_alert(repo, scan, previous) -> str | None:
    sid = scan["id"]
    head = f"AutoRec · {scan['target']} · scan #{sid} ({scan['profile']}, {scan['status']})"
    findings = [f for f in await repo.get_findings(sid) if f["score"] >= MIN_SCORE and not f["triage"]]

    if previous is None:
        live = [a for a in await repo.get_assets(sid) if a["asset_type"] in ALERT_ASSET_TYPES]
        return (f"{head}\nBaseline scan: {len(live)} live hosts/ports/services, "
                f"{len(findings)} findings scored {MIN_SCORE}+. Future scans report only what's new.")

    pid = previous["id"]
    old_assets = {(a["asset_type"], a["asset_value"]) for a in await repo.get_assets(pid)}
    new_assets = [f"{a['asset_type']}: {a['asset_value']}" for a in await repo.get_assets(sid)
                  if a["asset_type"] in ALERT_ASSET_TYPES
                  and (a["asset_type"], a["asset_value"]) not in old_assets]
    # any earlier scan, not just the last one: CVE-watch and full scans interleave
    old_findings = await repo.get_prior_findings(scan["target"], sid)
    new_findings = [f"[{f['severity']} {f['score']}{' · KEV' if f['kev'] else ''}] {f['title']} — {f['evidence']}"
                    for f in findings if (f["title"], f["evidence"]) not in old_findings]
    new_tech = await repo.diff_technologies(pid, sid)

    body = (_section("New findings", new_findings)
            + _section("New live hosts / ports / services", new_assets)
            + _section("New technologies", new_tech))
    if not body:
        return None
    text = "\n".join([f"{head} · new since #{pid}", *body])
    return text if len(text) <= MAX_CHARS else text[:MAX_CHARS - 1] + "…"


def webhook_request(url: str, text: str) -> tuple[str, dict]:
    """(url, json body) in the shape each service expects."""
    parts = urlsplit(url)
    host = parts.hostname or ""
    if host == "api.telegram.org":
        # https://api.telegram.org/bot<TOKEN>/sendMessage?chat_id=<ID>
        chat_id = parse_qs(parts.query).get("chat_id", [""])[0]
        return parts._replace(query="").geturl(), {"chat_id": chat_id, "text": text}
    if host.endswith("discord.com") or host.endswith("discordapp.com"):
        return url, {"content": text}
    return url, {"text": text}  # Slack, Mattermost, most generic webhooks


async def notify_scan(repo, scan_id: int, program, eventbus) -> bool:
    if not program.webhook:
        return False
    try:
        scan = await repo.get_scan(scan_id)
        previous = await repo.get_previous_scan(scan["target"], scan_id, scan["profile"])
        text = await build_alert(repo, scan, previous)
        if not text:
            await eventbus.publish("notify_skipped", {"reason": "nothing new"})
            return False
        url, body = webhook_request(program.webhook, text)
        async with httpx.AsyncClient(timeout=15) as client:
            resp = await client.post(url, json=body)
            resp.raise_for_status()
        await eventbus.publish("notify_sent", {"chars": len(text)})
        return True
    except Exception as exc:  # noqa: BLE001 - an alert problem must not fail the scan
        # str(exc) from httpx can include the URL, and webhook URLs are secrets
        await eventbus.publish("notify_failed", {"error": type(exc).__name__})
        return False
