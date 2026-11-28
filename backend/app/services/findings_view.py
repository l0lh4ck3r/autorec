"""
Findings across every scan, the way a hunter reads them: one row per issue
(target + title + evidence), with when it was first and last seen and whether it
is still there.

Status, in order:
  - your triage decision (reported, false_positive, duplicate), if any;
  - resolved: for every kind of scan (profile) that reported it, a later
    *completed* scan of that kind did not. Partial and failed scans never resolve
    anything, and a quick scan can't resolve what only a deep scan checks;
  - open otherwise.
"""
from __future__ import annotations

from bisect import bisect_right
from collections import Counter, defaultdict
from datetime import datetime, timedelta, timezone

from app.correlation.scorer import Scorer

SEVERITIES = ("Critical", "High", "Medium", "Low", "Info")
CATEGORIES = {
    "Secrets": {"trufflehog", "custom_rule", "js_intel", "git_dumper"},
    "Takeovers & exposure": {"js_exposure", "subdomain_takeover", "cloud_bucket_enum", "github_dorker", "apk_discovery"},
    "Vulnerabilities": {"nuclei", "dalfox", "cors_checker", "graphql", "graphql_cop", "api_discovery", "openapi",
                        "retire_js"},
    "Outdated software": {"vulnx", "eol"},
    "URL leads": {"correlation"},
    "Changes": {"js_monitor", "wayback_diff", "asn_discovery"},
}
_CATEGORY_OF = {source: name for name, sources in CATEGORIES.items() for source in sources}
DISMISSED = ("false_positive", "duplicate")
_SCORER = Scorer()


def category(source: str) -> str:
    return _CATEGORY_OF.get(source, "Other")


def severity(value: str) -> str:
    value = (value or "info").capitalize()
    return value if value in SEVERITIES else "Info"


def _ts(value: str) -> datetime:
    return datetime.fromisoformat(value)


async def grouped(repo) -> list[dict]:
    """Every issue once, newest occurrence's fields, sorted by severity then last seen.
    shortcut: groups in Python on every request; fine for tens of thousands of findings,
    move the grouping into SQL (or cache it) if the dashboard gets slow."""
    done = defaultdict(list)  # (target, profile) -> [(scan id, started_at)] of completed scans, oldest first
    for s in await repo.completed_scans():
        done[(s["target"], s["profile"])].append((s["id"], s["started_at"]))
    groups: dict[tuple, dict] = {}
    for r in await repo.all_findings():
        key = (r["target"], r["title"], r["evidence"])
        g = groups.get(key)
        if g is None:
            groups[key] = g = {**dict(r), "first_seen": r["created_at"], "scans": [], "profiles": {}}
        elif r["id"] > g["id"]:  # newest occurrence carries validation, score and the id the UI acts on
            g.update({k: r[k] for k in ("id", "scan_id", "severity", "score", "validation", "validation_note",
                                         "kev", "epss", "verified", "source", "template", "cve")})
        g["first_seen"] = min(g["first_seen"], r["created_at"])
        g["last_seen"] = max(g.get("last_seen", ""), r["created_at"])
        g["scans"].append(r["scan_id"])
        g["profiles"][r["profile"]] = max(g["profiles"].get(r["profile"], 0), r["scan_id"])

    out = []
    for g in groups.values():
        # when each kind of scan that reported it first ran (completed) without it
        later = []
        for profile, last in g.pop("profiles").items():
            runs = done[(g["target"], profile)]
            i = bisect_right(runs, (last, "\uffff"))
            later.append(runs[i][1] if i < len(runs) else None)
        g["resolved_at"] = max(later) if all(later) else None
        g["status"] = g["triage"] or ("resolved" if g["resolved_at"] else "open")
        if g["source"] == "correlation":
            # older scans stored URL-keyword guesses as High/Critical; read them with today's rules
            lead = _SCORER.lead(g["evidence"] or "")
            if lead:
                g["severity"], g["score"] = lead["severity"], min(g["score"], lead["score"])
        g["severity"] = severity(g["severity"])
        g["category"] = category(g["source"])
        g["scans"] = sorted(set(g["scans"]))
        g.pop("created_at", None)
        out.append(g)
    out.sort(key=lambda g: g["last_seen"], reverse=True)
    out.sort(key=lambda g: SEVERITIES.index(g["severity"]))
    return out


def matches(g: dict, status=None, sev=None, cat=None, target=None, q=None) -> bool:
    if status == "dismissed":
        if g["status"] not in DISMISSED:
            return False
    elif status and g["status"] != status:
        return False
    if sev and g["severity"] != sev:
        return False
    if cat and g["category"] != cat:
        return False
    if target and target.lower() not in g["target"].lower():
        return False
    if q:
        q = q.lower()
        if q not in g["title"].lower() and q not in (g["evidence"] or "").lower():
            return False
    return True


def overview(groups: list[dict], scans: list[dict], days: int, now: datetime | None = None) -> dict:
    now = now or datetime.now(timezone.utc)
    since = now - timedelta(days=days)
    open_ = [g for g in groups if g["status"] == "open"]
    by_severity = Counter(g["severity"] for g in open_)
    ages = Counter()
    for g in open_:
        age = (now - _ts(g["first_seen"])).days
        ages["0-7d" if age < 7 else "7-30d" if age < 30 else "30-90d" if age < 90 else "90d+"] += 1
    new = [g for g in groups if _ts(g["first_seen"]) >= since]
    trend = Counter(g["first_seen"][:10] for g in new)
    targets = defaultdict(Counter)
    for g in open_:
        if g["severity"] != "Info":  # Info is inventory; a target with only that needs nothing from you
            targets[g["target"]][g["severity"]] += 1
    ranked = sorted(targets.items(), key=lambda t: tuple(-t[1][s] for s in SEVERITIES))
    recent = [s for s in scans if _ts(s["started_at"]) >= since]
    return {
        "days": days,
        "open": len(open_),
        "open_by_severity": {s: by_severity[s] for s in SEVERITIES},
        "critical_high": by_severity["Critical"] + by_severity["High"],
        "new_in_period": len(new),
        "resolved_in_period": sum(1 for g in groups if g["status"] == "resolved" and _ts(g["resolved_at"]) >= since),
        "reported": sum(1 for g in groups if g["status"] == "reported"),
        "by_category": dict(Counter(g["category"] for g in open_).most_common()),
        "age": {k: ages[k] for k in ("0-7d", "7-30d", "30-90d", "90d+")},
        "new_per_day": [{"day": d, "count": trend[d]} for d in sorted(trend)],
        "targets": [{"target": t, **{s: c[s] for s in SEVERITIES}} for t, c in ranked[:10]],
        "scans": {"total": len(recent), "running": sum(s["status"] in ("running", "queued") for s in recent),
                  "problems": sum(s["status"] in ("partial", "failed", "stalled") for s in recent)},
        "recent_scans": [{k: s[k] for k in ("id", "target", "profile", "status", "started_at")} for s in scans[:8]],
    }
