"""
Builds program files from a bug bounty program's published scope, using
arkadiyt/bounty-targets-data (public programs on HackerOne, Bugcrowd,
Intigriti and YesWeHack, refreshed hourly; no credentials needed).

One program file per root domain: "*.acme.com" -> programs/acme.com.yaml with
in_scope [acme.com, *.acme.com, ...]. Existing files keep their other settings
(rate limit, headers, webhook...); only in_scope/out_of_scope are replaced, and
YAML comments in a re-written file are lost. Platforms label assets
inconsistently, so review what this writes before scanning.
"""
from __future__ import annotations

import ipaddress
from pathlib import Path

import yaml

from app.services.scan_service import validate_target

DATA_URL = "https://raw.githubusercontent.com/arkadiyt/bounty-targets-data/main/data/{}_data.json"
# Asset types that aren't web domains (app ids look like hostnames: com.acme.android).
NOT_DOMAINS = ("android", "ios", "apple", "google_play", "mobile", "cidr", "iprange", "ip_address",
               "hardware", "source_code", "executable", "other")
# platform -> (asset field, program id fields)
PLATFORMS = {
    "hackerone": ("asset_identifier", ("handle", "name")),
    "bugcrowd": ("target", ("url", "name")),
    "intigriti": ("endpoint", ("handle", "name")),
    "yeswehack": ("target", ("id", "name")),
    "immunefi": ("target", ("handle", "url")),  # bbscope only: not in the public dataset
}
# AutoRec platform name -> bbscope's `poll` subcommand
BBSCOPE = {"hackerone": "h1", "bugcrowd": "bc", "intigriti": "it", "yeswehack": "ywh", "immunefi": "immunefi"}


def parse_bbscope(text: str, platform: str) -> list[dict]:
    """Programs from `bbscope poll <p> -o tcu -d '\\t' --oos` output, shaped like
    bounty-targets-data so plan()/sync() work unchanged. bbscope reaches private
    programs with your own platform login (its ~/.bbscope.yaml); lines are
    "target<TAB>category<TAB>program url", out-of-scope ones prefixed "[OOS] "."""
    field, id_fields = PLATFORMS[platform]
    programs: dict[str, dict] = {}
    for raw in text.replace("\\t", "\t").splitlines():  # `-d '\t'` in a shell passes a literal backslash-t
        oos = raw.startswith("[OOS] ")
        parts = (raw[6:] if oos else raw).split("\t")
        if len(parts) != 3 or not parts[2].startswith("http"):
            continue  # log lines, blank lines
        target, category, url = (x.strip() for x in parts)
        handle = url.rstrip("/").rsplit("/", 1)[-1]
        prog = programs.setdefault(url, {
            **{k: (url if k == "url" else handle) for k in id_fields},
            "targets": {"in_scope": [], "out_of_scope": []}})
        prog["targets"]["out_of_scope" if oos else "in_scope"].append({field: target, "asset_type": category})
    return list(programs.values())


def host_pattern(asset: str) -> str | None:
    """'https://*.acme.com/x' -> '*.acme.com'; None for app ids, IPs, free text."""
    a = (asset or "").strip().lower()
    if "://" in a:
        a = a.split("://", 1)[1]
    a = a.split("/", 1)[0].split(":", 1)[0]
    base = a[2:] if a.startswith("*.") else a
    try:
        ipaddress.ip_address(base)
        return None  # IPs/ranges aren't domain targets
    except ValueError:
        pass
    try:
        validate_target(base)
    except ValueError:
        return None
    return a


def find_program(data: list, platform: str, handle: str) -> dict:
    _, id_fields = PLATFORMS[platform]
    h = handle.strip().lower()
    for prog in data:
        ids = [str(prog.get(k) or "").lower() for k in id_fields]
        if h in ids or any(i.rstrip("/").endswith("/" + h) for i in ids):
            return prog
    raise ValueError(f"no {platform} program matching '{handle}' in the scope data (wrong handle, or not visible to this source)")


def plan(prog: dict, platform: str) -> dict[str, dict[str, list[str]]]:
    field, _ = PLATFORMS[platform]
    targets = prog.get("targets") or {}
    def patterns(items):
        kinds = lambda t: str(t.get("asset_type") or t.get("type") or "").lower()  # noqa: E731
        return {p for p in (host_pattern(t.get(field, "")) for t in items or []
                            if not any(k in kinds(t) for k in NOT_DOMAINS)) if p}
    ins = patterns(targets.get("in_scope"))
    outs = patterns(targets.get("out_of_scope"))
    roots = sorted({p[2:] for p in ins if p.startswith("*.")}, key=len)
    files: dict[str, set] = {}
    for p in ins:
        base = p[2:] if p.startswith("*.") else p
        root = next((r for r in roots if base == r or base.endswith("." + r)), base)
        files.setdefault(root, set()).update({p, base})
    return {root: {"in_scope": sorted(scope),
                   "out_of_scope": sorted(o for o in outs if o == root or o.endswith("." + root))}
            for root, scope in sorted(files.items())}


def sync(data: list, platform: str, handle: str, programs_dir: Path, rescan_hours: int | None = None) -> dict:
    tag = f"{platform}/{handle}"
    wanted = plan(find_program(data, platform, handle), platform)
    report = {"new": [], "changed": {}, "removed": []}
    for target, scope in wanted.items():
        path = programs_dir / f"{target}.yaml"
        current = (yaml.safe_load(path.read_text()) or {}) if path.exists() else {}
        old_in = set(current.get("in_scope") or [])
        if current.get("in_scope") == scope["in_scope"] and current.get("out_of_scope") == scope["out_of_scope"]:
            continue
        if not path.exists():
            report["new"].append(target)
            if rescan_hours:
                current["rescan_hours"] = rescan_hours
        else:
            report["changed"][target] = {"added": sorted(set(scope["in_scope"]) - old_in),
                                         "removed": sorted(old_in - set(scope["in_scope"]))}
        current.update(scope, synced_from=tag)
        path.write_text(f"# synced from {tag} by `python -m app.cli sync-scope`\n"
                        + yaml.safe_dump(current, sort_keys=False))
    for path in sorted(programs_dir.glob("*.yaml")):
        current = yaml.safe_load(path.read_text()) or {}
        if current.get("synced_from") == tag and path.stem not in wanted:
            report["removed"].append(path.stem)  # reported, not deleted: you decide
    return report
