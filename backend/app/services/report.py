"""Markdown report drafts for findings the validator confirmed. A starting point,
not a submission: impact is left for the hunter, who knows the program."""
from __future__ import annotations

from urllib.parse import urlsplit

from app.correlation.rules import RULES
from app.services.validator import URL_RE

ORIGIN = "https://attacker.example"


def _steps(f: dict, url: str) -> list[str]:
    src = f["source"]
    if src == "nuclei" and f.get("template"):
        return [f"Run `nuclei -u {url} -id {f['template']}` and see it match.", f"Or open {url} and inspect the response."]
    if src == "cors_checker":
        return [f"`curl -si -H 'Origin: {ORIGIN}' {url}`",
                f"The response's `Access-Control-Allow-Origin` echoes `{ORIGIN}`."]
    if src == "graphql":
        return [f"`curl -s -X POST -H 'Content-Type: application/json' -d '{{\"query\":\"{{__schema{{queryType{{name}}}}}}\"}}' {url}`",
                "The response contains the schema (`__schema`)."]
    if src == "trufflehog":
        return [f"Open {url}.", f"Search it for the key shown in the evidence ({f['evidence'].rsplit('·', 1)[-1].strip()})."]
    return [f"`curl -si {url}`", "The response shows the exposed content (see evidence)."]


def draft_report(f: dict) -> str:
    match = URL_RE.search(f["evidence"] or "")
    url = match.group(0).rstrip(".,)") if match else "(see evidence)"
    host = urlsplit(url).hostname or url
    risk = [f"CVE: {f['cve']}" if f.get("cve") else "", "listed in CISA KEV (exploited in the wild)" if f.get("kev") else "",
            f"EPSS {f['epss'] * 100:.1f}%" if f.get("epss") is not None else ""]
    risk = "; ".join(r for r in risk if r)
    fix = next((r["recommendation"] for r in RULES.values() if r["title"] == f["title"]), "Remove or restrict access to the exposed resource.")
    steps = "\n".join(f"{i}. {s}" for i, s in enumerate(_steps(f, url), 1))
    return f"""# {f['title']} on {host}

**Severity (scanner):** {f['severity']} · score {f['score']}{f' · {risk}' if risk else ''}
**Asset:** {url}

## Summary
{f['title']} on `{host}`. Re-checked by AutoRec: {f.get('validation_note') or 'confirmed'}.

## Steps to reproduce
{steps}

## Evidence
```
{f['evidence']}
```

## Impact
_[Describe what an attacker can do with this, in the program's own terms. AutoRec can't judge business impact.]_

## Remediation
{fix}
"""
