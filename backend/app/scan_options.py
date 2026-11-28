"""
Validates what a scan launch request may carry: the mode (domain / url / code /
bulk), the inputs for that mode and the per-scan options. This is the trust
boundary for the API, the CLI, the browser extension and Burp, so every value
is checked here before it reaches a tool's argv or the database.

Errors are ValueError with a message meant for the person launching the scan.
"""
from __future__ import annotations

import re
from collections import defaultdict
from urllib.parse import urlsplit

from app.core.program import PROGRAMS_DIR
from app.js_intel import registrable_domain

MODES = ("domain", "url", "code", "bulk")
ALLOWED_EXTENSIONS = ("js", "mjs", "map", "json", "txt", "xml", "html", "php", "aspx", "xhtml")
DEFAULT_EXTENSIONS = ["js", "mjs", "map", "json"]
CODE_TARGET = "code-scan.local"   # code scans have no host; one label keeps them in one history row

MAX_URLS = 1000
MAX_DOMAINS = 500
MAX_CODE_FILES = 20
MAX_CODE_BYTES = 5 * 1024 * 1024
_KEYWORD = re.compile(r"^[\w .:/@-]{2,50}$")
_HEADER_NAME = re.compile(r"^[A-Za-z0-9!#$%&'*+.^_`|~-]{1,100}$")


def _int(value, name: str, low: int, high: int) -> int | None:
    if value in (None, ""):
        return None
    if isinstance(value, bool) or not isinstance(value, (int, str)) or not str(value).isdigit():
        raise ValueError(f"{name} must be a whole number between {low} and {high}")
    n = int(value)
    if not low <= n <= high:
        raise ValueError(f"{name} must be between {low} and {high}")
    return n


def parse_options(raw) -> dict:
    """Per-scan options. Unknown keys are rejected so typos don't silently do nothing."""
    if raw in (None, {}):
        return {}
    if not isinstance(raw, dict):
        raise ValueError("options must be an object")
    known = {"depth", "extensions", "keywords", "headers", "max_files", "waf_retry", "monitor_hours"}
    unknown = set(raw) - known
    if unknown:
        raise ValueError(f"unknown option(s): {', '.join(sorted(unknown))}")

    out: dict = {}
    if (depth := _int(raw.get("depth"), "depth", 1, 5)) is not None:
        out["depth"] = depth
    if (max_files := _int(raw.get("max_files"), "max_files", 1, 2000)) is not None:
        out["max_files"] = max_files
    if (hours := _int(raw.get("monitor_hours"), "monitor_hours", 1, 24 * 30)) is not None:
        out["monitor_hours"] = hours
    if raw.get("waf_retry"):
        out["waf_retry"] = True

    exts = raw.get("extensions")
    if exts:
        if not isinstance(exts, list):
            raise ValueError("extensions must be a list")
        cleaned = sorted({str(e).lower().lstrip(".") for e in exts})
        bad = [e for e in cleaned if e not in ALLOWED_EXTENSIONS]
        if bad:
            raise ValueError(f"unsupported extension(s) {bad}; allowed: {', '.join(ALLOWED_EXTENSIONS)}")
        out["extensions"] = cleaned

    words = raw.get("keywords")
    if words:
        if not isinstance(words, list) or len(words) > 20:
            raise ValueError("keywords must be a list of at most 20 words")
        cleaned = [str(w).strip() for w in words if str(w).strip()]
        bad = [w for w in cleaned if not _KEYWORD.match(w)]
        if bad:
            raise ValueError(f"invalid keyword(s) {bad}: 2-50 letters, digits, spaces or . : / @ -")
        out["keywords"] = cleaned

    headers = raw.get("headers")
    if headers:
        if not isinstance(headers, dict) or len(headers) > 20:
            raise ValueError("headers must be an object with at most 20 entries")
        clean = {}
        for k, v in headers.items():
            k, v = str(k).strip(), str(v)
            if not _HEADER_NAME.match(k) or any(c in v for c in "\r\n\0") or len(v) > 4000:
                raise ValueError(f"invalid header {k!r}")
            clean[k] = v
        out["headers"] = clean
    return out


def parse_url(value: str) -> str:
    url = str(value).strip()
    if len(url) > 2000:
        raise ValueError("URL is longer than 2000 characters")
    try:
        parts = urlsplit(url)
        host = parts.hostname
        parts.port  # noqa: B018 - raises on a bad port
    except ValueError as exc:
        raise ValueError(f"invalid URL {url[:80]!r}") from exc
    if parts.scheme not in ("http", "https") or not host or any(c in url for c in " \r\n\t\0"):
        raise ValueError(f"invalid URL {url[:80]!r}: use http:// or https:// with a host name")
    return url


def parse_lines(value) -> list[str]:
    """A list, or newline/comma separated text (what a textarea or file upload gives)."""
    if isinstance(value, list):
        items = value
    elif isinstance(value, str):
        items = re.split(r"[\n,]", value)
    else:
        raise ValueError("expected a list or newline-separated text")
    return [str(i).strip() for i in items if str(i).strip() and not str(i).strip().startswith("#")]


def parse_code(files) -> list[tuple[str, str]]:
    if not isinstance(files, list) or not files:
        raise ValueError("code scan needs at least one file: [{name, content}]")
    if len(files) > MAX_CODE_FILES:
        raise ValueError(f"at most {MAX_CODE_FILES} files per code scan")
    out, total = [], 0
    for i, f in enumerate(files):
        if not isinstance(f, dict) or not isinstance(f.get("content"), str):
            raise ValueError("each code file needs a text 'content'")
        name = re.sub(r"[^\w.-]", "_", str(f.get("name") or f"snippet_{i + 1}.js"))[:100]
        total += len(f["content"].encode())
        if total > MAX_CODE_BYTES:
            raise ValueError("code scan input is larger than 5 MB")
        out.append((name, f["content"]))
    return out


def program_target_for(host: str) -> str:
    """The program a host belongs to: the closest parent with a programs/<name>.yaml,
    else its registrable domain. So app.example.com uses example.com's scope rules."""
    labels = host.lower().rstrip(".").split(".")
    for i in range(len(labels) - 1):
        candidate = ".".join(labels[i:])
        if (PROGRAMS_DIR / f"{candidate}.yaml").exists():
            return candidate
    return registrable_domain(host)


def group_urls(urls: list[str]) -> dict[str, list[str]]:
    """URLs grouped by program target: each group is one scan with that program's rules."""
    groups: dict[str, list[str]] = defaultdict(list)
    for url in urls:
        groups[program_target_for(urlsplit(url).hostname or "")].append(url)
    return dict(groups)


def split_bulk(lines: list[str]) -> tuple[list[str], list[str]]:
    """Bulk input mixes domains and URLs: (domains, urls)."""
    domains = [l for l in lines if "://" not in l]
    urls = [parse_url(l) for l in lines if "://" in l]
    if len(urls) > MAX_URLS or len(domains) > MAX_DOMAINS:
        raise ValueError(f"bulk scans take at most {MAX_DOMAINS} domains and {MAX_URLS} URLs")
    return domains, urls
