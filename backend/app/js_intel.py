"""
Pulls intelligence out of JavaScript, JSON and source maps, sorted into
recon categories. Pure functions over text, no network, so they are
cheap to test and safe to run in a worker thread.

extract(text) returns {category: set(values)}. Values are capped in length and
count per file so one hostile 5 MB bundle can't flood the database.
"""
from __future__ import annotations

import base64
import ipaddress
import json
import re
from urllib.parse import parse_qsl, unquote, urljoin, urlsplit

# Category ids are stable API values; labels/explanations live in the dashboard.
CATEGORIES = (
    "endpoints", "gql_queries", "gql_mutations", "gql_subscriptions", "gql_fragments",
    "npm_packages", "emails", "cloud_assets", "domains", "internal", "guids",
    "social_urls", "port_urls", "file_urls", "params", "pii", "headers", "keywords", "custom",
    "client_side", "env_vars",
)

MAX_VALUE = 300
MAX_PER_CATEGORY = 500

# ---------------- GraphQL ----------------

# Source form: query GetUser($id: ID!) { ... }
_GQL_OP = re.compile(r"\b(query|mutation|subscription)\s+([A-Za-z_][A-Za-z0-9_]{1,80})\s*[({]")
_GQL_FRAGMENT = re.compile(r"\bfragment\s+([A-Za-z_][A-Za-z0-9_]{0,80})\s+on\s+([A-Za-z_][A-Za-z0-9_]{0,80})")
# Compiled form (graphql-tag / Apollo ship the AST): operation:"query",name:{kind:"Name",value:"GetUser"}
_GQL_AST_OP = re.compile(
    r"""operation["']?\s*:\s*["'](query|mutation|subscription)["']\s*,\s*name["']?\s*:\s*\{\s*"""
    r"""["']?kind["']?\s*:\s*["']Name["']\s*,\s*["']?value["']?\s*:\s*["']([A-Za-z_][A-Za-z0-9_]{0,80})["']""")
_GQL_AST_FRAGMENT = re.compile(
    r"""kind["']?\s*:\s*["']FragmentDefinition["']\s*,\s*name["']?\s*:\s*\{\s*"""
    r"""["']?kind["']?\s*:\s*["']Name["']\s*,\s*["']?value["']?\s*:\s*["']([A-Za-z_][A-Za-z0-9_]{0,80})["']""")
_GQL_KEY = {"query": "gql_queries", "mutation": "gql_mutations", "subscription": "gql_subscriptions"}

# ---------------- npm packages ----------------

_NODE_MODULES = re.compile(r"node_modules/((?:@[a-z0-9][a-z0-9._-]*/)?[a-z0-9][a-z0-9._-]*)")
_REQUIRE = re.compile(r"""(?:require\(|\bfrom\s*|\bimport\s*\(?)\s*["']((?:@[a-z0-9][a-z0-9._-]*/)?[a-z0-9][a-z0-9._-]*)(?:/[^"']*)?["']""")
_NPM_NAME = re.compile(r"^(?:@[a-z0-9][a-z0-9._-]*/)?[a-z0-9][a-z0-9._-]*$")
NODE_BUILTINS = frozenset("""
assert async_hooks buffer child_process cluster console constants crypto dgram diagnostics_channel dns
domain events fs http http2 https inspector module net os path perf_hooks process punycode querystring
readline repl stream string_decoder sys timers tls trace_events tty url util v8 vm wasi worker_threads zlib
""".split())

# ---------------- people / identifiers ----------------

_EMAIL = re.compile(r"\b[A-Za-z0-9][A-Za-z0-9._%+-]{0,63}@[A-Za-z0-9][A-Za-z0-9.-]{0,252}\.[A-Za-z]{2,24}\b")
_NOT_EMAIL_TLD = frozenset({"png", "jpg", "jpeg", "gif", "svg", "webp", "css", "js", "ico", "woff", "woff2", "ttf"})
_GUID = re.compile(r"\b[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[1-8][0-9a-fA-F]{3}-[89abAB][0-9a-fA-F]{3}-[0-9a-fA-F]{12}\b")
# Only inside quotes: bare digit runs in minified code are mostly maths.
_PHONE = re.compile(r"""["'](?:tel:)?(\+\d[\d ().-]{8,18}\d)["']""")
_CARD = re.compile(r"""["'](\d(?:[ -]?\d){12,18})["']""")

# ---------------- URLs and hosts ----------------

_URL = re.compile(r"""https?://[A-Za-z0-9._~%-]+(?::\d{1,5})?(?:[/?#][^\s"'`<>\\)\]}]*)?""")
_HOST_LABEL = re.compile(r"^(?!-)[a-z0-9-]{1,63}(?<!-)$")
_PRIVATE_IP = re.compile(
    r"\b(?:127\.\d{1,3}\.\d{1,3}\.\d{1,3}|10\.\d{1,3}\.\d{1,3}\.\d{1,3}|192\.168\.\d{1,3}\.\d{1,3}"
    r"|172\.(?:1[6-9]|2\d|3[01])\.\d{1,3}\.\d{1,3}|169\.254\.\d{1,3}\.\d{1,3})(?::\d{1,5})?\b")
_LOCALHOST = re.compile(r"\blocalhost(?::\d{1,5})?\b")
_INTERNAL_SUFFIXES = (".internal", ".local", ".corp", ".intranet", ".lan", ".localdomain", ".home.arpa")
SOCIAL_HOSTS = {
    "twitter.com", "x.com", "facebook.com", "fb.com", "instagram.com", "linkedin.com", "youtube.com",
    "youtu.be", "tiktok.com", "github.com", "gitlab.com", "t.me", "telegram.me", "discord.gg",
    "discord.com", "reddit.com", "pinterest.com", "medium.com", "threads.net", "bsky.app", "wa.me",
}
# Files worth a look when a URL points at one (backups, configs, data dumps, maps).
INTERESTING_EXT = {
    "json", "xml", "yml", "yaml", "sql", "zip", "tar", "gz", "tgz", "rar", "7z", "bak", "old", "backup",
    "env", "config", "conf", "ini", "log", "txt", "csv", "xls", "xlsx", "doc", "docx", "pdf", "map",
    "pem", "key", "p12", "pfx", "db", "sqlite", "swp", "php", "asp", "aspx", "jsp", "do", "action",
}
STANDARD_PORTS = {80, 443}

# ---------------- client-side risks ----------------

# User-controlled input reaching an HTML/code sink in the same statement: DOM XSS leads.
_DOM_SOURCE = r"(?:location\.(?:hash|search|href)|document\.(?:URL|documentURI|referrer|cookie)|window\.name)"
_DOM_SINK = re.compile(
    r"(\.innerHTML\s*=|\.outerHTML\s*=|insertAdjacentHTML\s*\(|document\.write(?:ln)?\s*\(|\beval\s*\("
    r"|new\s+Function\s*\(|\.html\s*\(|\bsetTimeout\s*\(\s*[^,;\n]{0,80}?\+)[^;\n]{0,160}?" + _DOM_SOURCE)
# A message listener that never reads event.origin trusts any window that can post to it.
_MESSAGE_LISTENER = re.compile(r"""addEventListener\(\s*["']message["']""")

# ---------------- frontend env vars ----------------

# Build tools inline these into bundles; they are public by design but often hold keys.
_ENV_VAR = re.compile(
    r"""\b((?:NEXT_PUBLIC|NUXT_PUBLIC|VITE|REACT_APP|VUE_APP|GATSBY|EXPO_PUBLIC|PUBLIC)_[A-Z0-9_]{2,60})"""
    r"""["']?\s*[:=]\s*["'`]([^"'`\n]{1,200})["'`]""")
SECRET_NAME = re.compile(r"SECRET|PRIVATE|PASS|TOKEN|KEY|AUTH|CRED|DSN|JWT|BEARER|WEBHOOK|SIGN", re.I)
_SECRET_VALUE = re.compile(r"^(?:sk_|rk_|pk_live|ghp_|gho_|github_pat_|xox[abpr]-|AKIA|ASIA|AIza|eyJ|glpat-)"
                           r"|^(?=.*\d)(?=.*[A-Za-z])[^\s/]{24,}$")


def env_value(name: str, value: str) -> str:
    """Public by design, but a secret-looking name or value is stored shortened (and becomes a finding)."""
    return redact(value) if SECRET_NAME.search(name) or _SECRET_VALUE.search(value) else value


def is_redacted(value: str) -> bool:
    return value == "****" or (len(value) == 9 and value[4] == "…")

# ---------------- cloud assets ----------------

_BUCKET = r"([a-z0-9][a-z0-9.-]{1,61}[a-z0-9])"
_CLOUD = [
    ("s3", re.compile(_BUCKET + r"\.s3(?:[.-](?:dualstack\.)?[a-z0-9-]+)?\.amazonaws\.com", re.I)),
    # path style only when s3 is the whole hostname (not bucket.s3.amazonaws.com/key)
    ("s3", re.compile(r"(?<![\w.-])s3(?:[.-](?:dualstack\.)?[a-z0-9-]+)?\.amazonaws\.com/" + _BUCKET, re.I)),
    ("s3", re.compile(r"\bs3://" + _BUCKET, re.I)),
    ("gs", re.compile(r"\bstorage\.googleapis\.com/" + _BUCKET, re.I)),
    ("gs", re.compile(_BUCKET + r"\.storage\.googleapis\.com", re.I)),
    ("gs", re.compile(r"\bgs://" + _BUCKET, re.I)),
    ("azure", re.compile(r"\b([a-z0-9]{3,24})\.blob\.core\.windows\.net", re.I)),
]
_CLOUD_HOST = re.compile(
    r"\b[a-z0-9.-]+\.(?:cloudfront\.net|execute-api\.[a-z0-9-]+\.amazonaws\.com|lambda-url\.[a-z0-9-]+\.on\.aws"
    r"|firebaseio\.com|firebaseapp\.com|appspot\.com|azurewebsites\.net|herokuapp\.com|cognito-idp\.[a-z0-9-]+"
    r"\.amazonaws\.com|amplifyapp\.com|elasticbeanstalk\.com|digitaloceanspaces\.com)\b", re.I)

# shortcut: a hand-picked list of two-part public suffixes, not the full Public
# Suffix List. Good enough for "is this the same registrable domain"; switch to
# tldextract if a target lives under an unusual suffix.
_TWO_PART_SUFFIXES = {
    "co.uk", "org.uk", "ac.uk", "gov.uk", "com.au", "net.au", "org.au", "co.nz", "co.in", "co.jp",
    "co.kr", "com.br", "com.mx", "com.cn", "com.tr", "com.sg", "com.hk", "co.za", "com.ar", "co.id",
    "net.in", "org.in", "gov.in", "ac.in", "com.my", "com.ph", "com.vn", "com.tw", "com.pk",
}


def registrable_domain(host: str) -> str:
    try:
        return str(ipaddress.ip_address(host))  # an address has no parent domain
    except ValueError:
        pass
    parts = host.lower().rstrip(".").split(".")
    if len(parts) >= 3 and ".".join(parts[-2:]) in _TWO_PART_SUFFIXES:
        return ".".join(parts[-3:])
    return ".".join(parts[-2:])


def _valid_host(host: str) -> bool:
    labels = host.split(".")
    return (len(labels) >= 2 and len(host) <= 253 and labels[-1].isalpha()
            and all(_HOST_LABEL.match(l) for l in labels))


def _ip_ok(text: str) -> bool:
    return all(0 <= int(o) <= 255 for o in text.split(":")[0].split("."))


def luhn_ok(digits: str) -> bool:
    total = 0
    for i, ch in enumerate(reversed(digits)):
        d = int(ch)
        if i % 2:
            d = d * 2 - 9 if d > 4 else d * 2
        total += d
    return total % 10 == 0


def _card(raw: str) -> str | None:
    digits = re.sub(r"[ -]", "", raw)
    # Visa, Mastercard, Amex, Discover prefixes; all-same-digit test strings are skipped.
    if not re.match(r"^(?:4\d{12}(?:\d{3})?|5[1-5]\d{14}|2[2-7]\d{14}|3[47]\d{13}|6(?:011|5\d\d)\d{12})$", digits):
        return None
    if len(set(digits)) <= 2 or not luhn_ok(digits):
        return None
    return f"card ****{digits[-4:]}"


def redact(secret: str) -> str:
    secret = secret.strip()
    return f"{secret[:4]}…{secret[-4:]}" if len(secret) > 12 else "****"


def _add(out: dict, key: str, value: str):
    value = value.strip()
    if not value:
        return
    bucket = out.setdefault(key, set())
    if len(bucket) < MAX_PER_CATEGORY:
        bucket.add(value[:MAX_VALUE])


def _urls(text: str, out: dict):
    for match in _URL.finditer(text):
        raw = match.group(0).rstrip(".,;:")
        try:
            parts = urlsplit(raw)
            host = (parts.hostname or "").lower().rstrip(".")
            port = parts.port
        except ValueError:
            continue
        if not host:
            continue
        if host == "localhost" or host.endswith(_INTERNAL_SUFFIXES) or _PRIVATE_IP.fullmatch(host):
            _add(out, "internal", raw)
            continue
        if not _valid_host(host):
            continue
        _add(out, "domains", host)
        if host.removeprefix("www.") in SOCIAL_HOSTS:
            _add(out, "social_urls", raw)
        if port and port not in STANDARD_PORTS:
            _add(out, "port_urls", raw)
        ext = parts.path.rsplit(".", 1)[-1].lower() if "." in parts.path.rsplit("/", 1)[-1] else ""
        if ext in INTERESTING_EXT:
            _add(out, "file_urls", raw)
        for name, _ in parse_qsl(parts.query, keep_blank_values=True):
            if 0 < len(name) <= 60:
                _add(out, "params", name)


def extract(text: str, keywords=(), rules=()) -> dict[str, set[str]]:
    """keywords: strings to find (case-insensitive), reported with context.
    rules: (name, compiled regex) custom secret patterns; matches are redacted."""
    out: dict[str, set[str]] = {}

    for kind, name in _GQL_OP.findall(text):
        _add(out, _GQL_KEY[kind], name)
    for kind, name in _GQL_AST_OP.findall(text):
        _add(out, _GQL_KEY[kind], name)
    for name, on in _GQL_FRAGMENT.findall(text):
        _add(out, "gql_fragments", f"{name} on {on}")
    for name in _GQL_AST_FRAGMENT.findall(text):
        _add(out, "gql_fragments", name)

    for pkg in _NODE_MODULES.findall(text) + _REQUIRE.findall(text):
        if pkg not in NODE_BUILTINS and not pkg.startswith("node:") and _NPM_NAME.match(pkg) and len(pkg) <= 214:
            _add(out, "npm_packages", pkg)

    for email in _EMAIL.findall(text):
        if email.rsplit(".", 1)[-1].lower() not in _NOT_EMAIL_TLD and "@2x" not in email and "@3x" not in email:
            _add(out, "emails", email.lower())

    for kind, pattern in _CLOUD:
        for bucket in pattern.findall(text):
            if kind == "azure":
                _add(out, "cloud_assets", f"azure://{bucket.lower()}")
            elif not bucket.lower().startswith(("s3", "www.")):  # "s3.amazonaws.com" matched as a bucket
                _add(out, "cloud_assets", f"{kind}://{bucket.lower()}")
    for host in _CLOUD_HOST.findall(text):
        _add(out, "cloud_assets", host.lower())

    _urls(text, out)
    in_urls = " ".join(out.get("internal", ()))  # bare matches already reported inside a URL
    for match in _PRIVATE_IP.findall(text) + _LOCALHOST.findall(text):
        if match not in in_urls and (match.startswith("localhost") or _ip_ok(match)):
            _add(out, "internal", match)

    for match in _DOM_SINK.finditer(text):
        _add(out, "client_side", "DOM XSS lead: " + " ".join(match.group(0).split())[:160])
    for match in _MESSAGE_LISTENER.finditer(text):
        # a lead: a handler passed by name, or one longer than this window, isn't read
        body = text[match.end(): match.end() + 600].split("addEventListener", 1)[0]
        if not re.search(r"\.origin\b", body):
            snippet = " ".join(text[match.start(): match.start() + 120].split())
            _add(out, "client_side", "message listener, no origin check seen: " + snippet)

    for name, value in _ENV_VAR.findall(text):
        _add(out, "env_vars", f"{name}={env_value(name, value)}")

    for guid in _GUID.findall(text):
        _add(out, "guids", guid.lower())

    for phone in _PHONE.findall(text):
        digits = re.sub(r"\D", "", phone)
        if 10 <= len(digits) <= 15:
            _add(out, "pii", f"phone {phone}")
    for raw in _CARD.findall(text):
        card = _card(raw)
        if card:
            _add(out, "pii", card)

    lowered = text.lower()
    for word in keywords:
        needle = word.lower()
        start, hits = 0, 0
        while hits < 20:
            i = lowered.find(needle, start)
            if i < 0:
                break
            snippet = " ".join(text[max(0, i - 40): i + len(needle) + 40].split())
            _add(out, "keywords", f"{word}: {snippet}")
            start, hits = i + len(needle), hits + 1

    for name, pattern in rules:
        for n, match in enumerate(pattern.finditer(text)):
            if n >= 50:
                break
            _add(out, "custom", f"{name}: {redact(match.group(0))}")

    return out


# ---------------- source maps ----------------

_MAP_COMMENT = re.compile(r"[#@]\s*sourceMappingURL\s*=\s*(\S+)")


def source_map_url(js_text: str, js_url: str | None) -> str | None:
    """The map a bundle points at: an absolute URL, or a data: URI for inline maps."""
    found = _MAP_COMMENT.findall(js_text[-5000:])  # the comment is the last line in practice
    if not found:
        return None
    ref = found[-1].strip("'\"*/ ")
    if ref.startswith("data:"):
        return ref
    if not js_url:
        return None  # pasted code: nothing to resolve a relative map against
    url = urljoin(js_url, ref)
    return url if url.startswith(("http://", "https://")) else None


MAX_DATA_URI = 20 * 1024 * 1024


def decode_data_uri(uri: str) -> str | None:
    head, _, body = uri.partition(",")
    if len(body) > MAX_DATA_URI:
        return None  # same cap as a fetched map
    try:
        return base64.b64decode(body).decode(errors="replace") if ";base64" in head else unquote(body)
    except ValueError:
        return None


def parse_source_map(text: str) -> list[tuple[str, str | None]]:
    """[(original source path, its content or None)] from a v3 source map."""
    try:
        data = json.loads(text)
    except (json.JSONDecodeError, ValueError):
        return []
    if not isinstance(data, dict) or not isinstance(data.get("sources"), list):
        return []
    contents = data.get("sourcesContent") if isinstance(data.get("sourcesContent"), list) else []
    out = []
    for i, src in enumerate(data["sources"]):
        if not isinstance(src, str):
            continue
        content = contents[i] if i < len(contents) and isinstance(contents[i], str) else None
        out.append((src, content))
    return out
