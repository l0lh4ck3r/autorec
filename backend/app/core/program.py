"""
Per-target rules of engagement: scope, rate limit and the researcher header
bug bounty programs ask for. Loaded from programs/<target>.yaml (see
programs/example.com.yaml.example). With no file, scope is the target and
its subdomains, and no limits or extra headers apply.
"""
from __future__ import annotations

import asyncio
import fnmatch
import ipaddress
import os
import re
import time
from dataclasses import dataclass, field
from pathlib import Path
from urllib.parse import urlsplit

import yaml

PROGRAMS_DIR = Path(os.environ.get("AUTOREC_PROGRAMS_DIR", "programs"))
USER_AGENT = "AutoRec/2.0"
# nuclei templates that request a fixed outside service, so would hand it the custom headers.
# shortcut: a snapshot of the installed templates; recheck when nuclei-templates adds more.
OUTSIDE_NUCLEI_TEMPLATES = "rdap-whois,intercom-identity-misconfiguration,google-gemini-key-exposure"


_ASN = re.compile(r"as\d+")
_HOSTNAME = re.compile(r"[a-z0-9_.-]+")
_NAT64 = ipaddress.ip_network("64:ff9b::/96")
_V4_COMPAT = ipaddress.ip_network("::/96")


def _embedded_ipv4(ip):
    """The IPv4 address inside an IPv6 one (mapped, NAT64, 6to4, compat), or None."""
    if ip.version != 6:
        return None
    if ip.ipv4_mapped or ip.sixtofour:
        return ip.ipv4_mapped or ip.sixtofour
    if ip in _NAT64 or (ip in _V4_COMPAT and int(ip) > 1):
        return ipaddress.IPv4Address(int(ip) & 0xFFFFFFFF)
    return None


def drop_default_port(url: str) -> str:
    """https://host:443 and https://host are one address."""
    try:
        parts = urlsplit(url)
    except ValueError:
        return url
    suffix = {"http": ":80", "https": ":443"}.get(parts.scheme)
    if suffix and parts.netloc.endswith(suffix):
        return parts._replace(netloc=parts.netloc.removesuffix(suffix)).geturl()
    return url


def host_of(value: str) -> str:
    """Hostname or IP from a URL, host:port, host/path or bare host."""
    v = value.strip().lower()
    if "://" in v:
        return (urlsplit(v).hostname or "").rstrip(".")
    v = v.split("/", 1)[0]
    if v.count(":") == 1:  # host:port; a bare IPv6 address has several colons
        v = v.split(":")[0]
    return v.strip("[]").rstrip(".")


def _ip(host: str):
    try:
        return ipaddress.ip_address(host)
    except ValueError:
        return None


def _match(host: str, pattern: str) -> bool:
    ip = _ip(host)
    if ip and "/" in pattern:
        try:
            return ip in ipaddress.ip_network(pattern, strict=False)
        except ValueError:
            return False
    return fnmatch.fnmatchcase(host, pattern)


@dataclass
class Program:
    target: str
    in_scope: list[str]
    out_of_scope: list[str] = field(default_factory=list)
    rate_limit: int | None = None       # HTTP requests/second, per tool
    port_rate: int | None = None        # naabu packets/second (different unit)
    headers: dict[str, str] = field(default_factory=dict)
    active_allowed: bool = True
    intrusive_allowed: bool = False  # XSS/SQLi/fuzzing payloads; opt-in per program
    verify_secrets: bool = False     # TruffleHog calls provider APIs with found keys
    rescan_hours: int | None = None  # scheduler re-scans when the last scan is older
    cve_watch_hours: int | None = None  # scheduler runs the cve_watch profile this often
    rescan_profile: str = "quick"
    webhook: str | None = None       # Discord / Slack / Telegram / {"text"} endpoint
    github_orgs: list[str] = field(default_factory=list)  # github_dorker scans only these
    keywords: list[str] = field(default_factory=list)  # highlighted wherever JS mentions them
    jira: dict | None = None     # {url, email, project, token_env, issue_type}: issues for new findings
    linear: dict | None = None   # {team_id, token_env}: issues for new findings
    timeouts: dict = field(default_factory=dict)  # {module: seconds}, checked by registry.apply_timeouts
    _next_slot: float = field(default=0.0, init=False, repr=False)
    _lock: asyncio.Lock = field(default_factory=asyncio.Lock, init=False, repr=False)

    def allows(self, value: str) -> bool:
        host = host_of(value)
        if not host:
            return False
        if any(_match(host, p) for p in self.out_of_scope):
            return False
        ip = _ip(host)
        if ip:
            # ::ffff:a.b.c.d, NAT64 64:ff9b::/96, 6to4 and IPv4-compatible forms can
            # carry an internal IPv4 inside an address Python calls "global".
            embedded = _embedded_ipv4(ip)
            if embedded is not None and not embedded.is_global:
                return any(_match(host, p) for p in self.in_scope)
            # Public IPs come from resolving in-scope names. Internal ones (loopback,
            # LAN, link-local incl. cloud metadata 169.254.169.254, CGNAT) only when the
            # program lists them explicitly - otherwise scans would hit the user's own network.
            return ip.is_global or any(_match(host, p) for p in self.in_scope)
        if not _HOSTNAME.fullmatch(host):
            return False  # "evil.com#.example.com": URL metacharacters in a bare value
        if _ASN.fullmatch(host):
            return True  # "AS13335" asset values aren't network locations
        if "." not in host:
            return False  # localhost, intranet short names
        return any(_match(host, p) for p in self.in_scope)

    async def internal_hosts(self, hosts, concurrency: int = 50) -> set[str]:
        """Names that resolve to an address allows() rejects, e.g. an in-scope
        x.target.com pointing at 127.0.0.1, 10.x or 169.254.169.254. The name
        passes the scope check; the address must not be scanned."""
        loop = asyncio.get_running_loop()
        semaphore = asyncio.Semaphore(concurrency)

        async def check(host: str) -> str | None:
            if _ip(host):
                return None if self.allows(host) else host
            async with semaphore:
                try:
                    infos = await asyncio.wait_for(loop.getaddrinfo(host, None), 10)
                except asyncio.TimeoutError:
                    return host  # unknown answer: fail closed
                except OSError:
                    return None  # doesn't resolve: nothing internal to reach
            addresses = {info[4][0].split("%")[0] for info in infos}
            return host if any(not self.allows(a) for a in addresses) else None

        return {h for h in await asyncio.gather(*(check(h) for h in set(hosts))) if h}

    def filter(self, values) -> list[str]:
        return [v for v in values if self.allows(v)]

    def http_headers(self) -> dict[str, str]:
        return {"User-Agent": USER_AGENT, **self.headers}

    def header_args(self, flag: str) -> list[str]:
        return [a for k, v in self.headers.items() for a in (flag, f"{k}: {v}")]

    def nuclei_header_args(self) -> list[str]:
        """Custom headers can hold session cookies. -dr: templates that follow redirects
        would carry them to any host."""
        if not self.headers:
            return []
        return [*self.header_args("-H"), "-dr", "-eid", OUTSIDE_NUCLEI_TEMPLATES]

    def rate_args(self, flag: str) -> list[str]:
        return [flag, str(self.rate_limit)] if self.rate_limit else []

    async def throttle(self):
        """Spaces out requests made by our own Python HTTP clients."""
        if not self.rate_limit:
            return
        async with self._lock:
            now = time.monotonic()
            slot = max(now, self._next_slot)
            self._next_slot = slot + 1 / self.rate_limit
        if slot > now:
            await asyncio.sleep(slot - now)


def _positive_int(data: dict, key: str) -> int | None:
    value = data.get(key)
    if value is None:
        return None
    if not isinstance(value, int) or isinstance(value, bool) or value <= 0:
        raise ValueError(f"program file: '{key}' must be a positive integer, got {value!r}")
    return value


def _webhook(value) -> str | None:
    if not value:
        return None
    if not isinstance(value, str) or not value.startswith("https://"):
        raise ValueError("program file: 'webhook' must be an https:// URL")
    return value


_GITHUB_NAME = re.compile(r"^[A-Za-z0-9](?:[A-Za-z0-9-]{0,38})$")


def _github_orgs(value) -> list[str]:
    orgs = value or []
    if not isinstance(orgs, list) or not all(isinstance(o, str) and _GITHUB_NAME.match(o) for o in orgs):
        raise ValueError("program file: 'github_orgs' must be a list of GitHub organisation names")
    return orgs


def _tracker(data: dict, key: str, required: tuple[str, ...]) -> dict | None:
    """Issue-tracker block. The API token is read from the env var it names, never
    from the YAML, so program files can be shared without leaking it."""
    value = data.get(key)
    if not value:
        return None
    if not isinstance(value, dict) or any(not isinstance(value.get(k), str) or not value[k] for k in required):
        raise ValueError(f"program file: '{key}' needs {', '.join(required)}")
    block = {k: str(v) for k, v in value.items()}
    if "url" in block and not block["url"].startswith("https://"):
        raise ValueError(f"program file: '{key}.url' must be an https:// URL")
    if not re.fullmatch(r"[A-Z_][A-Z0-9_]{0,63}", block["token_env"]):
        raise ValueError(f"program file: '{key}.token_env' must be an environment variable name")
    return block


def load_program(target: str, programs_dir: Path | None = None) -> Program:
    ip = _ip(target)
    if ip is None and target.rsplit(".", 1)[-1].isdigit():
        defaults = []  # "1.1" from an old scan: "*.1.1" would match 192.168.1.1
    elif ip is None:
        defaults = [target.lower(), f"*.{target.lower()}"]
    else:  # an address has no subdomains; an internal one needs an explicit in_scope entry
        defaults = [target] if ip.is_global else []
    path = (programs_dir or PROGRAMS_DIR) / f"{target}.yaml"
    if not path.exists():
        return Program(target=target, in_scope=defaults)

    data = yaml.safe_load(path.read_text()) or {}
    headers = {str(k): str(v) for k, v in (data.get("headers") or {}).items()}
    for k, v in headers.items():
        if any(c in k + v for c in "\r\n") or ":" in k or not k.strip():
            raise ValueError(f"program file: invalid header {k!r}")

    return Program(
        target=target,
        in_scope=[p.lower() for p in (data.get("in_scope") or defaults)],
        out_of_scope=[p.lower() for p in (data.get("out_of_scope") or [])],
        rate_limit=_positive_int(data, "rate_limit"),
        port_rate=_positive_int(data, "port_rate"),
        headers=headers,
        active_allowed=bool(data.get("active_allowed", True)),
        intrusive_allowed=bool(data.get("intrusive_allowed", False)),
        verify_secrets=bool(data.get("verify_secrets", False)),
        rescan_hours=_positive_int(data, "rescan_hours"),
        cve_watch_hours=_positive_int(data, "cve_watch_hours"),
        rescan_profile=str(data.get("rescan_profile") or "quick"),
        webhook=_webhook(data.get("webhook")),
        github_orgs=_github_orgs(data.get("github_orgs")),
        keywords=[str(k).strip() for k in (data.get("keywords") or []) if str(k).strip()][:20],
        jira=_tracker(data, "jira", ("url", "email", "project", "token_env")),
        linear=_tracker(data, "linear", ("team_id", "token_env")),
        timeouts=data.get("timeouts") or {},
    )
