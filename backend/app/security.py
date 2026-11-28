"""
Who may talk to the API. AutoRec has no login, so the real threat is the
browser: any page the user visits can send requests to 127.0.0.1. These
settings let the dashboard, the MCP server and the CLI in, and keep other
web pages out.

Override with comma-separated env vars if you serve the dashboard elsewhere:
AUTOREC_ALLOWED_ORIGINS, AUTOREC_ALLOWED_HOSTS.

Set AUTOREC_API_TOKEN to also require a token. The checks below only stop web
pages; without a token any program on this computer can use the API.
"""
from __future__ import annotations

import hashlib
import hmac
import os

# Browsers only let a page send a custom header after a CORS preflight, which a
# disallowed origin fails - so requiring it on state-changing requests blocks
# cross-site POSTs that skip the preflight (no body, or form-encoded).
CLIENT_HEADER = "X-AutoRec-Client"


def _csv(name: str, default: str) -> list[str]:
    return [v.strip().rstrip("/") for v in os.environ.get(name, default).split(",") if v.strip()]


ALLOWED_ORIGINS = _csv(
    "AUTOREC_ALLOWED_ORIGINS",
    "http://127.0.0.1:8081,http://localhost:8081,http://127.0.0.1:5173,http://localhost:5173",
)
# Host header allowlist: a DNS-rebinding page reaches 127.0.0.1 but still sends Host: attacker.example
ALLOWED_HOSTS = _csv("AUTOREC_ALLOWED_HOSTS", "127.0.0.1,localhost")
MAX_RUNNING_SCANS = int(os.environ.get("AUTOREC_MAX_RUNNING_SCANS", "3"))


def origin_allowed(origin: str | None) -> bool:
    """No Origin = not a browser page (CLI, MCP server, curl)."""
    return origin is None or origin.rstrip("/") in ALLOWED_ORIGINS


SESSION_COOKIE = "autorec_session"


def api_token() -> str:
    return os.environ.get("AUTOREC_API_TOKEN", "").strip()


def _same(a: str, b: str) -> bool:
    return hmac.compare_digest(a.encode(), b.encode())


def session_value(token: str) -> str:
    """What the dashboard's cookie holds. Not the token itself: browsers send a
    localhost cookie to every web app on this computer, whatever its port."""
    return hmac.new(token.encode(), b"autorec-session", hashlib.sha256).hexdigest()


def token_matches(value) -> bool:
    return isinstance(value, str) and _same(value, api_token())


def authorized(headers, cookies) -> bool:
    """True when no token is set, or the request carries it (header or session cookie)."""
    token = api_token()
    if not token:
        return True
    scheme, _, value = headers.get("authorization", "").partition(" ")
    if scheme.lower() == "bearer" and _same(value, token):
        return True
    return _same(cookies.get(SESSION_COOKIE, ""), session_value(token))
