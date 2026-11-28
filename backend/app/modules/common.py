"""Small shared helpers so each recon module isn't reinventing
dir-creation / file-writing / event-publishing boilerplate."""
from __future__ import annotations

import asyncio
from dataclasses import dataclass
from pathlib import Path

import httpx

from app.core.module import TIMEOUT_HINT
from app.core.toolrunner import ToolRunner, ToolNotFound


async def run_and_capture(context, module_name: str, argv: list[str], output_file: Path,
                           timeout: int | None = 300, stdin: str | None = None, stderr_filter=None):
    """Runs a tool via argv (no shell), streams its stdout lines live to the
    eventbus, and writes captured stdout to output_file (replaces v1's
    shell `> file` redirection, which required shell=True)."""

    async def on_line(line: str):
        await context.eventbus.publish(
            "tool_output", {"module": module_name, "line": line}
        )

    try:
        result = await ToolRunner.run(argv, timeout=timeout, on_line=on_line, stdin=stdin)
    except ToolNotFound as exc:
        await context.degrade(module_name, str(exc))
        return None

    if result.timed_out:
        await context.degrade(module_name, f"{argv[0]} timed out after {timeout}s; results are partial "
                                           f"({TIMEOUT_HINT % module_name})")
    elif result.returncode != 0 and not result.stdout:
        await context.degrade(module_name, f"{argv[0]} exited with code {result.returncode} and no output")

    if result.stdout:
        output_file.write_text(result.stdout)

    stderr = result.stderr
    if stderr and stderr_filter:
        stderr = "\n".join(line for line in stderr.splitlines() if stderr_filter(line))
    if stderr:
        await context.eventbus.publish(
            "module_warning", {"module": module_name, "message": stderr[-2000:]}
        )

    return result


@dataclass
class CappedResponse:
    status_code: int
    headers: httpx.Headers
    content: bytes
    truncated: bool

    @property
    def text(self) -> str:
        return self.content.decode(errors="replace")


async def get_capped(client, url: str, max_bytes: int, total_timeout: float = 60,
                     method: str = "GET", **kw) -> CappedResponse:
    """GET that stops reading after max_bytes and gives up after total_timeout.
    A hostile server can stream gigabytes (or a gzip bomb, decoded chunk by chunk
    here) or drip one byte at a time; plain client.get() would wait and buffer it all."""
    async def fetch():
        async with client.stream(method, url, **kw) as resp:
            body = bytearray()
            async for chunk in resp.aiter_bytes():
                body += chunk
                if len(body) > max_bytes:
                    return CappedResponse(resp.status_code, resp.headers, bytes(body[:max_bytes]), True)
            return CappedResponse(resp.status_code, resp.headers, bytes(body), False)
    return await asyncio.wait_for(fetch(), total_timeout)


async def check_run(context, module: str, result, seconds, ok_codes: tuple = (0,)) -> bool:
    """Mark the scan partial when a tool timed out or failed, so "0 found" never
    reads as a clean result. Returns True when it did. ok_codes: exit codes that
    are a normal end for this tool. stderr is left out: it can echo headers."""
    if result.timed_out:
        reason = f"timed out after {seconds}s; results are partial ({TIMEOUT_HINT % module})"
    elif result.returncode not in ok_codes:
        reason = f"exited with code {result.returncode}; results are missing or partial"
    else:
        return False
    if module not in context.degraded:  # the first reason is the one shown
        await context.degrade(module, f"{result.cmd[0]} {reason}")
    return True


def read_lines(path: Path) -> list[str]:
    if not path.exists():
        return []
    return [l.strip() for l in path.read_text(errors="ignore").splitlines() if l.strip()]


def parameterized_urls(context, cap: int = 500) -> list[str]:
    """In-scope URLs carrying query parameters, gathered from every URL source
    (gau, waybackurls, katana), deduped so URLs differing only in parameter
    values collapse to one. These are what the fuzzers (nuclei -dast, dalfox)
    actually test."""
    from urllib.parse import urlsplit  # local: only the fuzzers need this

    urls_dir = context.workspace / "urls"
    seen, out = set(), []
    for name in ("gau.txt", "waybackurls.txt", "katana.txt"):
        for url in context.program.filter(read_lines(urls_dir / name)):
            parts = urlsplit(url)
            if "=" not in parts.query:
                continue
            keys = tuple(sorted(p.split("=")[0] for p in parts.query.split("&") if p))
            sig = (parts.netloc, parts.path, keys)
            if sig in seen:
                continue
            seen.add(sig)
            out.append(url)
            if len(out) >= cap:
                return out
    return out


RETRY_STATUS = {429, 500, 502, 503, 504}


async def get_with_retry(client, url: str, attempts: int = 3, base_delay: float = 1.0, **kw):
    """GET for third-party lookups (npm registry, RDAP, S3). Retries only what can
    succeed later: network errors, 429 and 5xx, with exponential backoff and jitter.
    A 404 is an answer, not an error, so it is returned at once."""
    import random

    for attempt in range(1, attempts + 1):
        try:
            resp = await client.get(url, **kw)
            if resp.status_code not in RETRY_STATUS or attempt == attempts:
                return resp
            retry_after = resp.headers.get("retry-after", "")
            delay = float(retry_after) if retry_after.isdigit() else base_delay * 2 ** (attempt - 1)
        except httpx.TransportError:
            if attempt == attempts:
                raise
            delay = base_delay * 2 ** (attempt - 1)
        await asyncio.sleep(min(delay, 30) + random.uniform(0, base_delay))
