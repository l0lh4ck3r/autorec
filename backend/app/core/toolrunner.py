"""
Runs external recon tools (subfinder, httpx, nuclei, ...) as subprocesses.

Security notes vs the v1 implementation:
  - Uses create_subprocess_exec with an argv list, NEVER create_subprocess_shell.
    This means user-controlled input (the target) can never be interpreted by
    a shell, closing the command-injection hole that existed in v1's
    f"subfinder -d {target}" + shell=True pattern.
  - Per-call timeout with guaranteed process kill (including child processes
    via process groups) so a hung tool can't stall the whole engine.
  - Optional line callback so the dashboard can stream live tool output over
    the websocket instead of only seeing it after the module finishes.
"""
from __future__ import annotations

import asyncio
import os
import signal
from dataclasses import dataclass, field


# Longest single output line kept. asyncio's 64 KiB default made readline() raise
# on e.g. jsluice output for minified JS, failing the module and orphaning the tool.
STREAM_LIMIT = 16 * 1024 * 1024
# Total output kept in memory per stream. Past this the tool keeps running and its
# output is still drained (so it can't block on a full pipe), but nothing more is kept.
CAPTURE_LIMIT = 256 * 1024 * 1024


class ToolNotFound(Exception):
    pass


class ToolTimeout(Exception):
    pass


@dataclass
class ToolResult:
    cmd: list[str]
    returncode: int
    stdout: str
    stderr: str
    timed_out: bool = False
    stdout_lines: list[str] = field(default_factory=list)


def _kill_group(process):
    try:
        os.killpg(process.pid, signal.SIGKILL)
    except ProcessLookupError:
        pass


class ToolRunner:
    @staticmethod
    async def run(
        argv: list[str],
        *,
        timeout: int | None = 300,
        cwd: str | None = None,
        on_line=None,
        stdin: str | None = None,
    ) -> ToolResult:
        if not argv:
            raise ValueError("argv must be a non-empty list")

        try:
            process = await asyncio.create_subprocess_exec(
                *argv,
                stdin=asyncio.subprocess.PIPE if stdin is not None else None,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE,
                cwd=cwd,
                start_new_session=True,  # own process group -> clean kill
                limit=STREAM_LIMIT,
            )
        except FileNotFoundError as exc:
            raise ToolNotFound(f"binary not found: {argv[0]}") from exc

        if stdin is not None:
            process.stdin.write(stdin.encode())
            await process.stdin.drain()
            process.stdin.close()

        stdout_lines: list[str] = []
        stderr_lines: list[str] = []

        async def _drain(stream, sink: list[str], emit: bool):
            kept = 0
            while True:
                try:
                    line = await stream.readline()
                except ValueError:
                    # Line over STREAM_LIMIT: asyncio has already discarded it; note it, keep reading.
                    stderr_lines.append(f"[autorec] skipped an output line longer than {STREAM_LIMIT} bytes")
                    continue
                if not line:
                    break
                kept += len(line)
                if kept > CAPTURE_LIMIT:
                    if kept - len(line) <= CAPTURE_LIMIT:
                        stderr_lines.append(f"[autorec] output over {CAPTURE_LIMIT} bytes; the rest was discarded")
                    continue
                text = line.decode(errors="replace").rstrip("\n")
                sink.append(text)
                if emit and on_line:
                    await on_line(text)

        try:
            await asyncio.wait_for(
                asyncio.gather(
                    _drain(process.stdout, stdout_lines, True),
                    _drain(process.stderr, stderr_lines, False),
                    process.wait(),
                ),
                timeout=timeout,
            )
            timed_out = False
        except asyncio.TimeoutError:
            timed_out = True
            _kill_group(process)
            await process.wait()
        except BaseException:
            # Cancellation (the engine's module timeout) or any other error: without
            # this the tool kept running as an orphan, still hitting the target.
            _kill_group(process)
            await asyncio.shield(process.wait())
            raise

        return ToolResult(
            cmd=argv,
            returncode=process.returncode if process.returncode is not None else -9,
            stdout="\n".join(stdout_lines),
            stderr="\n".join(stderr_lines),
            timed_out=timed_out,
            stdout_lines=stdout_lines,
        )
