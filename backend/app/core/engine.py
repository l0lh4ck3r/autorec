"""
Scheduler that runs ReconModules respecting their `dependencies`.

Fixes vs v1's Engine.run():
  1. Cycle / dead dependency detection. v1 looped `while completed < total`
     forever if a module's dependency name was misspelled or modules formed
     a cycle, since nothing in the loop guaranteed progress. Here we run in
     graph "waves": if a full pass over the pending modules adds nothing new
     to `completed`, we stop and report exactly which modules are stuck and
     why (missing dependency vs true cycle).
  2. Parallelism. Modules whose dependencies are already satisfied run
     concurrently within a wave (bounded by `max_concurrency`) instead of
     strictly one-at-a-time, which is a meaningful speedup for a profile
     like "full" where gau/waybackurls/gowitness don't depend on each other.
  3. Failure isolation + retries. One module raising no longer kills the
     whole scan. Failures are caught, optionally retried (module.retries),
     recorded, and the module is marked complete either way so independent
     downstream modules can still proceed; only modules that genuinely
     *depend* on the failed one are skipped.
  4. Per-module timeout via asyncio.wait_for, independent of whatever
     timeout (if any) the module applies to its own subprocess calls.
  5. Live progress via the EventBus: module_start, module_done,
     module_failed, module_skipped, scan_complete.
"""
from __future__ import annotations

import asyncio
import contextlib
import time

from app.core.module import TIMEOUT_HINT
from app.core.state import StateManager


# Tools get module.timeout; the engine waits a little longer so a slow tool
# times out on its own and its partial output is kept instead of cancelled.
TIMEOUT_GRACE = 30


class EngineError(Exception):
    pass


class Engine:
    def __init__(self, modules: list, max_concurrency: int = 4, serialize_active: bool = False):
        self.modules = {m.name: m for m in modules}
        # optional_dependencies are waited for only when the profile includes them
        # (javascript waits for katana in "deep", but a URL scan has no katana).
        self.deps = {
            m.name: list(m.dependencies) + [d for d in getattr(m, "optional_dependencies", []) if d in self.modules]
            for m in modules
        }
        self.max_concurrency = max_concurrency
        self.serialize_active = serialize_active
        self._validate_graph()

    def _validate_graph(self):
        for module in self.modules.values():
            for dep in module.dependencies:
                if dep not in self.modules:
                    raise EngineError(
                        f"module '{module.name}' depends on unknown module '{dep}'. "
                        f"Check the profile's module list and spelling."
                    )

    async def run(self, context) -> dict:
        state = StateManager(context.workspace / "state.json")
        saved = state.load()
        # Degraded modules (timed out, tool missing) finished with partial results.
        # They count as done for this run, but resume runs them again.
        completed: set[str] = set(saved.get("completed", [])) - set(saved.get("degraded", []))
        failed: set[str] = set(saved.get("failed", []))
        results: dict[str, dict] = saved.get("results", {})

        semaphore = asyncio.Semaphore(self.max_concurrency)
        self._active_lock = asyncio.Lock()
        pending = {n for n in self.modules if n not in completed}
        # failed modules from a previous run get retried on resume
        failed -= pending
        stalled = False

        while pending:
            ready = [
                self.modules[name]
                for name in pending
                if all(dep in completed or dep in failed for dep in self.deps[name])
            ]

            if not ready:
                # No progress possible: either a true cycle, or every
                # remaining module depends (directly or indirectly) on
                # something that's stuck. Report and stop instead of
                # spinning forever like v1 did.
                stuck = {
                    name: self.deps[name]
                    for name in pending
                }
                await context.eventbus.publish(
                    "scan_stalled",
                    {"stuck_modules": stuck, "completed": sorted(completed), "failed": sorted(failed)},
                )
                stalled = True
                break

            # Skip modules whose dependency actually failed (not just missing)
            blocked = [m for m in ready if any(d in failed for d in m.dependencies)]  # optional ones never block
            runnable = [m for m in ready if m not in blocked]

            for module in blocked:
                await context.eventbus.publish(
                    "module_skipped",
                    {"module": module.name, "reason": "dependency_failed",
                     "dependencies": self.deps[module.name]},
                )
                # failed, not completed, so the skip cascades to this module's dependents
                failed.add(module.name)
                pending.discard(module.name)
                self._save(state, context, completed, failed, results)

            if not runnable:
                continue

            await asyncio.gather(
                *[
                    self._run_one(module, context, semaphore, completed, failed, results, state)
                    for module in runnable
                ]
            )

            for module in runnable:
                pending.discard(module.name)

        await context.eventbus.publish(
            "scan_complete",
            {"completed": sorted(completed), "failed": sorted(failed)},
        )
        return {"completed": sorted(completed), "failed": sorted(failed), "results": results,
                "stalled": stalled}

    @staticmethod
    def _save(state, context, completed, failed, results):
        degraded = sorted(getattr(context, "degraded", {}) or {})
        state.save({"completed": list(completed), "failed": list(failed), "results": results,
                    "degraded": degraded})

    def _active_slot(self, module):
        if self.serialize_active and module.active:
            return self._active_lock
        return contextlib.nullcontext()

    async def _run_one(self, module, context, semaphore, completed, failed, results, state):
        # lock first, so active modules waiting their turn don't hold concurrency slots
        async with self._active_slot(module), semaphore:
            attempts = module.retries + 1
            last_error = None

            for attempt in range(1, attempts + 1):
                await context.eventbus.publish(
                    "module_start",
                    {"module": module.name, "attempt": attempt, "of": attempts},
                )
                started = time.monotonic()
                try:
                    result = await asyncio.wait_for(
                        module.run(context),
                        timeout=module.timeout + TIMEOUT_GRACE if module.timeout else None,
                    )
                    duration = round(time.monotonic() - started, 2)
                    results[module.name] = result or {}
                    completed.add(module.name)
                    await context.eventbus.publish(
                        "module_done",
                        {"module": module.name, "duration_s": duration, "result": result or {}},
                    )
                    self._save(state, context, completed, failed, results)
                    return
                except asyncio.TimeoutError:
                    last_error = f"timed out after {module.timeout}s ({TIMEOUT_HINT % module.name})"
                except Exception as exc:  # noqa: BLE001 - module failures must not crash the engine
                    last_error = f"{type(exc).__name__}: {exc}"

                await context.eventbus.publish(
                    "module_retry" if attempt < attempts else "module_failed",
                    {"module": module.name, "attempt": attempt, "error": last_error},
                )

            failed.add(module.name)
            self._save(state, context, completed, failed, results)
