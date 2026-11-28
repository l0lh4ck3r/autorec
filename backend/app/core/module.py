"""
Base class every recon module implements.

A module declares:
  - name:          unique id used in profiles.yaml and the dependency graph
  - dependencies:  names of modules that must complete first
  - optional_dependencies: run after these when the profile has them; never skipped for them
  - timeout:       max seconds before the engine kills it (None = no limit)
  - retries:       how many times to retry on non-zero exit / exception
  - active:        sends traffic to target-owned infrastructure (refused in passive profiles)
  - intrusive:     injects attack payloads (XSS, SQLi, fuzzing). Off unless the program
                   file sets `intrusive_allowed: true`; implies active.
"""
from abc import ABC, abstractmethod

# Shown when a module or tool runs out of time, so the fix is in the message.
TIMEOUT_HINT = "raise it with `timeouts: {%s: <seconds>}` in the program file or profiles.yaml"


class ReconModule(ABC):
    name: str = ""
    dependencies: list[str] = []
    optional_dependencies: list[str] = []
    timeout: int | None = 300
    retries: int = 0
    active: bool = False
    intrusive: bool = False

    @abstractmethod
    async def run(self, context) -> dict:
        """Execute the module. Must return a small dict of summary info
        (e.g. {"found": 12}) which gets attached to progress events."""
        raise NotImplementedError
