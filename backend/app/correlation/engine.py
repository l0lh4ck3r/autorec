"""
Matches discovered URLs against RULES and records findings.

v1 bug fixed: waybackurls_module.py called `engine.analyze_url(url)` twice
per URL (once in the loop body, once again right after the print statement),
silently double-inserting every wayback finding. Centralizing analysis here
with one call site per module avoids that class of copy-paste bug, and we
de-dupe per scan+evidence so re-running a module doesn't pile up duplicates.
"""
from __future__ import annotations

from app.correlation.scorer import Scorer


class CorrelationEngine:
    def __init__(self, repository):
        self.repository = repository
        self.scorer = Scorer()
        self._seen: set[tuple[int, str]] = set()

    async def analyze_url(self, scan_id: int, url: str):
        key = (scan_id, url)
        if key in self._seen:
            return None
        self._seen.add(key)

        finding = self.scorer.lead(url)
        if not finding:
            return None

        await self.repository.add_finding(
            scan_id, finding["severity"], finding["score"], finding["title"], finding["evidence"],
            source="correlation"
        )
        return finding
