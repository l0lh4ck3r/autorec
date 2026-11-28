"""
Data access layer. Every read/write is scoped by scan_id.

v1 bug fixed here: v1's add_url/add_finding/get_findings/get_urls etc. never
took or filtered by scan_id at all, so results from every scan you'd ever
run piled into the same global queries - a fresh scan would show findings
from unrelated past targets. Here every table carries scan_id and every
getter requires it.
"""
from __future__ import annotations

import json
from datetime import datetime, timezone


# Scans that don't refresh a target's inventory. URL and code scans are compared
# only with earlier scans of the same kind; domain scans never with them.
_NOT_INVENTORY = "profile NOT IN ('cve_watch', 'url_scan', 'code_scan')"


def _now() -> str:
    return datetime.now(timezone.utc).isoformat()


class Repository:
    def __init__(self, db, scope=None):
        self.db = db
        # callable(value) -> bool; out-of-scope assets/urls are never stored
        self.scope = scope

    # ---------------- scans ----------------

    async def create_scan(self, target: str, profile: str) -> int:
        return await self.db.execute(
            "INSERT INTO scans(target, profile, status, started_at) VALUES (?, ?, 'running', ?)",
            (target, profile, _now()),
        )

    async def complete_scan(self, scan_id: int, status: str = "completed", error: str | None = None):
        await self.db.execute(
            "UPDATE scans SET status = ?, completed_at = ?, error = ? WHERE id = ?",
            (status, _now(), error, scan_id),
        )

    async def set_workspace(self, scan_id: int, workspace: str):
        await self.db.execute("UPDATE scans SET workspace = ? WHERE id = ?", (workspace, scan_id))

    async def mark_running(self, scan_id: int):
        await self.db.execute(
            "UPDATE scans SET status = 'running', completed_at = NULL, error = NULL WHERE id = ?",
            (scan_id,),
        )

    async def create_scan_if_capacity(self, target: str, profile: str, max_running: int,
                                      options: dict | None = None) -> int | None:
        """Insert a running scan only if fewer than max_running are running. One
        statement, so concurrent requests can't both pass a separate count check."""
        cursor = await self.db.conn.execute(
            """INSERT INTO scans(target, profile, status, started_at, options)
               SELECT ?, ?, 'running', ?, ?
               WHERE (SELECT COUNT(*) FROM scans WHERE status = 'running') < ?""",
            (target, profile, _now(), json.dumps(options) if options else None, max_running),
        )
        await self.db.conn.commit()
        return cursor.lastrowid if cursor.rowcount == 1 else None

    async def claim_for_resume(self, scan_id: int, max_running: int) -> bool:
        """Mark a scan running for resume, atomically: two quick resume requests
        used to both pass a read-then-write check and run in one workspace."""
        cursor = await self.db.conn.execute(
            """UPDATE scans SET status = 'running', completed_at = NULL, error = NULL
               WHERE id = ? AND status != 'running'
                 AND (SELECT COUNT(*) FROM scans WHERE status = 'running') < ?""",
            (scan_id, max_running),
        )
        await self.db.conn.commit()
        return cursor.rowcount == 1

    async def create_queued_scan(self, target: str, profile: str, options: dict | None = None) -> int:
        """Bulk scans past the running cap wait as 'queued'; the scheduler starts them."""
        return await self.db.execute(
            "INSERT INTO scans(target, profile, status, started_at, options) VALUES (?, ?, 'queued', ?, ?)",
            (target, profile, _now(), json.dumps(options) if options else None),
        )

    async def claim_scan(self, scan_id: int, max_running: int) -> bool:
        """queued -> running in one statement, only if there is room under the cap."""
        cursor = await self.db.conn.execute(
            """UPDATE scans SET status = 'running', started_at = ? WHERE id = ? AND status = 'queued'
                 AND (SELECT COUNT(*) FROM scans WHERE status = 'running') < ?""",
            (_now(), scan_id, max_running),
        )
        await self.db.conn.commit()
        return cursor.rowcount == 1

    async def claim_queued(self, max_running: int):
        """Oldest queued scan, started if there is room; None when nothing can start."""
        row = await self.db.fetchone("SELECT id FROM scans WHERE status = 'queued' ORDER BY id LIMIT 1")
        if row and await self.claim_scan(row["id"], max_running):
            return await self.get_scan(row["id"])
        return None

    async def copy_scan(self, scan_id: int) -> int:
        """A queued re-run of a scan: same target, profile, options and inputs (Rescan / monitoring).
        The copy remembers its chain, so monitoring a URL scan follows that scan's own inputs."""
        src = await self.get_scan(scan_id)
        options = json.loads(src["options"]) if src["options"] else {}
        options["chain"] = options.get("chain") or src["id"]
        new_id = await self.db.execute(
            "INSERT INTO scans(target, profile, status, started_at, options) VALUES (?, ?, 'queued', ?, ?)",
            (src["target"], src["profile"], _now(), json.dumps(options)))
        await self.db.execute(
            "INSERT INTO scan_inputs(scan_id, kind, name, content) "
            "SELECT ?, kind, name, content FROM scan_inputs WHERE scan_id = ? ORDER BY id", (new_id, scan_id))
        return new_id

    # A chain is the runs monitoring follows: for domain scans every scan of the same
    # target and profile; for URL/code scans (different inputs under one target) a scan
    # and its rescans only.
    _SAME_CHAIN = """CASE WHEN s.profile IN ('url_scan', 'code_scan')
            THEN COALESCE(json_extract(t.options, '$.chain'), t.id) = COALESCE(json_extract(s.options, '$.chain'), s.id)
                 AND t.profile = s.profile
            ELSE t.target = s.target AND t.profile = s.profile END"""

    async def latest_in_chain(self, scan):
        return await self.db.fetchone(
            f"SELECT t.* FROM scans t, scans s WHERE s.id = ? AND {self._SAME_CHAIN} ORDER BY t.id DESC LIMIT 1",
            (scan["id"],))

    async def monitored_scans(self):
        """Newest scan of each chain that has monitoring switched on."""
        return await self.db.fetchall(
            f"""SELECT * FROM scans s
               WHERE json_extract(s.options, '$.monitor_hours') > 0
                 AND s.id = (SELECT MAX(t.id) FROM scans t WHERE {self._SAME_CHAIN})
               ORDER BY s.id DESC""")

    async def set_monitor(self, scan_id: int, hours: int | None):
        scan = await self.get_scan(scan_id)
        options = json.loads(scan["options"]) if scan["options"] else {}
        if hours:
            options["monitor_hours"] = hours
        else:
            options.pop("monitor_hours", None)
        await self.db.execute("UPDATE scans SET options = ? WHERE id = ?", (json.dumps(options) or None, scan_id))

    async def delete_finished_scan(self, scan_id: int) -> bool:
        """Deletes a scan and, by cascade, its results. Never a running or queued one."""
        cursor = await self.db.conn.execute(
            "DELETE FROM scans WHERE id = ? AND status NOT IN ('running', 'queued')", (scan_id,))
        await self.db.conn.commit()
        return cursor.rowcount == 1

    async def expired_scan_ids(self, cutoff: str) -> list[int]:
        """Finished before cutoff. Keeps the newest scan of each target and profile (the
        baseline that alerts compare with) and every scan monitoring still follows."""
        rows = await self.db.fetchall(
            """SELECT id FROM scans WHERE status NOT IN ('running', 'queued') AND completed_at < ?
                 AND id NOT IN (SELECT MAX(id) FROM scans GROUP BY target, profile)
               ORDER BY id""", (cutoff,))
        monitored = {r["id"] for r in await self.monitored_scans()}
        return [r["id"] for r in rows if r["id"] not in monitored]

    async def drop_headers(self, scan_id: int):
        """Forget a finished scan's custom headers (often login tokens); keeps their names."""
        scan = await self.get_scan(scan_id)
        options = json.loads(scan["options"]) if scan and scan["options"] else {}
        if headers := options.pop("headers", None):
            options["headers_removed"] = sorted(headers)
            await self.db.execute("UPDATE scans SET options = ? WHERE id = ?", (json.dumps(options), scan_id))

    async def drop_unneeded_headers(self, scan_id: int):
        """Called after a completed scan: nothing resumes it, so its headers go unless
        monitoring repeats it. Earlier completed runs in its chain are superseded."""
        scan = await self.get_scan(scan_id)
        options = json.loads(scan["options"]) if scan["options"] else {}
        earlier = await self.db.fetchall(
            f"SELECT t.id FROM scans t, scans s WHERE s.id = ? AND t.id < s.id AND t.status = 'completed' "
            f"AND {self._SAME_CHAIN}", (scan_id,))
        for row in earlier:
            await self.drop_headers(row["id"])
        if not options.get("monitor_hours"):
            await self.drop_headers(scan_id)

    async def add_inputs(self, scan_id: int, kind: str, items: list[tuple[str, str]]):
        await self.db.executemany(
            "INSERT INTO scan_inputs(scan_id, kind, name, content) VALUES (?, ?, ?, ?)",
            [(scan_id, kind, name, content) for name, content in items],
        )

    async def get_inputs(self, scan_id: int, kind: str):
        return await self.db.fetchall(
            "SELECT name, content FROM scan_inputs WHERE scan_id = ? AND kind = ? ORDER BY id", (scan_id, kind))

    async def count_running(self) -> int:
        row = await self.db.fetchone("SELECT COUNT(*) AS c FROM scans WHERE status = 'running'")
        return row["c"]

    async def get_scan(self, scan_id: int):
        return await self.db.fetchone("SELECT * FROM scans WHERE id = ?", (scan_id,))

    async def list_scans(self, limit: int = 50):
        return await self.db.fetchall(
            "SELECT * FROM scans ORDER BY id DESC LIMIT ?", (limit,)
        )

    async def get_last_scan(self, target: str, profile: str | None = None):
        """Most recent scan of a target in any status (scheduler uses it). Without a
        profile, CVE-watch scans are ignored: they don't refresh the inventory."""
        if profile:
            return await self.db.fetchone(
                "SELECT * FROM scans WHERE target = ? AND profile = ? ORDER BY id DESC LIMIT 1", (target, profile))
        return await self.db.fetchone(
            f"SELECT * FROM scans WHERE target = ? AND {_NOT_INVENTORY} ORDER BY id DESC LIMIT 1", (target,)
        )

    async def get_previous_scan(self, target: str, before_id: int, profile: str | None = None):
        """Last finished scan of a target before this one (baseline for alerts).
        A URL or code scan's baseline is the previous scan of the same kind."""
        if profile in ("url_scan", "code_scan"):
            return await self.db.fetchone(
                "SELECT * FROM scans WHERE target = ? AND id < ? AND profile = ? "
                "AND status IN ('completed', 'partial') ORDER BY id DESC LIMIT 1",
                (target, before_id, profile))
        return await self.db.fetchone(
            "SELECT * FROM scans WHERE target = ? AND id < ? AND status IN ('completed', 'partial') "
            f"AND {_NOT_INVENTORY} "
            "ORDER BY id DESC LIMIT 1",
            (target, before_id),
        )

    async def mark_interrupted(self) -> int:
        """At startup nothing can be running; a 'running' row is a scan the last
        process died in. Without this, the scheduler would wait on it forever."""
        rows = await self.db.fetchall("SELECT id FROM scans WHERE status = 'running'")
        await self.db.execute(
            "UPDATE scans SET status = 'failed', completed_at = ?, "
            "error = 'interrupted: server stopped mid-scan (resume it to continue)' WHERE status = 'running'",
            (_now(),),
        )
        return len(rows)

    async def get_latest_scan_for_target(self, target: str):
        return await self.db.fetchone(
            "SELECT * FROM scans WHERE target = ? AND status IN ('completed', 'partial') "
            f"AND {_NOT_INVENTORY} "
            "ORDER BY id DESC LIMIT 1",
            (target,),
        )

    # ---------------- assets ----------------

    async def add_asset(self, scan_id: int, asset_type: str, asset_value: str, extra: dict | None = None):
        if self.scope and not self.scope(asset_value):
            return
        now = _now()
        await self.db.execute(
            """
            INSERT INTO assets(scan_id, asset_type, asset_value, extra, first_seen, last_seen)
            VALUES (?, ?, ?, ?, ?, ?)
            ON CONFLICT(scan_id, asset_type, asset_value)
            DO UPDATE SET last_seen = excluded.last_seen,
                          extra = COALESCE(excluded.extra, assets.extra)
            """,
            (scan_id, asset_type, asset_value, json.dumps(extra) if extra else None, now, now),
        )

    async def get_assets(self, scan_id: int):
        return await self.db.fetchall(
            "SELECT * FROM assets WHERE scan_id = ? ORDER BY asset_type, asset_value", (scan_id,)
        )

    async def count_assets(self, scan_id: int) -> int:
        row = await self.db.fetchone("SELECT COUNT(*) AS c FROM assets WHERE scan_id = ?", (scan_id,))
        return row["c"]

    # ---------------- urls ----------------

    async def add_url(self, scan_id: int, url: str, source: str | None = None,
                       status_code: int | None = None, content_type: str | None = None):
        if self.scope and not self.scope(url):
            return
        await self.db.execute(
            """
            INSERT INTO urls(scan_id, url, source, status_code, content_type, discovered_at)
            VALUES (?, ?, ?, ?, ?, ?)
            ON CONFLICT(scan_id, url)
            DO UPDATE SET status_code = COALESCE(excluded.status_code, urls.status_code),
                          content_type = COALESCE(excluded.content_type, urls.content_type),
                          source = COALESCE(urls.source, excluded.source)
            """,
            (scan_id, url, source, status_code, content_type, _now()),
        )

    async def add_urls(self, scan_id: int, urls: list[str], source: str):
        """Bulk add_url in one transaction (one commit instead of one per URL)."""
        rows = [(scan_id, u, source, _now()) for u in urls if not self.scope or self.scope(u)]
        await self.db.executemany(
            """
            INSERT INTO urls(scan_id, url, source, discovered_at) VALUES (?, ?, ?, ?)
            ON CONFLICT(scan_id, url) DO UPDATE SET source = COALESCE(urls.source, excluded.source)
            """,
            rows,
        )

    async def get_urls(self, scan_id: int):
        return await self.db.fetchall(
            "SELECT * FROM urls WHERE scan_id = ? ORDER BY discovered_at DESC", (scan_id,)
        )

    async def count_urls(self, scan_id: int) -> int:
        row = await self.db.fetchone("SELECT COUNT(*) AS c FROM urls WHERE scan_id = ?", (scan_id,))
        return row["c"]

    # ---------------- technologies ----------------

    async def add_technology(self, scan_id: int, host: str, technology: str):
        await self.db.execute(
            "INSERT OR IGNORE INTO technologies(scan_id, host, technology) VALUES (?, ?, ?)",
            (scan_id, host, technology),
        )

    async def get_technologies(self, scan_id: int):
        return await self.db.fetchall(
            "SELECT * FROM technologies WHERE scan_id = ? ORDER BY technology", (scan_id,)
        )

    async def count_technologies(self, scan_id: int) -> int:
        row = await self.db.fetchone(
            "SELECT COUNT(*) AS c FROM technologies WHERE scan_id = ?", (scan_id,)
        )
        return row["c"]

    # ---------------- javascript / params ----------------

    async def get_prior_findings(self, target: str, before_id: int) -> set[tuple[str, str]]:
        """(title, evidence) of every finding any earlier scan of this target made."""
        rows = await self.db.fetchall(
            "SELECT f.title, f.evidence FROM findings f JOIN scans s ON s.id = f.scan_id "
            "WHERE s.target = ? AND s.id < ?", (target, before_id))
        return {(r["title"], r["evidence"]) for r in rows}

    async def save_js_file(self, scan_id: int, url: str, sha256: str, endpoints: list[str]):
        await self.db.execute(
            """INSERT INTO javascript_files(scan_id, url, sha256, endpoints) VALUES (?, ?, ?, ?)
               ON CONFLICT(scan_id, url) DO UPDATE SET sha256 = excluded.sha256, endpoints = excluded.endpoints""",
            (scan_id, url, sha256, json.dumps(endpoints)),
        )

    async def get_js_files(self, scan_id: int):
        return await self.db.fetchall("SELECT * FROM javascript_files WHERE scan_id = ?", (scan_id,))

    async def favicon_groups(self, scan_id: int):
        return await self.db.fetchall(
            """SELECT json_extract(extra, '$.favicon') AS favicon, COUNT(*) AS hosts,
                      group_concat(asset_value, ' ') AS urls
               FROM assets WHERE scan_id = ? AND asset_type = 'http_service'
                 AND json_extract(extra, '$.favicon') IS NOT NULL
               GROUP BY favicon ORDER BY hosts DESC""", (scan_id,))

    async def add_javascript_file(self, scan_id: int, url: str):
        await self.db.execute(
            "INSERT OR IGNORE INTO javascript_files(scan_id, url) VALUES (?, ?)", (scan_id, url)
        )

    async def add_parameter(self, scan_id: int, url: str, parameter: str):
        await self.db.execute(
            "INSERT OR IGNORE INTO parameters(scan_id, url, parameter) VALUES (?, ?, ?)",
            (scan_id, url, parameter),
        )

    async def get_parameters(self, scan_id: int):
        return await self.db.fetchall(
            "SELECT * FROM parameters WHERE scan_id = ? ORDER BY url", (scan_id,)
        )

    async def count_parameters(self, scan_id: int) -> int:
        row = await self.db.fetchone(
            "SELECT COUNT(*) AS c FROM parameters WHERE scan_id = ?", (scan_id,)
        )
        return row["c"]

    # ---------------- screenshots ----------------

    async def add_screenshot(self, scan_id: int, host: str, image_path: str):
        await self.db.execute(
            "INSERT INTO screenshots(scan_id, host, image_path, created_at) VALUES (?, ?, ?, ?)",
            (scan_id, host, image_path, _now()),
        )

    async def get_screenshots(self, scan_id: int):
        return await self.db.fetchall(
            "SELECT * FROM screenshots WHERE scan_id = ? ORDER BY id DESC", (scan_id,)
        )

    async def count_screenshots(self, scan_id: int) -> int:
        row = await self.db.fetchone(
            "SELECT COUNT(*) AS c FROM screenshots WHERE scan_id = ?", (scan_id,)
        )
        return row["c"]

    # ---------------- findings ----------------

    async def add_finding(self, scan_id: int, severity: str, score: int, title: str,
                           evidence: str, source: str = "correlation",
                           cve: str | None = None, verified: bool | None = None,
                           template: str | None = None):
        await self.db.execute(
            """
            INSERT INTO findings(scan_id, severity, score, title, evidence, source, created_at, cve, verified, template)
            SELECT ?, ?, ?, ?, ?, ?, ?, ?, ?, ?
            WHERE NOT EXISTS (
                SELECT 1 FROM findings WHERE scan_id = ? AND title = ? AND evidence = ?
            )
            """,
            (scan_id, severity, score, title, evidence, source, _now(), cve,
             None if verified is None else int(verified), template, scan_id, title, evidence),
        )

    async def get_cve_findings(self, scan_id: int):
        return await self.db.fetchall(
            "SELECT id, score, cve FROM findings WHERE scan_id = ? AND cve IS NOT NULL AND cve != ''",
            (scan_id,),
        )

    async def set_finding_risk(self, finding_id: int, kev: bool, epss: float | None, score: int):
        await self.db.execute(
            "UPDATE findings SET kev = ?, epss = ?, score = ? WHERE id = ?",
            (int(kev), epss, score, finding_id),
        )

    async def get_san_subdomains(self, scan_id: int) -> list[str]:
        """Names a passive source can miss: TLS cert SANs and hosts found in JS.
        dnsx resolves them in the next scan."""
        rows = await self.db.fetchall(
            "SELECT asset_value FROM assets WHERE scan_id = ? AND asset_type = 'subdomain' "
            "AND json_extract(extra, '$.source') IN ('tlsx_san', 'js')",
            (scan_id,),
        )
        return [r["asset_value"] for r in rows]

    async def get_finding(self, finding_id: int):
        return await self.db.fetchone("SELECT * FROM findings WHERE id = ?", (finding_id,))

    async def set_validation(self, finding_id: int, verdict: str, note: str):
        await self.db.execute(
            "UPDATE findings SET validation = ?, validation_note = ? WHERE id = ?",
            (verdict, note, finding_id),
        )

    async def get_findings(self, scan_id: int):
        return await self.db.fetchall(
            """SELECT f.*, t.status AS triage FROM findings f
               JOIN scans s ON s.id = f.scan_id
               LEFT JOIN finding_triage t
                 ON t.target = s.target AND t.title = f.title AND t.evidence = f.evidence
               WHERE f.scan_id = ? ORDER BY f.score DESC""", (scan_id,)
        )

    async def all_findings(self):
        """Every finding of every scan, with its scan's target and profile and your triage decision."""
        return await self.db.fetchall(
            """SELECT f.*, s.target, s.profile, t.status AS triage FROM findings f
               JOIN scans s ON s.id = f.scan_id
               LEFT JOIN finding_triage t
                 ON t.target = s.target AND t.title = f.title AND t.evidence = f.evidence
               ORDER BY f.id""")

    async def completed_scans(self):
        return await self.db.fetchall(
            "SELECT id, target, profile, started_at FROM scans WHERE status = 'completed' ORDER BY id")

    async def set_triage(self, finding_id: int, status: str | None) -> bool:
        """status None clears it. False when there is no such finding."""
        row = await self.db.fetchone(
            "SELECT s.target, f.title, f.evidence FROM findings f JOIN scans s ON s.id = f.scan_id "
            "WHERE f.id = ?", (finding_id,))
        if not row:
            return False
        key = (row["target"], row["title"], row["evidence"])
        if status is None:
            await self.db.execute(
                "DELETE FROM finding_triage WHERE target = ? AND title = ? AND evidence = ?", key)
        else:
            await self.db.execute(
                "INSERT OR REPLACE INTO finding_triage(target, title, evidence, status, updated_at) "
                "VALUES (?, ?, ?, ?, ?)", (*key, status, _now()))
        return True

    async def count_findings(self, scan_id: int) -> int:
        row = await self.db.fetchone(
            "SELECT COUNT(*) AS c FROM findings WHERE scan_id = ?", (scan_id,)
        )
        return row["c"]

    # ---------------- JS intel (recon categories) ----------------

    async def add_intel(self, scan_id: int, rows: list[tuple[str, str, str]]):
        """rows: (category, value, source_url)."""
        await self.db.executemany(
            "INSERT OR IGNORE INTO js_intel(scan_id, category, value, source_url) VALUES (?, ?, ?, ?)",
            [(scan_id, c, v, s or "") for c, v, s in rows],
        )

    async def intel_counts(self, scan_id: int) -> dict[str, int]:
        rows = await self.db.fetchall(
            "SELECT category, COUNT(DISTINCT value) AS c FROM js_intel WHERE scan_id = ? GROUP BY category",
            (scan_id,))
        return {r["category"]: r["c"] for r in rows}

    async def intel_values(self, scan_id: int, category: str) -> set[str]:
        rows = await self.db.fetchall(
            "SELECT DISTINCT value FROM js_intel WHERE scan_id = ? AND category = ?", (scan_id, category))
        return {r["value"] for r in rows}

    async def intel_sources(self, scan_id: int, category: str) -> dict[str, str]:
        """value -> one file it was found in (for finding evidence)."""
        rows = await self.db.fetchall(
            "SELECT value, MIN(source_url) AS src FROM js_intel WHERE scan_id = ? AND category = ? GROUP BY value",
            (scan_id, category))
        return {r["value"]: r["src"] for r in rows}

    async def get_intel(self, scan_id: int, category: str, q: str = "", offset: int = 0, limit: int = 200):
        """One row per value, with the files it was found in and how many."""
        like = f"%{q}%"
        rows = await self.db.fetchall(
            """SELECT value, COUNT(*) AS files, group_concat(source_url, char(10)) AS sources
               FROM js_intel WHERE scan_id = ? AND category = ? AND value LIKE ?
               GROUP BY value ORDER BY value LIMIT ? OFFSET ?""",
            (scan_id, category, like, limit, offset))
        total = await self.db.fetchone(
            "SELECT COUNT(DISTINCT value) AS c FROM js_intel WHERE scan_id = ? AND category = ? AND value LIKE ?",
            (scan_id, category, like))
        return total["c"], [{"value": r["value"], "files": r["files"],
                             "sources": [s for s in (r["sources"] or "").split("\n") if s][:20]} for r in rows]

    async def search_intel(self, q: str, category: str | None = None, scan_id: int | None = None,
                           limit: int = 200):
        """Reverse search: where (scan, file) a value was found, newest scans first."""
        sql = ("SELECT i.category, i.value, i.source_url, i.scan_id, s.target FROM js_intel i "
               "JOIN scans s ON s.id = i.scan_id WHERE i.value LIKE ?")
        params: list = [f"%{q}%"]
        if category:
            sql += " AND i.category = ?"
            params.append(category)
        if scan_id:
            sql += " AND i.scan_id = ?"
            params.append(scan_id)
        sql += " ORDER BY i.scan_id DESC, i.category, i.value LIMIT ?"
        params.append(limit)
        return await self.db.fetchall(sql, tuple(params))

    # ---------------- custom secret rules ----------------

    async def list_rules(self, enabled_only: bool = False):
        sql = "SELECT * FROM custom_rules" + (" WHERE enabled = 1" if enabled_only else "") + " ORDER BY id"
        return await self.db.fetchall(sql)

    async def add_rule(self, name: str, pattern: str, severity: str) -> int:
        return await self.db.execute(
            "INSERT INTO custom_rules(name, pattern, severity, enabled, created_at) VALUES (?, ?, ?, 1, ?)",
            (name, pattern, severity, _now()))

    async def set_rule_enabled(self, rule_id: int, enabled: bool) -> bool:
        cursor = await self.db.conn.execute(
            "UPDATE custom_rules SET enabled = ? WHERE id = ?", (int(enabled), rule_id))
        await self.db.conn.commit()
        return cursor.rowcount == 1

    async def delete_rule(self, rule_id: int) -> bool:
        cursor = await self.db.conn.execute("DELETE FROM custom_rules WHERE id = ?", (rule_id,))
        await self.db.conn.commit()
        return cursor.rowcount == 1

    # ---------------- events (persisted progress log) ----------------

    async def add_event(self, scan_id: int, event: str, payload: dict):
        await self.db.execute(
            "INSERT INTO events(scan_id, event, payload, timestamp) VALUES (?, ?, ?, ?)",
            (scan_id, event, json.dumps(payload), _now()),
        )

    async def get_events(self, scan_id: int, after_id: int = 0, limit: int = 1000):
        return await self.db.fetchall(
            "SELECT * FROM events WHERE scan_id = ? AND id > ? ORDER BY id ASC LIMIT ?",
            (scan_id, after_id, limit),
        )

    # ---------------- summary ----------------

    async def scan_counts(self, scan_ids: list[int]) -> dict[int, dict]:
        """URL count and finding counts by severity for many scans, in two queries (the Scans table)."""
        out = {i: {"urls": 0, "findings": {}} for i in scan_ids}
        if not scan_ids:
            return out
        marks = ",".join("?" * len(scan_ids))
        for r in await self.db.fetchall(
                f"SELECT scan_id, COUNT(*) AS c FROM urls WHERE scan_id IN ({marks}) GROUP BY scan_id", scan_ids):
            out[r["scan_id"]]["urls"] = r["c"]
        for r in await self.db.fetchall(
                f"SELECT scan_id, LOWER(severity) AS sev, COUNT(*) AS c FROM findings WHERE scan_id IN ({marks}) "
                "GROUP BY scan_id, LOWER(severity)", scan_ids):
            out[r["scan_id"]]["findings"][r["sev"]] = r["c"]
        return out

    async def get_summary(self, scan_id: int) -> dict:
        return {
            "assets": await self.count_assets(scan_id),
            "urls": await self.count_urls(scan_id),
            "technologies": await self.count_technologies(scan_id),
            "screenshots": await self.count_screenshots(scan_id),
            "findings": await self.count_findings(scan_id),
            "parameters": await self.count_parameters(scan_id),
            "intel": sum((await self.intel_counts(scan_id)).values()),
            "secrets": (await self.db.fetchone(
                "SELECT COUNT(*) AS c FROM findings WHERE scan_id = ? AND source IN ('trufflehog', 'custom_rule')",
                (scan_id,)))["c"],
        }

    # ---------------- diff (used by /scans/{id}/diff) ----------------

    async def diff_assets(self, old_scan_id: int, new_scan_id: int):
        old = {r["asset_value"] for r in await self.get_assets(old_scan_id)}
        new = await self.get_assets(new_scan_id)
        return [r["asset_value"] for r in new if r["asset_value"] not in old]

    async def diff_urls(self, old_scan_id: int, new_scan_id: int):
        old = {r["url"] for r in await self.get_urls(old_scan_id)}
        new = await self.get_urls(new_scan_id)
        return [r["url"] for r in new if r["url"] not in old]

    async def diff_technologies(self, old_scan_id: int, new_scan_id: int):
        old = {(r["host"], r["technology"]) for r in await self.get_technologies(old_scan_id)}
        new = await self.get_technologies(new_scan_id)
        return [
            f"{r['technology']} -> {r['host']}"
            for r in new if (r["host"], r["technology"]) not in old
        ]
