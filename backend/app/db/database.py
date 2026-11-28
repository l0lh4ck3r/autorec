"""
Async SQLite wrapper.

v1 used the sync `sqlite3` module directly inside an asyncio app, which
blocks the event loop on every query (no real concurrency benefit from the
async engine). It also created a brand-new .db file per scan and copied the
latest one over `latest.db`, so historical scans weren't queryable together.

Here we use aiosqlite and keep ONE database for the whole app (all scans,
all time), with scan_id foreign keys everywhere, so the dashboard can list
scan history, diff between scans, and search across all of them.
"""
from __future__ import annotations

import contextlib
import os

import aiosqlite
from pathlib import Path

SCHEMA_PATH = Path(__file__).parent / "schema.sql"

# Columns added after release; CREATE TABLE IF NOT EXISTS won't add them to old DBs.
_ADDED_COLUMNS = [
    ("scans", "workspace", "TEXT"),
    ("scans", "options", "TEXT"),
    ("findings", "cve", "TEXT"),
    ("findings", "kev", "INTEGER"),
    ("findings", "epss", "REAL"),
    ("findings", "verified", "INTEGER"),
    ("findings", "template", "TEXT"),
    ("findings", "validation", "TEXT"),
    ("findings", "validation_note", "TEXT"),
    ("javascript_files", "sha256", "TEXT"),
    ("javascript_files", "endpoints", "TEXT"),
]


class Database:
    def __init__(self, db_path: str):
        self.db_path = db_path
        self._conn: aiosqlite.Connection | None = None

    async def connect(self):
        self._conn = await aiosqlite.connect(self.db_path)
        self._conn.row_factory = aiosqlite.Row
        # It holds findings and login headers. Before WAL mode: the -wal file copies these permissions.
        with contextlib.suppress(OSError):
            os.chmod(self.db_path, 0o600)
        await self._conn.execute("PRAGMA secure_delete = ON")  # removed rows and headers are overwritten
        await self._conn.execute("PRAGMA foreign_keys = ON")
        # WAL: API reads don't wait on scan writes; NORMAL: no fsync per commit.
        await self._conn.execute("PRAGMA journal_mode = WAL")
        await self._conn.execute("PRAGMA synchronous = NORMAL")
        await self._conn.execute("PRAGMA busy_timeout = 5000")
        await self._conn.executescript(SCHEMA_PATH.read_text())
        for table, column, kind in _ADDED_COLUMNS:
            cursor = await self._conn.execute(f"PRAGMA table_info({table})")
            if column not in {r["name"] for r in await cursor.fetchall()}:
                await self._conn.execute(f"ALTER TABLE {table} ADD COLUMN {column} {kind}")
        await self._conn.commit()
        return self

    async def close(self):
        if self._conn:
            await self._conn.close()

    @property
    def conn(self) -> aiosqlite.Connection:
        if self._conn is None:
            raise RuntimeError("Database not connected - call connect() first")
        return self._conn

    async def execute(self, query: str, params: tuple = ()) -> int:
        cursor = await self.conn.execute(query, params)
        await self.conn.commit()
        return cursor.lastrowid

    async def executemany(self, query: str, params_list: list[tuple]):
        if not params_list:
            return
        await self.conn.executemany(query, params_list)
        await self.conn.commit()

    async def fetchall(self, query: str, params: tuple = ()) -> list[aiosqlite.Row]:
        cursor = await self.conn.execute(query, params)
        return await cursor.fetchall()

    async def fetchone(self, query: str, params: tuple = ()) -> aiosqlite.Row | None:
        cursor = await self.conn.execute(query, params)
        return await cursor.fetchone()
