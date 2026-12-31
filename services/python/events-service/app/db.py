"""Storage layer for the events service — PostgreSQL only.

DATABASE_URL must point at PostgreSQL (psycopg). Canonical schema:
database/20261231_events_hospitality.sql. This layer assumes the migrations
have been applied and fails fast otherwise. Tests boot a real embedded
PostgreSQL via services/python/integration/embedded_pg.py.

Queries use :name bind parameters, rewritten to %(name)s for psycopg.
"""

from __future__ import annotations

import os
import re
import threading
from typing import Any

DATABASE_URL = os.getenv("DATABASE_URL", "").strip()

_NAMED_PARAM = re.compile(r":([a-zA-Z_][a-zA-Z0-9_]*)")


def _to_pg(query: str) -> str:
    return _NAMED_PARAM.sub(r"%(\1)s", query)


class Database:
    """Minimal synchronous DB helper (FastAPI runs sync endpoints in a
    threadpool). Same pattern as webhook-service/app/db.py."""

    def __init__(self, database_url: str = DATABASE_URL):
        if not database_url.startswith(("postgres://", "postgresql://")):
            raise RuntimeError(
                "PostgreSQL is required: set DATABASE_URL=postgresql://... — "
                "this service has no SQLite fallback.")
        import psycopg
        from psycopg.rows import dict_row

        self._lock = threading.Lock()
        self._url = database_url
        self._psycopg = psycopg
        self._dict_row = dict_row

    def _connect(self):
        return self._psycopg.connect(self._url, row_factory=self._dict_row)

    def query(self, sql: str, params: dict[str, Any] | None = None) -> list[dict]:
        with self._lock, self._connect() as conn:
            rows = conn.execute(_to_pg(sql), params or {}).fetchall()
            return [dict(r) for r in rows]

    def query_one(self, sql: str, params: dict[str, Any] | None = None) -> dict | None:
        rows = self.query(sql, params)
        return rows[0] if rows else None

    def execute(self, sql: str, params: dict[str, Any] | None = None) -> int:
        with self._lock, self._connect() as conn:
            count = conn.execute(_to_pg(sql), params or {}).rowcount
            return count

    def transact(self, statements: list[tuple[str, dict[str, Any]]]) -> None:
        """Run several statements in ONE transaction — the atomicity pattern
        the funds path depends on. Any failure rolls back all of them."""
        with self._lock, self._connect() as conn:
            for sql, params in statements:
                conn.execute(_to_pg(sql), params)


_db: Database | None = None


def get_db() -> Database:
    global _db
    if _db is None:
        _db = Database()
    return _db


def reset_db_for_tests(db: Database) -> None:
    global _db
    _db = db
