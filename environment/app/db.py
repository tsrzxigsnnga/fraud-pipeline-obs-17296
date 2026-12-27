# SPDX-License-Identifier: MIT
"""PostgreSQL 16 database client built on pure-Python BSD-3-Clause pg8000."""

from __future__ import annotations

import os
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

import pg8000.dbapi

DEFAULT_DATABASE_URL = "postgresql://ato_user:ato_offline_dev@db:5432/ato_obs_lab"
SCHEMA_PATH = Path(__file__).resolve().parent.parent / "db" / "schema.sql"


def parse_database_url(url: str) -> dict[str, Any]:
    """Parse PostgreSQL DSN into pg8000 connection kwargs."""
    cleaned = url.replace("postgresql+pg8000://", "postgresql://").replace(
        "postgresql+psycopg://", "postgresql://"
    )
    parsed = urlparse(cleaned)
    return {
        "user": parsed.username or "ato_user",
        "password": parsed.password or "ato_offline_dev",
        "host": parsed.hostname or "db",
        "port": parsed.port or 5432,
        "database": (parsed.path or "/ato_obs_lab").lstrip("/"),
    }


def _split_sql_statements(sql_text: str) -> list[str]:
    """Split schema SQL into executable statements stripping line comments."""
    lines = [
        line for line in sql_text.splitlines() if line.strip() and not line.strip().startswith("--")
    ]
    joined = "\n".join(lines)
    return [stmt.strip() for stmt in joined.split(";") if stmt.strip()]


class DatabaseClient:
    """Thin persistent-connection PostgreSQL 16 client for the ATO pipeline."""

    def __init__(self, database_url: str | None = None) -> None:
        self.database_url = database_url or os.environ.get("DATABASE_URL", DEFAULT_DATABASE_URL)
        self._conn_params = parse_database_url(self.database_url)
        self._conn: pg8000.dbapi.Connection | None = None

    def _ensure_connection(self) -> pg8000.dbapi.Connection:
        if self._conn is None:
            self._conn = pg8000.dbapi.connect(**self._conn_params)
            self._conn.autocommit = False
        return self._conn

    def close(self) -> None:
        if self._conn is not None:
            try:
                self._conn.close()
            finally:
                self._conn = None

    @contextmanager
    def cursor(self, commit: bool = False) -> Iterator[pg8000.dbapi.Cursor]:
        conn = self._ensure_connection()
        cur = conn.cursor()
        try:
            yield cur
            if commit:
                conn.commit()
        except Exception:
            try:
                conn.rollback()
            except Exception:
                self.close()
            raise
        finally:
            cur.close()

    def init_schema(self, schema_path: Path | None = None) -> None:
        path = schema_path or SCHEMA_PATH
        sql_text = path.read_text(encoding="utf-8")
        statements = _split_sql_statements(sql_text)
        with self.cursor(commit=True) as cur:
            for stmt in statements:
                cur.execute(stmt)

    def reset_tables(self) -> None:
        with self.cursor(commit=True) as cur:
            cur.execute(
                "TRUNCATE TABLE challenge_dispatches, ato_decisions, login_events, "
                "known_devices, accounts RESTART IDENTITY CASCADE"
            )
