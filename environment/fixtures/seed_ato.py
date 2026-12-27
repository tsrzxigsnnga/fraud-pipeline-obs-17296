# SPDX-License-Identifier: MIT
"""PostgreSQL 16 deterministic seeder and canonical SHA-256 digest (seed=417296)."""

from __future__ import annotations

import argparse
import hashlib
import json
from datetime import UTC, datetime
from typing import Any

from app.clock import DEFAULT_CLOCK_ISO
from app.db import DatabaseClient
from fixtures.ato_scenarios import (
    DEFAULT_ACCOUNT_COUNT,
    DEFAULT_LOGIN_COUNT,
    DEFAULT_SEED,
    generate_dataset,
)

__all__ = [
    "DEFAULT_ACCOUNT_COUNT",
    "DEFAULT_LOGIN_COUNT",
    "DEFAULT_SEED",
    "compute_seed_digest",
    "generate_dataset",
    "seed_database",
]


def _batch_insert(
    cur: Any,
    table: str,
    columns: tuple[str, ...],
    rows: list[tuple[Any, ...]],
    chunk_size: int = 200,
) -> None:
    if not rows:
        return
    cols_sql = ", ".join(columns)
    row_ph = "(" + ", ".join(["%s"] * len(columns)) + ")"
    for idx in range(0, len(rows), chunk_size):
        chunk = rows[idx : idx + chunk_size]
        placeholders = ", ".join([row_ph] * len(chunk))
        flat_params: list[Any] = []
        for row in chunk:
            flat_params.extend(row)
        cur.execute(f"INSERT INTO {table} ({cols_sql}) VALUES {placeholders}", tuple(flat_params))


def seed_database(
    db: DatabaseClient,
    *,
    seed: int = DEFAULT_SEED,
    n_accounts: int = DEFAULT_ACCOUNT_COUNT,
    n_logins: int = DEFAULT_LOGIN_COUNT,
    start_iso: str = DEFAULT_CLOCK_ISO,
) -> dict[str, Any]:
    """Initialize schema, reset tables, and seed synthetic ATO dataset into Postgres 16."""
    db.init_schema()
    db.reset_tables()
    data = generate_dataset(
        seed=seed,
        n_accounts=n_accounts,
        n_logins=n_logins,
        start_iso=start_iso,
    )

    acct_rows = [
        (
            a["user_id"],
            a["email"],
            a["home_country"],
            a["home_asn"],
            a["risk_tier"],
            a["created_at"],
        )
        for a in data["accounts"]
    ]
    dev_rows = [
        (d["user_id"], d["device_id"], d["first_seen_at"])
        for d in data["known_devices"]
    ]
    login_rows = [
        (
            ev["event_id"],
            ev["user_id"],
            ev["email"],
            ev["ip_address"],
            ev["asn"],
            ev["country"],
            ev["device_id"],
            ev["user_agent"],
            ev["password_ok"],
            ev["occurred_at"],
            ev["scenario_tag"],
        )
        for ev in data["login_events"]
    ]

    with db.cursor(commit=True) as cur:
        _batch_insert(
            cur,
            "accounts",
            ("user_id", "email", "home_country", "home_asn", "risk_tier", "created_at"),
            acct_rows,
        )
        _batch_insert(
            cur,
            "known_devices",
            ("user_id", "device_id", "first_seen_at"),
            dev_rows,
        )
        _batch_insert(
            cur,
            "login_events",
            (
                "event_id",
                "user_id",
                "email",
                "ip_address",
                "asn",
                "country",
                "device_id",
                "user_agent",
                "password_ok",
                "occurred_at",
                "scenario_tag",
            ),
            login_rows,
        )

    digest = compute_seed_digest(db)
    return {
        "seed": seed,
        "accounts": len(acct_rows),
        "known_devices": len(dev_rows),
        "login_events": len(login_rows),
        "sha256": digest,
    }


def _fmt_cell(val: Any) -> str:
    if isinstance(val, datetime):
        return val.astimezone(UTC).isoformat()
    if isinstance(val, str):
        return val.strip()
    return str(val)


def compute_seed_digest(db: DatabaseClient) -> str:
    """Compute canonical SHA-256 digest over all seeded accounts, devices, and login events."""
    hasher = hashlib.sha256()
    queries = (
        (
            "accounts",
            "SELECT user_id, email, home_country, home_asn, risk_tier, created_at "
            "FROM accounts ORDER BY user_id",
        ),
        (
            "known_devices",
            "SELECT user_id, device_id, first_seen_at "
            "FROM known_devices ORDER BY user_id, device_id",
        ),
        (
            "login_events",
            "SELECT event_id, user_id, email, ip_address, asn, country, device_id, "
            "user_agent, password_ok, occurred_at, scenario_tag "
            "FROM login_events ORDER BY event_id",
        ),
    )
    with db.cursor(commit=False) as cur:
        for table_name, sql in queries:
            hasher.update(f"TABLE:{table_name}\n".encode())
            cur.execute(sql)
            for row in cur.fetchall():
                line = "|".join(_fmt_cell(cell) for cell in row) + "\n"
                hasher.update(line.encode("utf-8"))
    return hasher.hexdigest()


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Seed synthetic ATO login dataset into Postgres.")
    parser.add_argument("--seed", type=int, default=DEFAULT_SEED)
    parser.add_argument("--accounts", type=int, default=DEFAULT_ACCOUNT_COUNT)
    parser.add_argument("--logins", type=int, default=DEFAULT_LOGIN_COUNT)
    args = parser.parse_args(argv)

    db = DatabaseClient()
    try:
        summary = seed_database(
            db,
            seed=args.seed,
            n_accounts=args.accounts,
            n_logins=args.logins,
        )
        print(json.dumps(summary, indent=2, sort_keys=True))
    finally:
        db.close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
