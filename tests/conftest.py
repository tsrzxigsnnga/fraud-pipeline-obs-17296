# SPDX-License-Identifier: MIT
"""Pytest fixtures for fraud_pipeline_obs_17296 verification."""

from __future__ import annotations

import os
import sys
from pathlib import Path
from typing import Any

import pytest

TESTS_DIR = Path(__file__).resolve().parent
if str(TESTS_DIR) not in sys.path:
    sys.path.insert(0, str(TESTS_DIR))

ENV_DIR = Path(os.environ.get("HARBOR_ENV_DIR", "/workspace/environment")).resolve()
if str(ENV_DIR) not in sys.path:
    sys.path.insert(0, str(ENV_DIR))

from app.db import DatabaseClient  # noqa: E402
from fixtures.seed_ato import DEFAULT_SEED, compute_seed_digest, seed_database  # noqa: E402


@pytest.fixture(scope="session")
def env_dir() -> Path:
    return ENV_DIR


@pytest.fixture()
def db_client() -> Any:
    client = DatabaseClient()
    client.init_schema()
    yield client
    client.close()


@pytest.fixture(scope="module")
def seeded_db() -> Any:
    client = DatabaseClient()
    if os.environ.get("ATO_REUSE_SEEDED_DB") == "1":
        client.init_schema()
        with client.cursor(commit=False) as cur:
            cur.execute("SELECT COUNT(*) FROM accounts")
            n_accts = int(cur.fetchone()[0])
            cur.execute("SELECT COUNT(*) FROM login_events")
            n_logins = int(cur.fetchone()[0])
        if n_accts == 300 and n_logins == 3000:
            summary = {
                "seed": DEFAULT_SEED,
                "accounts": n_accts,
                "login_events": n_logins,
                "sha256": compute_seed_digest(client),
            }
            yield client, summary
            client.close()
            return
    summary = seed_database(client, seed=DEFAULT_SEED)
    yield client, summary
    client.close()
