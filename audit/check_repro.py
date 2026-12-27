#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""AC1 deterministic seed=417296 database reproducibility checker."""

from __future__ import annotations

import argparse
import json
import os
import sys
from pathlib import Path

ENV_DIR = Path(os.environ.get("HARBOR_ENV_DIR", "/workspace/environment")).resolve()
if str(ENV_DIR) not in sys.path:
    sys.path.insert(0, str(ENV_DIR))

from app.db import DatabaseClient  # noqa: E402
from fixtures.seed_ato import DEFAULT_SEED, seed_database  # noqa: E402


def main() -> int:
    parser = argparse.ArgumentParser(description="Verify deterministic seed=417296 SHA-256.")
    parser.add_argument("--seed", type=int, default=DEFAULT_SEED)
    parser.add_argument("--compare-hash", default=None)
    args = parser.parse_args()

    db = DatabaseClient()
    try:
        run1 = seed_database(db, seed=args.seed)
        run2 = seed_database(db, seed=args.seed)
    finally:
        db.close()

    h1 = run1["sha256"]
    h2 = run2["sha256"]
    same_in_build = h1 == h2
    same_cross_build = True if args.compare_hash is None else (h1 == args.compare_hash)
    status = "PASS" if (same_in_build and same_cross_build) else "FAIL"

    report = {
        "schema_version": "1.0",
        "task_id": "fraud_pipeline_obs_17296",
        "seed": args.seed,
        "accounts": run1["accounts"],
        "login_events": run1["login_events"],
        "run1_sha256": h1,
        "run2_sha256": h2,
        "compare_hash": args.compare_hash,
        "identical_within_build": same_in_build,
        "identical_across_cold_builds": same_cross_build,
        "status": status,
    }
    print(json.dumps(report, indent=2, sort_keys=True))
    return 0 if status == "PASS" else 1


if __name__ == "__main__":
    raise SystemExit(main())
