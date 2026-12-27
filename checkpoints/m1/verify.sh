#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
# Checkpoint M1 verifier: validates seed=417296 baseline and M2-M4 unimplemented boundaries.

set -euo pipefail

PROJECT="${COMPOSE_PROJECT_NAME:-ch17296}"
docker compose -p "${PROJECT}" up -d --wait db >/dev/null
docker compose -p "${PROJECT}" run --rm -T grader bash -c '
set -euo pipefail
pytest -q -o cache_dir=/tmp/pytest_cache /tests/test_outputs.py -k "test_m1_"
python3 - <<PY
from app.telemetry import TelemetryService, hash_pii
from tools.slo_evaluator import evaluate_slo_windows

for label, fn in (
    ("M2 hash_pii", lambda: hash_pii("probe@example.test")),
    ("M3 render_metrics", lambda: TelemetryService().render_metrics()),
    ("M4 evaluate_slo_windows", lambda: evaluate_slo_windows([])),
):
    try:
        fn()
        raise SystemExit(f"M1 baseline unexpectedly implemented {label}")
    except NotImplementedError:
        pass
print("M1 boundary check OK: M2-M4 unimplemented in opaque baseline")
PY
'
