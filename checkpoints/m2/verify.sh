#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
# Checkpoint M2 verifier: applies m2.patch and checks M1+M2 invariants plus M3 boundary.

set -euo pipefail

PROJECT="${COMPOSE_PROJECT_NAME:-ch17296}"
docker compose -p "${PROJECT}" up -d --wait db >/dev/null
docker compose -p "${PROJECT}" run --rm -T grader bash -c '
set -euo pipefail
WORK=/tmp/ckpt_m2
rm -rf "${WORK}" && mkdir -p "${WORK}"
cp -r /workspace/environment "${WORK}/environment"
cd "${WORK}"
patch -p1 --forward --batch < /checkpoints/m2/m2.patch >/dev/null
export HARBOR_ENV_DIR="${WORK}/environment"
export PYTHONPATH="${WORK}/environment"
pytest -q -o cache_dir=/tmp/pytest_cache /tests/test_outputs.py -k "test_m1_ or test_m2_"
python3 - <<PY
from app.telemetry import TelemetryService
try:
    TelemetryService().render_metrics()
    raise SystemExit("M2 checkpoint unexpectedly implemented M3 Prometheus /metrics")
except NotImplementedError:
    print("M2 boundary check OK: M3 /metrics not yet enabled")
PY
'
