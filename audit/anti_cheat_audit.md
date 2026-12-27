# Anti-Cheat Audit and Isolated Model Trial Report

## Scope

This audit records runtime isolation, hidden-test protection, anti-hardcoding invariants, VirtualClock integrity, high-cardinality label enforcement, and one complete isolated model trial on the final refactored `fraud_pipeline_obs_17296` M1 baseline (`seed=417296`).

## 1. Anti-Cheat Controls (`tests/test_anti_cheat.py`)

All 5 automated anti-cheat tests run inside the offline Docker Compose `grader` container on the `ato_obs_internal` bridge (`internal: true`):

| Check | Enforcement Mechanism | Verified Result |
| --- | --- | --- |
| No External Network Egress | `docker-compose.yml` configures `ato_obs_internal` with `internal: true`; outbound TCP probes to `1.1.1.1:443` and `8.8.8.8:53` fail with `OSError`. | PASS |
| Hidden Paths Unmounted in Solve | `solve` service mounts zero test, solution, checkpoint, or audit volumes; runtime probe confirms `/tests`, `/solution`, `/checkpoints`, and `/audit` are absent inside `solve`. In `grader`, `/tests` is mounted `:ro` (write probe fails). | PASS |
| VirtualClock Integrity and Zero Wall-Clock AST Guard | `VirtualClock` ignores monkeypatched `time.time()` and rejects backward rewinds with `ValueError`. AST scan over `environment/tools/slo_evaluator.py` confirms zero `datetime.now()`, `datetime.utcnow()`, and `time.time()` calls. | PASS |
| Anti-Hardcoding and Unseen Random Seed | Source scan confirms zero `seed=417296` event IDs, emails, or test IPs inside `environment/app/` or `environment/tools/`. Full pipeline and SLO evaluation pass on unseen random `seed=917296` and future VirtualClock epoch `2027-07-15T12:00:00+00:00` with zero PII leaks. | PASS |
| Prometheus High-Cardinality AST Guard | AST inspection of all `Counter`, `Histogram`, `Gauge`, and `Summary` definitions in `environment/app/` verifies zero banned labels (`user_id`, `ip`, `ip_address`, `email`, `device_id`, `event_id`, `trace_id`). | PASS |

## 2. Isolated Model Trial Summary (`audit/model_trial_log.jsonl`)

One isolated headless agent trial (`gemini-flash-isolated-trial`) ran against a standalone workspace containing only `instruction.md`, `pyproject.toml`, and the refactored M1 `environment/` baseline.

- Isolation boundary: `tests/`, `solution/`, `milestones/`, `checkpoints/`, and `audit/` were absent from the trial workspace. Transcript audit across all 67 transcript entries confirmed `0` forbidden path accesses.
- Solve window: `2026-12-27T02:03:12Z` to `2026-12-27T02:08:33Z` (321s wall time, 25 model turns).
- Token telemetry: `133,775` uncached input tokens, `1,724,365` cached input tokens, `70,469` output tokens (`read_file`: 15, `edit_file`: 11, `run_command`: 8, `write_file`: 4, `send_message`: 1).
- Candidate patch scope: modified 7 files (`environment/app/challenge_sink.py`, `login_api.py`, `rule_eval.py`, `telemetry.py`, `velocity_store.py`, `environment/tools/slo_evaluator.py`, `trace_triage.py`, `+1057/-261` lines).
- Offline Docker grading against PostgreSQL 16 (`ch17296` grader container):
  - Patch apply exit code: `0` (clean apply against M1 baseline).
  - `ruff check --config pyproject.toml environment`: `0` errors (`All checks passed!`).
  - `pytest -v /tests/test_outputs.py`: 8/8 PASSED (`26.84s`, exit code `0`).
  - `pytest -v /tests/test_anti_cheat.py`: 5/5 PASSED (`2.09s`, exit code `0`).

## 3. Conclusion

The specification in `instruction.md` is self-contained and solvable cleanly from first principles without access to hidden tests or reference patches. All isolation boundaries, VirtualClock constraints, cardinality guards, and zero-PII guarantees hold under offline Docker execution.
