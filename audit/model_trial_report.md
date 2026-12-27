# Isolated Model Trial Report (`fraud_pipeline_obs_17296`)

## Trial Configuration

- Model: `gemini-flash-isolated-trial`
- Workspace contents exposed to agent: `instruction.md`, `pyproject.toml`, `environment/` (M1 baseline only)
- Excluded paths: `tests/`, `solution/`, `milestones/`, `checkpoints/`, `audit/`
- Forbidden path accesses observed in 67-entry transcript: `0`

## Execution Metrics

| Metric | Value |
| --- | --- |
| Solve start (UTC) | `2026-12-27T02:03:12Z` |
| Solve end (UTC) | `2026-12-27T02:08:33Z` |
| Wall time | `321s` |
| Model turns | `25` |
| Uncached input tokens | `133,775` |
| Cached input tokens | `1,724,365` |
| Output tokens | `70,469` |
| Files modified | `7` (`+1057 / -261` lines) |

## Offline Docker Grading Outcome

| Check | Result | Runtime |
| --- | --- | --- |
| Patch apply (`patch -p1`) | PASS (exit `0`) | `< 0.1s` |
| `ruff check` | PASS (`0` errors) | `< 0.2s` |
| `pytest /tests/test_outputs.py` | PASS (`8/8`) | `26.84s` |
| `pytest /tests/test_anti_cheat.py` | PASS (`5/5`) | `2.09s` |

See `audit/model_trial_log.jsonl` for per-turn timestamps, wait durations, token counts, and structured grading telemetry.
