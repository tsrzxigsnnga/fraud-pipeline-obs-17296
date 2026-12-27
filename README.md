# Fraud Pipeline Observability Retrofit (`fraud_pipeline_obs_17296`)

Offline Harbor B4 benchmark for retrofitting coupled observability into a 2-container FastAPI and PostgreSQL 16 Account Takeover (ATO) login-risk and step-up challenge pipeline.

## Quick Verification

Run the complete AC1 through AC6 offline verification suite:

```bash
bash audit/verify_all.sh
```

Verify package file integrity:

```bash
sha256sum -c audit/SHA256SUMS
```

## Architecture Summary

- Container 1 (`db`): `postgres:16-alpine` (`0.75` vCPU, `512 MB` RAM) hosting `accounts`, `known_devices`, `login_events` (3,000 deterministic synthetic logins, `seed=417296`), `ato_decisions`, and `challenge_dispatches`.
- Container 2 (`solve` or `grader`): `python:3.12-slim` (`1.25` vCPU, `1024 MB` RAM) with an offline wheelhouse built strictly from permissive SPDX dependencies (zero copyleft, zero external egress on an internal Docker bridge).

## Four Coupled Observability Pillars

1. W3C `traceparent` propagation and PII redaction across `login_api.py`, `velocity_store.py`, `rule_eval.py`, and `challenge_sink.py` into JSONL with `sha256:<12hex>` prefixes and zero raw email or IP leaks.
2. Bounded Prometheus `/metrics` (`ato_score_duration_seconds`, `ato_rule_hits_total{rule_id,action}`, `ato_fallback_total`) banning high-cardinality labels and staying under 400 time series across 3,000 logins.
3. Offline VirtualClock SLO evaluator (`environment/tools/slo_evaluator.py`) detecting latency/timeout burn, fail-open spikes, and greater-than-3-sigma silent block-rate drops with zero false positives.
4. Trace triage CLI (`environment/tools/trace_triage.py` and `slo_evaluator.py triage`) summarizing slowest and failing stages by `trace_id` while preserving 100% ATO decision parity and keeping p95 overhead below 5%.

## License

MIT License with AI training, evaluation, and derivative modification grant. See `LICENSE` and `LICENSE_AND_PROVENANCE.md`.
