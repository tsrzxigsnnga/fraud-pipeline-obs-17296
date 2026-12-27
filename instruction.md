# Fraud Pipeline Observability Retrofit (`fraud_pipeline_obs_17296`)

## Background and Problem Statement

You are given an opaque, offline Account Takeover (ATO) login-risk and step-up challenge pipeline backed by FastAPI and PostgreSQL 16 (`seed=417296`, 3,000 synthetic login events across 300 accounts).

The baseline pipeline in `environment/` evaluates login risk deterministically across four stages:

1. `app/login_api.py` (`POST /api/v1/login/evaluate`, `GET /metrics`, `GET /health`)
2. `app/velocity_store.py` (PostgreSQL 16 account posture and sliding-window velocity lookup with timeout fallback)
3. `app/rule_eval.py` (deterministic integer ATO risk scoring engine)
4. `app/challenge_sink.py` (decision persistence and step-up challenge / block dispatch)

Currently the pipeline is operationally opaque:
- Incoming W3C `traceparent` headers are ignored and no linked per-stage spans are emitted.
- Error paths in `velocity_store.py` and `challenge_sink.py` embed raw user emails and IP addresses in exception strings.
- `GET /metrics` returns HTTP `501 Not Implemented` and no Prometheus SLIs are collected.
- `tools/slo_evaluator.py` and `tools/trace_triage.py` are unimplemented stubs, leaving latency burn, fail-open spikes, and silent rule block-rate drops undetected.

Your goal is to retrofit production-grade offline observability across all four pillars while preserving **100% ATO decision parity** and keeping **p95 observability overhead below 5%**.

## Workspace Layout

```text
environment/
  app/
    clock.py           # Deterministic VirtualClock (do not bypass with wall-clock time)
    db.py              # PostgreSQL 16 client (pg8000)
    models.py          # Pydantic request/response and stage dataclasses
    telemetry.py       # TelemetryService, PII redaction, W3C tracing, Prometheus registry
    velocity_store.py  # Postgres sliding-window velocity store + timeout fault hook
    rule_eval.py       # Pure integer ATO rule engine (must preserve 100% parity)
    challenge_sink.py  # Decision persistence + challenge/block dispatcher
    login_api.py       # FastAPI app and LoginRiskPipeline orchestrator
  db/
    schema.sql         # PostgreSQL 16 tables and indexes
  fixtures/
    seed_ato.py        # Deterministic seed=417296 generator (300 accounts, 3,000 logins)
  tools/
    slo_evaluator.py   # Offline VirtualClock SLO evaluator + CLI
    trace_triage.py    # Offline trace triage summarizer + CLI
```

## Required Engineering Deliverables

### Pillar 1: W3C `traceparent` Propagation and Strict PII Redaction

Implement W3C Trace Context propagation and JSONL span emission in `app/telemetry.py`, wired across `app/login_api.py`, `app/velocity_store.py`, `app/rule_eval.py`, and `app/challenge_sink.py`.

1. W3C `traceparent` parsing and generation (`TelemetryService.parse_or_create_traceparent` and `format_traceparent`):
   - Valid format: `00-<32-lower-hex-trace-id>-<16-lower-hex-parent-span-id>-<2-lower-hex-flags>` where neither `trace_id` nor `parent_span_id` is all zeros (`000...0`).
   - When `POST /api/v1/login/evaluate` receives a valid `traceparent` header, preserve its `trace_id`, attach the root span `login_api.evaluate` to its `parent_span_id`, and emit a valid `traceparent` response header `00-<trace_id>-<root_span_id>-01` plus `trace_id` in the JSON response body.
   - When `traceparent` is missing or malformed, generate fresh valid non-zero lowercase hex `trace_id` (32 chars) and root `span_id` (16 chars).

2. Linked 4-stage span emission into `ATO_TRACE_JSONL_PATH` (default `/tmp/ato_spans.jsonl`):
   Every `POST /api/v1/login/evaluate` request MUST emit 4 JSONL span records sharing the same `trace_id`:
   - `login_api.evaluate` (root span; `parent_span_id` is the incoming W3C parent span id if valid, else `None`)
   - `velocity_store.fetch` (`parent_span_id == root_span_id`)
   - `rule_eval.score` (`parent_span_id == root_span_id`)
   - `challenge_sink.dispatch` (`parent_span_id == root_span_id`)

   Each JSONL line MUST be a JSON object with keys:
   - `trace_id`: 32-char lowercase hex string
   - `span_id`: 16-char lowercase hex string
   - `parent_span_id`: 16-char lowercase hex string or `None`
   - `stage`: one of the four stage names above
   - `service`: `"ato-login-pipeline"`
   - `status`: `"ok"`, `"degraded"`, or `"error"`
   - `start_time_iso`: ISO-8601 UTC timestamp string anchored to the request's `occurred_at` (or `VirtualClock.now_iso()`) so offline VirtualClock SLO bucketing is deterministic
   - `duration_ms`: non-negative float (real measured stage duration in milliseconds, plus any deterministic `velocity_slow_ms:<ms>` fault-mode delay on `velocity_store.fetch` and reflected in root `login_api.evaluate`)
   - `attributes`: JSON object containing safe, redacted metadata:
     - On `login_api.evaluate`: `event_id`, `action`, `risk_score`, `degraded_fallback` (bool), `email_hash`, `ip_hash`, `triggered_rule_count` (int), and optional `error_code`
     - On `velocity_store.fetch`: `event_id`, `degraded_fallback` (bool), `email_hash`, `ip_hash`, and on timeout `status="error"`, `error_code="velocity_timeout"`, `error_message` (redacted!)
     - On `rule_eval.score`: `event_id`, `action`, `risk_score`, `triggered_rules` (list of rule IDs)
     - On `challenge_sink.dispatch`: `event_id`, `action`, `dispatch_status`, `challenge_id` (or `None`), and on sink failure `status="error"`, `error_code="sink_error"`, `error_message` (redacted!)

   Persist `trace_id` into `ato_decisions.trace_id` and `challenge_dispatches.trace_id` when rows are written.

3. Strict PII redaction (`hash_pii` and `redact_pii` in `app/telemetry.py`):
   - `hash_pii(value: str) -> str`: normalize by stripping whitespace and lowercasing, then return `"sha256:" + hashlib.sha256(norm.encode("utf-8")).hexdigest()[:12]`.
   - `redact_pii(text: str) -> str`: replace every email address and every IPv4 or IPv6 address inside `text` with its deterministic `hash_pii(...)` token.
   - Recursively sanitize all span attribute strings (including exception/error messages from `VelocityTimeoutError` and `SinkDispatchError`) before writing JSONL.
   - Zero raw email addresses and zero raw IPv4/IPv6 addresses may appear anywhere in JSONL spans or triage CLI outputs.

### Pillar 2: Bounded Prometheus `/metrics` and Cardinality Guard

Expose Prometheus text exposition format (HTTP `200 OK`) at `GET /metrics` using an isolated `prometheus_client.CollectorRegistry` inside `TelemetryService`.

1. Required metrics (using `prometheus_client`):
   - `ato_score_duration_seconds` (Histogram): labels `("stage", "outcome")` with bounded compact buckets `(0.002, 0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5)`. Record stage durations for `"login_api"`, `"velocity_store"`, `"rule_eval"`, and `"challenge_sink"` with bounded `outcome` values (`"ok"`, `"degraded"`, `"error"`).
   - `ato_rule_hits_total` (Counter): labels `("rule_id", "action")`. Increment for each triggered rule on every evaluated login.
   - `ato_fallback_total` (Counter): labels `("stage", "reason")`. Increment whenever a stage degrades or falls back (for example `stage="velocity_store", reason="velocity_timeout"` and `stage="challenge_sink", reason="sink_error"`).

2. Strict cardinality guard (`validate_metric_labels` in `app/telemetry.py`):
   - `validate_metric_labels(label_names)` MUST raise `ValueError` if any label name is in `BANNED_PROMETHEUS_LABELS` (`user_id`, `ip`, `ip_address`, `email`, `device_id`, `event_id`, `trace_id`).
   - Every metric registered in `TelemetryService` MUST pass through `validate_metric_labels`.
   - After replaying all 3,000 seeded logins (`seed=417296`), the total count of non-comment metric time-series lines exposed by `GET /metrics` MUST remain strictly below `400` (`< 400`).

### Pillar 3: VirtualClock SLO Burn-Rate and Silent-Drift Evaluator

Implement `environment/tools/slo_evaluator.py` operating strictly on span timestamps (`start_time_iso`) grouped into fixed VirtualClock windows (`window_seconds`, default `300`). Do NOT call `datetime.now()`, `datetime.utcnow()`, or `time.time()` inside `slo_evaluator.py`.

1. `load_spans(spans_path)` reads newline-delimited JSON objects from disk (ignoring blank lines).
2. `evaluate_slo_windows(spans, config=None)` groups root `login_api.evaluate` spans (joined with child stage spans by `trace_id`) into sorted VirtualClock windows aligned to `floor(epoch / window_seconds) * window_seconds`.
3. For each window, compute:
   - `window_start_iso`, `window_end_iso`
   - `total_requests` (int)
   - `p95_duration_ms` (float)
   - `timeout_count` (int: traces with a `velocity_timeout` error span or error code) and `timeout_rate` (`timeout_count / total_requests`)
   - `fallback_count` (int: traces with `degraded_fallback == True`) and `fail_open_rate` (`fallback_count / total_requests`)
   - `block_count` (int: traces with `action == "block"`) and `block_rate` (`block_count / total_requests`)
4. Alert rules evaluated per window (only when `total_requests >= config.min_window_samples`, default 20):
   - `latency_timeout_burn`: fires when `p95_duration_ms > config.p95_budget_ms` OR `timeout_rate > config.timeout_rate_threshold`.
   - `fail_open_spike`: fires when `fail_open_rate > config.fail_open_threshold`.
   - `silent_block_drop`: maintains rolling healthy baseline windows (prior windows that did NOT trigger `fail_open_spike` or `silent_block_drop` and met `min_window_samples`). Once at least `config.min_baseline_windows` (default 6) healthy baseline windows exist, compute baseline mean `mu` and standard deviation `sigma` of `block_rate`. Fire `silent_block_drop` ONLY when `block_rate < mu` AND `(mu - block_rate) > config.block_drop_sigma * max(sigma, 1e-6)` (and require `mu > 0`). Attack surges where `block_rate > mu` MUST NOT fire `silent_block_drop`.
5. Return dictionary schema from `evaluate_slo_windows` and `evaluate_slo_file`:
   ```json
   {
     "window_seconds": 300,
     "window_count": 12,
     "total_requests": 600,
     "alerts": [
       {
         "alert_type": "silent_block_drop",
         "window_start_iso": "2026-04-01T01:00:00+00:00",
         "severity": "critical",
         "observed": 0.01,
         "threshold": 0.092,
         "details": "..."
       }
     ],
     "windows": [ ... ]
   }
   ```
6. CLI entrypoint:
   - `python3 -m tools.slo_evaluator evaluate --spans <path> [--window-seconds 300] [--json]` prints the report JSON (when `--json` is passed) and exits `0`.
   - `python3 -m tools.slo_evaluator triage --spans <path> [--trace-id <id>] [--top 5] [--failing-only] [--json]` delegates to `tools.trace_triage`.

### Pillar 4: Trace Triage CLI, ATO Parity, and Overhead Budget

Implement `environment/tools/trace_triage.py`:

1. `summarize_trace(spans, trace_id)` inspects all spans belonging to `trace_id` and returns:
   - `trace_id`: string
   - `found`: bool
   - `span_count`: int
   - `linkage_valid`: bool (`True` only when the root `login_api.evaluate` span exists, all 4 expected stages are present, and every child stage `parent_span_id` links to an existing span in the trace with no orphans or cycles)
   - `missing_stages`: sorted list of any expected stages absent from the trace
   - `orphan_span_ids`: sorted list of span IDs whose non-root `parent_span_id` is missing from the trace
   - `total_duration_ms`: float (root span duration, or sum of stages if root is missing)
   - `stages`: dict mapping stage name to `{"span_id", "parent_span_id", "status", "duration_ms", "error_code"}`
   - `slowest_stage`: stage name with highest `duration_ms` among child stages (`velocity_store.fetch`, `rule_eval.score`, `challenge_sink.dispatch`), falling back to `login_api.evaluate` if no child spans exist
   - `slowest_stage_ms`: float
   - `failing_stages`: sorted list of stage names whose `status` is `"error"` or `"degraded"`
   - `error_codes`: sorted unique list of non-null `error_code` strings across the trace
   - `action`: decision action string or `None`
   - `degraded_fallback`: bool
   - `email_hash`: redacted email hash or `None`
   - `ip_hash`: redacted IP hash or `None`
2. `triage_traces(spans, trace_id=None, top_n=5, failing_only=False)` returns:
   - `trace_count`: total distinct traces in input
   - `matched_count`: number of traces matching filters
   - `traces`: list of trace summary dicts (single trace if `trace_id` given, otherwise top `top_n` sorted by `total_duration_ms` descending, filtered to `len(failing_stages) > 0` when `failing_only=True`).
3. `triage_file(spans_path, ...)` loads spans from JSONL and delegates to `triage_traces`.
4. CLI: `python3 -m tools.trace_triage --spans <path> [--trace-id <id>] [--top 5] [--failing-only] [--json]` outputs valid JSON with zero raw PII and exits `0`.

## Non-Negotiable Constraints

- 100% ATO Decision Parity: Every evaluated login MUST produce the exact same `(action, risk_score, triggered_rules)` as the uninstrumented baseline `rule_eval.evaluate_rules`.
- Latency Overhead Budget: End-to-end p95 latency overhead of full observability instrumentation (W3C spans + PII redaction + JSONL logging + Prometheus metrics) MUST stay strictly below `5.0%` compared to the uninstrumented baseline. Use buffered I/O and pre-bound metric handles rather than per-span `open()/fsync()`.
- Strict Offline Execution: No external network calls, no SaaS APM SDKs, no wall-clock calls inside `slo_evaluator.py`.
- Code Quality: All files under `environment/` MUST pass `ruff check --config pyproject.toml environment`.
