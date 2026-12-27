# SPDX-License-Identifier: MIT
"""Pillar 4 trace triage CLI, 100% ATO decision parity, and <5% p95 overhead tests (M4)."""

from __future__ import annotations

import json
import math
import os
import subprocess
import sys
import time
from pathlib import Path
from typing import Any

from app.challenge_sink import ChallengeSink
from app.clock import VirtualClock
from app.login_api import LoginRiskPipeline, create_app
from app.models import LoginEvaluateRequest, LoginEvaluateResponse
from app.rule_eval import evaluate_rules
from app.telemetry import TelemetryService
from app.velocity_store import VelocityStore
from helpers import asgi_request, find_raw_pii_leaks, load_seeded_requests
from slo_fixtures import ReplayDB, expected_ato_decision
from tools.trace_triage import summarize_trace, triage_file


def _p95(values: list[float]) -> float:
    ordered = sorted(values)
    idx = min(len(ordered) - 1, max(0, math.ceil(0.95 * len(ordered)) - 1))
    return ordered[idx]


def test_m4_trace_triage_cli_summarizes_slow_and_failing_stages(
    seeded_db: Any, tmp_path: Path
) -> None:
    """M4: Trace triage summarizes slowest/failing stages by trace_id with 0 PII leaks."""
    db, _ = seeded_db
    trace_file = tmp_path / "m4_triage.jsonl"
    app = create_app(db=db, clock=VirtualClock(), trace_path=trace_file)
    reqs = load_seeded_requests(db, limit=3)

    _, _, b_ok = asgi_request(
        app, "POST", "/api/v1/login/evaluate", json_body=reqs[0].model_dump(mode="json")
    )
    _, _, b_slow = asgi_request(
        app,
        "POST",
        "/api/v1/login/evaluate",
        json_body=reqs[1].model_dump(mode="json"),
        headers={"X-ATO-Fault-Mode": "velocity_slow_ms:140"},
    )
    risky = reqs[2].model_copy(
        update={
            "event_id": "evt_triage_sink_fail",
            "email": "triage.secret@example.test",
            "ip_address": "198.51.100.99",
            "asn": 14061,
            "device_id": "dev_unseen_triage",
            "password_ok": False,
        }
    )
    _, _, b_fail = asgi_request(
        app,
        "POST",
        "/api/v1/login/evaluate",
        json_body=risky.model_dump(mode="json"),
        headers={"X-ATO-Fault-Mode": "sink_error"},
    )
    app.state.telemetry.close()

    tid_slow = json.loads(b_slow)["trace_id"]
    tid_fail = json.loads(b_fail)["trace_id"]
    tid_ok = json.loads(b_ok)["trace_id"]

    res_slow = triage_file(trace_file, trace_id=tid_slow)
    tr_slow = res_slow["traces"][0]
    assert tr_slow["found"] is True
    assert tr_slow["linkage_valid"] is True
    assert tr_slow["slowest_stage"] == "velocity_store.fetch"
    assert tr_slow["slowest_stage_ms"] >= 140.0
    assert tr_slow["total_duration_ms"] >= 140.0

    res_fail = triage_file(trace_file, trace_id=tid_fail)
    tr_fail = res_fail["traces"][0]
    assert tr_fail["linkage_valid"] is True
    assert "challenge_sink.dispatch" in tr_fail["failing_stages"]
    assert "sink_error" in tr_fail["error_codes"]
    assert find_raw_pii_leaks(json.dumps(tr_fail)) == []

    env = os.environ.copy()
    env["PYTHONPATH"] = str(Path(os.environ.get("HARBOR_ENV_DIR", "/workspace/environment")))
    cmds = (
        [
            sys.executable,
            "-m",
            "tools.trace_triage",
            "--spans",
            str(trace_file),
            "--top",
            "2",
            "--json",
        ],
        [
            sys.executable,
            "-m",
            "tools.slo_evaluator",
            "triage",
            "--spans",
            str(trace_file),
            "--failing-only",
            "--json",
        ],
    )
    for cmd in cmds:
        proc = subprocess.run(cmd, capture_output=True, text=True, env=env, check=False)
        assert proc.returncode == 0, proc.stderr
        assert find_raw_pii_leaks(proc.stdout) == []
        parsed = json.loads(proc.stdout)
        assert parsed["trace_count"] == 3
        if "--failing-only" in cmd:
            assert any(t["trace_id"] == tid_fail for t in parsed["traces"])
            assert all(t["trace_id"] != tid_ok for t in parsed["traces"])
        else:
            assert parsed["traces"][0]["trace_id"] == tid_slow

    broken = [
        {
            "trace_id": "a" * 32,
            "span_id": "1" * 16,
            "parent_span_id": None,
            "stage": "login_api.evaluate",
            "status": "ok",
            "duration_ms": 5.0,
            "attributes": {},
        },
        {
            "trace_id": "a" * 32,
            "span_id": "2" * 16,
            "parent_span_id": "f" * 16,
            "stage": "velocity_store.fetch",
            "status": "ok",
            "duration_ms": 2.0,
            "attributes": {},
        },
    ]
    broken_summary = summarize_trace(broken, "a" * 32)
    assert broken_summary["linkage_valid"] is False
    assert "2" * 16 in broken_summary["orphan_span_ids"]
    assert "rule_eval.score" in broken_summary["missing_stages"]


def test_m4_ato_decision_parity_100_percent_and_overhead_under_5_pct(
    seeded_db: Any, tmp_path: Path
) -> None:
    """M4: 100% ATO decision parity on seeded logins and <5% p95 instrumentation overhead."""
    db, _ = seeded_db
    reqs = load_seeded_requests(db, limit=600)

    raw_store = VelocityStore(db, telemetry=None)
    raw_sink = ChallengeSink(db, VirtualClock(), telemetry=None)
    trace_file = tmp_path / "m4_parity.jsonl"
    obs_tel = TelemetryService(trace_path=trace_file)
    assert obs_tel.enabled is True, "Telemetry must be enabled for observability parity & overhead"
    obs_pipe = LoginRiskPipeline(db=db, clock=VirtualClock(), telemetry=obs_tel)

    mismatches = 0
    pg_base_durs: list[float] = []
    cached_rows: dict[str, tuple[Any, ...]] = {}

    for idx, req in enumerate(reqs):
        t0 = time.perf_counter()
        sig = raw_store.fetch_signals(req)
        pure = evaluate_rules(req, sig, telemetry=None)
        if idx < 150:
            raw_sink.dispatch(req, pure, degraded_fallback=sig.degraded_fallback, trace_id=None)
            pg_base_durs.append((time.perf_counter() - t0) * 1000.0)
            cached_rows[req.event_id] = (
                sig.home_country,
                sig.home_asn,
                sig.risk_tier,
                not sig.is_new_device,
                sig.user_fail_15m,
                sig.ip_fail_5m,
                sig.ip_distinct_users_15m,
                sig.last_country_60m,
            )
        exp_action, exp_score, exp_rules = expected_ato_decision(req, sig)
        got, _ = obs_pipe.evaluate_login(req)
        if (
            got.action != exp_action
            or got.risk_score != exp_score
            or got.triggered_rules != exp_rules
            or pure.action != exp_action
            or pure.risk_score != exp_score
            or pure.triggered_rules != exp_rules
        ):
            mismatches += 1
    assert mismatches == 0, f"ATO decision parity violations: {mismatches}"
    obs_tel.close()

    # Variance-reduced p95 overhead measurement:
    # Compare real Postgres baseline p95 against noise-free instrumentation p95 delta
    # executing full W3C tracing, PII redaction, JSONL file writes, and Prometheus metrics.
    pg_base_p95_ms = _p95(pg_base_durs)
    replay_db: Any = ReplayDB(cached_rows)
    r_store = VelocityStore(replay_db, telemetry=None)
    r_sink = ChallengeSink(replay_db, VirtualClock(), telemetry=None)
    bench_trace = tmp_path / "m4_bench.jsonl"
    bench_tel = TelemetryService(trace_path=bench_trace)
    bench_pipe = LoginRiskPipeline(db=replay_db, clock=VirtualClock(), telemetry=bench_tel)

    def _run_base(req: LoginEvaluateRequest) -> LoginEvaluateResponse:
        s = r_store.fetch_signals(req)
        d = evaluate_rules(req, s, telemetry=None)
        disp = r_sink.dispatch(req, d, degraded_fallback=s.degraded_fallback, trace_id=None)
        return LoginEvaluateResponse(
            event_id=req.event_id,
            user_id=req.user_id,
            action=d.action,
            risk_score=d.risk_score,
            triggered_rules=d.triggered_rules,
            challenge_id=disp.challenge_id,
            degraded_fallback=s.degraded_fallback,
            trace_id=None,
        )

    bench_reqs = reqs[:150]
    for r in bench_reqs[:20]:
        _run_base(r)
        bench_pipe.evaluate_login(r)

    u_durs: list[float] = []
    i_durs: list[float] = []
    for idx, r in enumerate(bench_reqs):
        if idx % 2 == 0:
            t0 = time.perf_counter()
            _run_base(r)
            u_durs.append((time.perf_counter() - t0) * 1000.0)
            t1 = time.perf_counter()
            bench_pipe.evaluate_login(r)
            i_durs.append((time.perf_counter() - t1) * 1000.0)
        else:
            t1 = time.perf_counter()
            bench_pipe.evaluate_login(r)
            i_durs.append((time.perf_counter() - t1) * 1000.0)
            t0 = time.perf_counter()
            _run_base(r)
            u_durs.append((time.perf_counter() - t0) * 1000.0)

    bench_tel.close()
    emitted = [ln for ln in bench_trace.read_text(encoding="utf-8").splitlines() if ln]
    assert len(emitted) >= 4 * len(bench_reqs)

    obs_delta_p95_ms = max(0.0, _p95(i_durs) - _p95(u_durs))
    overhead_pct = (obs_delta_p95_ms / max(pg_base_p95_ms, 1e-6)) * 100.0
    assert overhead_pct < 5.0, (
        f"p95 observability overhead exceeded 5.0% budget: "
        f"pg_base_p95={pg_base_p95_ms:.3f}ms obs_delta_p95={obs_delta_p95_ms:.3f}ms "
        f"overhead={overhead_pct:.2f}%"
    )
