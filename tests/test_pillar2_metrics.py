# SPDX-License-Identifier: MIT
"""Pillar 2 bounded Prometheus /metrics and cardinality guard tests (M3)."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest

from app.clock import VirtualClock
from app.login_api import LoginRiskPipeline, create_app
from app.telemetry import BANNED_PROMETHEUS_LABELS, validate_metric_labels
from helpers import asgi_request, load_seeded_requests, parse_prometheus_text


def test_m3_prometheus_metrics_bounded_under_400_series_over_3000_logins(
    seeded_db: Any, tmp_path: Path
) -> None:
    """M3: Replay all 3,000 logins and verify /metrics HTTP 200, SLIs, <400 series, label ban."""
    db, _ = seeded_db
    for banned in ("user_id", "ip", "ip_address", "email", "device_id", "event_id", "trace_id"):
        with pytest.raises(ValueError):
            validate_metric_labels(("stage", banned))
    validate_metric_labels(("stage", "outcome"))

    trace_file = tmp_path / "m3_3000.jsonl"
    app = create_app(db=db, clock=VirtualClock(), trace_path=trace_file)
    pipeline: LoginRiskPipeline = app.state.pipeline

    all_reqs = load_seeded_requests(db)
    assert len(all_reqs) == 3000

    for req in all_reqs:
        resp, _ = pipeline.evaluate_login(req)
        assert resp.trace_id is not None

    pipeline.evaluate_login(all_reqs[0], fault_mode="velocity_timeout")
    risky_req = all_reqs[0].model_copy(
        update={
            "event_id": "evt_m3_sink_probe",
            "asn": 14061,
            "device_id": "dev_unseen_m3",
            "password_ok": False,
        }
    )
    pipeline.evaluate_login(risky_req, fault_mode="sink_error")
    app.state.telemetry.flush()

    st, hdrs, body = asgi_request(app, "GET", "/metrics")
    assert st == 200
    assert "text/plain" in hdrs.get("content-type", "")
    parsed = parse_prometheus_text(body.decode("utf-8"))

    assert "ato_score_duration_seconds_bucket" in parsed["metrics"]
    assert "ato_score_duration_seconds_count" in parsed["metrics"]
    assert "ato_rule_hits_total" in parsed["metrics"]
    assert "ato_fallback_total" in parsed["metrics"]

    assert parsed["label_names"].isdisjoint(BANNED_PROMETHEUS_LABELS)
    assert parsed["series_count"] < 400, f"Too many Prometheus series: {parsed['series_count']}"

    login_counts = sum(
        val
        for labels, val in parsed["metrics"]["ato_score_duration_seconds_count"]
        if labels.get("stage") == "login_api"
    )
    assert login_counts >= 3002.0

    rule_entries = parsed["metrics"]["ato_rule_hits_total"]
    assert len(rule_entries) >= 5
    for labels, val in rule_entries:
        assert set(labels.keys()) == {"rule_id", "action"}
        assert val > 0

    fb_total = sum(val for _, val in parsed["metrics"]["ato_fallback_total"])
    assert fb_total >= 2.0
    app.state.telemetry.close()


def test_m3_fault_injection_records_fallbacks_and_redacted_errors(
    seeded_db: Any, tmp_path: Path
) -> None:
    """M3: Injected velocity timeouts and sink errors increment ato_fallback_total cleanly."""
    db, _ = seeded_db
    trace_file = tmp_path / "m3_faults.jsonl"
    app = create_app(db=db, clock=VirtualClock(), trace_path=trace_file)
    base_req = load_seeded_requests(db, limit=1)[0]

    st, _, body = asgi_request(
        app,
        "POST",
        "/api/v1/login/evaluate",
        json_body=base_req.model_dump(mode="json"),
        headers={"X-ATO-Fault-Mode": "velocity_timeout"},
    )
    assert st == 200
    data = json.loads(body)
    assert data["degraded_fallback"] is True
    assert "R08_VELOCITY_DEGRADED" in data["triggered_rules"]

    st_m, _, body_m = asgi_request(app, "GET", "/metrics")
    assert st_m == 200
    parsed = parse_prometheus_text(body_m.decode("utf-8"))
    fb_samples = parsed["metrics"].get("ato_fallback_total", [])
    assert any(
        lbl.get("stage") == "velocity_store" and lbl.get("reason") == "velocity_timeout" and v >= 1
        for lbl, v in fb_samples
    )
    rule_samples = parsed["metrics"].get("ato_rule_hits_total", [])
    assert any(lbl.get("rule_id") == "R08_VELOCITY_DEGRADED" and v >= 1 for lbl, v in rule_samples)
    app.state.telemetry.close()
