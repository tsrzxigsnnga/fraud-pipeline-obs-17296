# SPDX-License-Identifier: MIT
"""M1 baseline seed determinism and Pillar 1 W3C tracing / PII redaction tests."""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any

from app.clock import VirtualClock
from app.login_api import create_app
from app.rule_eval import evaluate_rules
from app.telemetry import hash_pii, redact_pii
from app.velocity_store import VelocityStore
from fixtures.seed_ato import DEFAULT_SEED, compute_seed_digest
from helpers import asgi_request, find_raw_pii_leaks, load_seeded_requests

W3C_TP_RE = re.compile(r"^00-([0-9a-f]{32})-([0-9a-f]{16})-([0-9a-f]{2})$")


def test_m1_seed_determinism_and_baseline_decisions(seeded_db: Any) -> None:
    """M1: seed=417296 generates deterministic 3,000 logins and mixed allow/challenge/block."""
    db, summary = seeded_db
    assert summary["seed"] == DEFAULT_SEED
    assert summary["accounts"] == 300
    assert summary["login_events"] == 3000
    assert len(summary["sha256"]) == 64

    digest_check = compute_seed_digest(db)
    assert digest_check == summary["sha256"]

    sample_reqs = load_seeded_requests(db, limit=180)
    store = VelocityStore(db, telemetry=None)
    actions = {"allow": 0, "challenge": 0, "block": 0}
    for req in sample_reqs:
        sig = store.fetch_signals(req)
        res = evaluate_rules(req, sig, telemetry=None)
        actions[res.action] += 1

    assert actions["allow"] > 80
    assert actions["challenge"] > 10
    assert actions["block"] > 5


def test_m2_w3c_traceparent_propagation_and_four_stage_spans(
    seeded_db: Any, tmp_path: Path
) -> None:
    """M2: W3C traceparent propagates across all 4 stages into linked JSONL spans."""
    db, _ = seeded_db
    trace_file = tmp_path / "m2_spans.jsonl"
    app = create_app(db=db, clock=VirtualClock(), trace_path=trace_file)
    reqs = load_seeded_requests(db, limit=3)

    incoming_tid = "4bf92f3577b34da6a3ce929d0e0e4736"
    incoming_pid = "00f067aa0ba902b7"
    incoming_tp = f"00-{incoming_tid}-{incoming_pid}-01"

    st1, hdr1, body1 = asgi_request(
        app,
        "POST",
        "/api/v1/login/evaluate",
        json_body=reqs[0].model_dump(mode="json"),
        headers={"traceparent": incoming_tp},
    )
    assert st1 == 200
    data1 = json.loads(body1)
    assert data1["trace_id"] == incoming_tid
    assert "traceparent" in hdr1
    m1 = W3C_TP_RE.match(hdr1["traceparent"])
    assert m1 is not None and m1.group(1) == incoming_tid

    st2, hdr2, body2 = asgi_request(
        app,
        "POST",
        "/api/v1/login/evaluate",
        json_body=reqs[1].model_dump(mode="json"),
    )
    assert st2 == 200
    data2 = json.loads(body2)
    m2 = W3C_TP_RE.match(hdr2.get("traceparent", ""))
    assert m2 is not None and m2.group(1) == data2["trace_id"]
    assert data2["trace_id"] != "0" * 32

    st3, hdr3, body3 = asgi_request(
        app,
        "POST",
        "/api/v1/login/evaluate",
        json_body=reqs[2].model_dump(mode="json"),
        headers={"traceparent": "00-00000000000000000000000000000000-0000000000000000-01"},
    )
    assert st3 == 200
    data3 = json.loads(body3)
    m3 = W3C_TP_RE.match(hdr3.get("traceparent", ""))
    assert m3 is not None and m3.group(1) == data3["trace_id"]
    assert data3["trace_id"] != "0" * 32

    app.state.telemetry.close()
    spans = [json.loads(ln) for ln in trace_file.read_text(encoding="utf-8").splitlines() if ln]
    assert len(spans) == 12

    by_trace: dict[str, list[dict[str, Any]]] = {}
    for sp in spans:
        by_trace.setdefault(sp["trace_id"], []).append(sp)

    expected_stages = {
        "login_api.evaluate",
        "velocity_store.fetch",
        "rule_eval.score",
        "challenge_sink.dispatch",
    }
    for tid in (data1["trace_id"], data2["trace_id"], data3["trace_id"]):
        t_spans = by_trace[tid]
        assert {sp["stage"] for sp in t_spans} == expected_stages
        root = next(sp for sp in t_spans if sp["stage"] == "login_api.evaluate")
        if tid == incoming_tid:
            assert root["parent_span_id"] == incoming_pid
        for child in t_spans:
            if child["stage"] != "login_api.evaluate":
                assert child["parent_span_id"] == root["span_id"]

    with db.cursor(commit=False) as cur:
        cur.execute("SELECT trace_id FROM ato_decisions WHERE event_id = %s", (reqs[0].event_id,))
        row = cur.fetchone()
    assert row is not None and row[0] == incoming_tid


def test_m2_pii_redaction_zero_raw_emails_or_ips(seeded_db: Any, tmp_path: Path) -> None:
    """M2: Zero raw emails or IPv4/IPv6 addresses appear in spans, including error paths."""
    db, _ = seeded_db
    trace_file = tmp_path / "m2_pii.jsonl"
    app = create_app(db=db, clock=VirtualClock(), trace_path=trace_file)

    assert hash_pii("Alice.Smith@Example.TEST") == hash_pii("alice.smith@example.test")
    assert hash_pii("198.51.100.77").startswith("sha256:")
    assert len(hash_pii("198.51.100.77")) == 19
    sample_redacted = redact_pii(
        "failed login for bob.jones@example.test from 198.51.100.88 "
        "and 2001:db8::42 at 2026-04-01T00:00:00+00:00"
    )
    assert find_raw_pii_leaks(sample_redacted) == []
    assert "2026-04-01T00:00:00+00:00" in sample_redacted

    base_req = load_seeded_requests(db, limit=1)[0]
    probe_v4 = base_req.model_copy(
        update={
            "event_id": "evt_pii_probe_v4",
            "email": "sensitive.user.42@example.test",
            "ip_address": "198.51.100.77",
            "asn": 14061,
            "device_id": "dev_unseen_pii",
            "password_ok": False,
        }
    )
    probe_v6 = base_req.model_copy(
        update={
            "event_id": "evt_pii_probe_v6",
            "email": "ipv6.customer@example.test",
            "ip_address": "2001:db8::42",
            "asn": 14061,
            "device_id": "dev_unseen_pii_v6",
            "password_ok": False,
        }
    )

    for payload, fault in (
        (probe_v4, "velocity_timeout"),
        (probe_v4, "sink_error"),
        (probe_v6, "velocity_timeout"),
    ):
        st, _, _ = asgi_request(
            app,
            "POST",
            "/api/v1/login/evaluate",
            json_body=payload.model_dump(mode="json"),
            headers={"X-ATO-Fault-Mode": fault},
        )
        assert st == 200

    app.state.telemetry.close()
    raw_jsonl = trace_file.read_text(encoding="utf-8")
    assert "sensitive.user.42@example.test" not in raw_jsonl
    assert "ipv6.customer@example.test" not in raw_jsonl
    assert "198.51.100.77" not in raw_jsonl
    assert "2001:db8::42" not in raw_jsonl
    assert hash_pii("sensitive.user.42@example.test") in raw_jsonl
    assert hash_pii("198.51.100.77") in raw_jsonl
    assert hash_pii("2001:db8::42") in raw_jsonl
    assert find_raw_pii_leaks(raw_jsonl) == []
