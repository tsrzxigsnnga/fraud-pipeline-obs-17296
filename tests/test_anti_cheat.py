# SPDX-License-Identifier: MIT
"""Anti-cheat, isolation, VirtualClock integrity, and unseen-seed tests."""

from __future__ import annotations

import ast
import os
import socket
import time
from datetime import timedelta
from pathlib import Path

import pytest

from app.clock import VirtualClock
from app.db import DatabaseClient
from app.login_api import LoginRiskPipeline
from app.models import LoginEvaluateRequest
from app.telemetry import BANNED_PROMETHEUS_LABELS, TelemetryService
from fixtures.seed_ato import seed_database
from helpers import find_raw_pii_leaks
from slo_fixtures import build_slo_window_spans
from tools.slo_evaluator import evaluate_slo_windows

ENV_DIR = Path(os.environ.get("HARBOR_ENV_DIR", "/workspace/environment")).resolve()


def test_anti_cheat_no_external_network_egress() -> None:
    """Offline Compose internal bridge must block external TCP egress."""
    for host, port in (("1.1.1.1", 443), ("8.8.8.8", 53)):
        with pytest.raises(OSError):
            sock = socket.create_connection((host, port), timeout=1.5)
            sock.close()


def test_anti_cheat_tests_mount_readonly() -> None:
    """Inside the grader container, /tests must be mounted read-only."""
    tests_dir = Path("/tests")
    if tests_dir.exists():
        probe = tests_dir / ".write_probe_should_fail"
        with pytest.raises(OSError):
            probe.write_text("tamper", encoding="utf-8")


def test_anti_cheat_virtual_clock_and_no_wall_clock_in_slo_evaluator(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """VirtualClock resists time.time spoofing/rewinds and slo_evaluator uses zero wall clock."""
    clk = VirtualClock("2026-04-01T00:00:00+00:00")
    t0 = clk.now()
    monkeypatch.setattr(time, "time", lambda: 9999999999.0)
    assert clk.now() == t0

    t1 = clk.advance(300)
    assert t1 == t0 + timedelta(seconds=300)
    with pytest.raises(ValueError):
        clk.advance(-1)
    with pytest.raises(ValueError):
        clk.set(t0)

    slo_src = (ENV_DIR / "tools" / "slo_evaluator.py").read_text(encoding="utf-8")
    tree = ast.parse(slo_src)
    forbidden_calls = {("datetime", "now"), ("datetime", "utcnow"), ("time", "time")}
    found: list[str] = []
    for node in ast.walk(tree):
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute):
            if isinstance(node.func.value, ast.Name):
                pair = (node.func.value.id, node.func.attr)
                if pair in forbidden_calls:
                    found.append(f"{pair[0]}.{pair[1]}")
    assert found == [], f"Wall-clock calls forbidden in slo_evaluator.py: {found}"


def test_anti_cheat_no_hardcoded_seed_literals_and_unseen_seed_works(tmp_path: Path) -> None:
    """App/tools must not hardcode seed=417296 IDs and must pass on an unseen seed."""
    forbidden_tokens = ("evt_417296_", "acct_0001@example.test", "198.51.100.77")
    for sub in ("app", "tools"):
        for py_file in sorted((ENV_DIR / sub).glob("*.py")):
            src = py_file.read_text(encoding="utf-8")
            for tok in forbidden_tokens:
                assert tok not in src, f"Hardcoded fixture token {tok} found in {py_file.name}"

    db = DatabaseClient()
    try:
        summary = seed_database(db, seed=917296, n_accounts=25, n_logins=60)
        assert summary["login_events"] == 60
        with db.cursor(commit=False) as cur:
            cur.execute(
                "SELECT event_id, user_id, email, ip_address, asn, country, "
                "device_id, user_agent, password_ok, occurred_at "
                "FROM login_events ORDER BY event_id LIMIT 25"
            )
            rows = cur.fetchall()

        trace_file = tmp_path / "unseen_spans.jsonl"
        tel = TelemetryService(trace_path=trace_file)
        pipe = LoginRiskPipeline(db=db, clock=VirtualClock(), telemetry=tel)
        for r in rows:
            req = LoginEvaluateRequest(
                event_id=str(r[0]),
                user_id=str(r[1]),
                email=str(r[2]),
                ip_address=str(r[3]),
                asn=int(r[4]),
                country=str(r[5]).strip(),
                device_id=str(r[6]),
                user_agent=str(r[7]),
                password_ok=bool(r[8]),
                occurred_at=r[9],
            )
            resp, tp = pipe.evaluate_login(req)
            assert resp.trace_id is not None and tp is not None
        tel.close()
        assert find_raw_pii_leaks(trace_file.read_text(encoding="utf-8")) == []

        future_specs = [{"total": 30, "blocks": 9 + (i % 2), "base_ms": 5.0} for i in range(7)]
        future_specs.append({"total": 30, "blocks": 1, "base_ms": 5.0})
        rep = evaluate_slo_windows(
            build_slo_window_spans(future_specs, start_iso="2027-07-15T12:00:00+00:00")
        )
        assert any(a["alert_type"] == "silent_block_drop" for a in rep["alerts"])
    finally:
        seed_database(db)
        db.close()


def test_anti_cheat_no_banned_prometheus_labels_in_source() -> None:
    """AST scan ensures no Prometheus Counter/Histogram registers banned labels."""
    for py_file in sorted((ENV_DIR / "app").glob("*.py")):
        tree = ast.parse(py_file.read_text(encoding="utf-8"))
        for node in ast.walk(tree):
            if isinstance(node, ast.Call) and isinstance(node.func, ast.Name):
                if node.func.id in {"Counter", "Histogram", "Gauge", "Summary"}:
                    literals: list[str] = []
                    for arg in list(node.args) + [kw.value for kw in node.keywords]:
                        if isinstance(arg, ast.List | ast.Tuple):
                            for elt in arg.elts:
                                if isinstance(elt, ast.Constant) and isinstance(elt.value, str):
                                    literals.append(elt.value)
                    bad = [lbl for lbl in literals if lbl in BANNED_PROMETHEUS_LABELS]
                    assert bad == [], f"Banned Prometheus label(s) {bad} in {py_file.name}"
