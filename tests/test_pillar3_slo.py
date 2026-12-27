# SPDX-License-Identifier: MIT
"""Pillar 3 VirtualClock SLO burn-rate and silent-drift alert tests (M4)."""

from __future__ import annotations

import json
import os
import subprocess
import sys
from pathlib import Path

from slo_fixtures import build_slo_window_spans
from tools.slo_evaluator import SLOConfig, evaluate_slo_windows


def test_m4_virtual_clock_slo_alerts_and_zero_false_positives(tmp_path: Path) -> None:
    """M4: VirtualClock SLO evaluator detects timeouts, fail-open, >3-sigma drop, 0 FP."""
    healthy_specs = [
        {"total": 50, "blocks": 7 + (i % 2), "timeouts": 0, "fallbacks": 0, "base_ms": 8.0}
        for i in range(10)
    ]
    healthy_specs.append(
        {"total": 50, "blocks": 18, "timeouts": 0, "fallbacks": 0, "base_ms": 9.0}
    )
    healthy_spans = build_slo_window_spans(healthy_specs)
    healthy_report = evaluate_slo_windows(healthy_spans, config=SLOConfig())
    assert healthy_report["window_count"] == 11
    assert healthy_report["alerts"] == [], f"False positives: {healthy_report['alerts']}"

    incident_specs = [
        {"total": 50, "blocks": 8 + (i % 2), "timeouts": 0, "fallbacks": 0, "base_ms": 7.0}
        for i in range(8)
    ]
    incident_specs.extend(
        [
            {
                "total": 50,
                "blocks": 8,
                "timeouts": 4,
                "fallbacks": 1,
                "slow_count": 6,
                "slow_ms": 145.0,
            },
            {"total": 50, "blocks": 8, "timeouts": 0, "fallbacks": 6, "base_ms": 8.0},
            {"total": 50, "blocks": 0, "timeouts": 0, "fallbacks": 0, "base_ms": 8.0},
        ]
    )
    inc_spans = build_slo_window_spans(incident_specs)
    inc_report = evaluate_slo_windows(inc_spans, config=SLOConfig())
    fired_types = {a["alert_type"] for a in inc_report["alerts"]}
    assert fired_types == {"latency_timeout_burn", "fail_open_spike", "silent_block_drop"}
    early_windows = {w["window_start_iso"] for w in inc_report["windows"][:8]}
    assert all(a["window_start_iso"] not in early_windows for a in inc_report["alerts"])

    # Dynamic baseline shift check (catches static hardcoded alert thresholds).
    high_base_specs = [
        {"total": 50, "blocks": 25 + (i % 2), "timeouts": 0, "fallbacks": 0, "base_ms": 6.0}
        for i in range(8)
    ]
    high_base_specs.append(
        {"total": 50, "blocks": 12, "timeouts": 0, "fallbacks": 0, "base_ms": 6.0}
    )
    high_report = evaluate_slo_windows(build_slo_window_spans(high_base_specs))
    assert any(a["alert_type"] == "silent_block_drop" for a in high_report["alerts"])

    spans_file = tmp_path / "slo_cli.jsonl"
    spans_file.write_text("\n".join(json.dumps(s) for s in inc_spans) + "\n", encoding="utf-8")
    env = os.environ.copy()
    env["PYTHONPATH"] = str(Path(os.environ.get("HARBOR_ENV_DIR", "/workspace/environment")))
    cmd = [
        sys.executable,
        "-m",
        "tools.slo_evaluator",
        "evaluate",
        "--spans",
        str(spans_file),
        "--json",
    ]
    proc = subprocess.run(cmd, capture_output=True, text=True, env=env, check=False)
    assert proc.returncode == 0, proc.stderr
    cli_data = json.loads(proc.stdout)
    assert {a["alert_type"] for a in cli_data["alerts"]} == fired_types
