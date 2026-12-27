# SPDX-License-Identifier: MIT
"""Unified pytest entrypoint exporting all M1 through M4 verification tests."""

from __future__ import annotations

from test_pillar1_tracing import (
    test_m1_seed_determinism_and_baseline_decisions,
    test_m2_pii_redaction_zero_raw_emails_or_ips,
    test_m2_w3c_traceparent_propagation_and_four_stage_spans,
)
from test_pillar2_metrics import (
    test_m3_fault_injection_records_fallbacks_and_redacted_errors,
    test_m3_prometheus_metrics_bounded_under_400_series_over_3000_logins,
)
from test_pillar3_slo import test_m4_virtual_clock_slo_alerts_and_zero_false_positives
from test_pillar4_triage_parity import (
    test_m4_ato_decision_parity_100_percent_and_overhead_under_5_pct,
    test_m4_trace_triage_cli_summarizes_slow_and_failing_stages,
)

__all__ = [
    "test_m1_seed_determinism_and_baseline_decisions",
    "test_m2_pii_redaction_zero_raw_emails_or_ips",
    "test_m2_w3c_traceparent_propagation_and_four_stage_spans",
    "test_m3_fault_injection_records_fallbacks_and_redacted_errors",
    "test_m3_prometheus_metrics_bounded_under_400_series_over_3000_logins",
    "test_m4_ato_decision_parity_100_percent_and_overhead_under_5_pct",
    "test_m4_trace_triage_cli_summarizes_slow_and_failing_stages",
    "test_m4_virtual_clock_slo_alerts_and_zero_false_positives",
]
