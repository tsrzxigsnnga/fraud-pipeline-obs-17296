# SPDX-License-Identifier: MIT
"""Catalog of 24 AST-verified observability and ATO domain mutants across Pillars 1-4."""

from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True)
class MutantSpec:
    mutant_id: str
    module: str
    rel_path: str
    ast_category: str
    description: str
    old_snippet: str
    new_snippet: str
    pytest_expr: str


MUTANTS: tuple[MutantSpec, ...] = (
    MutantSpec(
        mutant_id="M01",
        module="telemetry",
        rel_path="app/telemetry.py",
        ast_category="Compare",
        description="Accept all-zero W3C traceparent trace_id instead of rejecting",
        old_snippet='if tid != "0" * 32 and pid != "0" * 16:',
        new_snippet='if tid == "0" * 32 or pid != "0" * 16:',
        pytest_expr="test_m2_w3c",
    ),
    MutantSpec(
        mutant_id="M02",
        module="telemetry",
        rel_path="app/telemetry.py",
        ast_category="Call",
        description="Drop lowercase normalization in hash_pii causing case-inconsistent hashes",
        old_snippet="normalized = value.strip().lower()",
        new_snippet="normalized = value.strip()",
        pytest_expr="test_m2_pii",
    ),
    MutantSpec(
        mutant_id="M03",
        module="telemetry",
        rel_path="app/telemetry.py",
        ast_category="Subscript",
        description="Truncate hash_pii SHA-256 prefix to 8 hex chars instead of 12",
        old_snippet='digest = hashlib.sha256(normalized.encode("utf-8")).hexdigest()[:12]',
        new_snippet='digest = hashlib.sha256(normalized.encode("utf-8")).hexdigest()[:8]',
        pytest_expr="test_m2_pii",
    ),
    MutantSpec(
        mutant_id="M04",
        module="telemetry",
        rel_path="app/telemetry.py",
        ast_category="Call",
        description="Bypass email regex redaction inside redact_pii",
        old_snippet="cleaned = _EMAIL_RE.sub(lambda m: hash_pii(m.group(0)), text)",
        new_snippet="cleaned = text",
        pytest_expr="test_m2_pii",
    ),
    MutantSpec(
        mutant_id="M05",
        module="telemetry",
        rel_path="app/telemetry.py",
        ast_category="Call",
        description="Bypass IPv4 regex redaction inside redact_pii",
        old_snippet="cleaned = _IPV4_RE.sub(lambda m: hash_pii(m.group(0)), cleaned)",
        new_snippet="cleaned = cleaned",
        pytest_expr="test_m2_pii",
    ),
    MutantSpec(
        mutant_id="M06",
        module="telemetry",
        rel_path="app/telemetry.py",
        ast_category="If",
        description="Disable IPv6 address redaction branch in redact_pii",
        old_snippet='if ":" in cleaned:',
        new_snippet="if False:",
        pytest_expr="test_m2_pii",
    ),
    MutantSpec(
        mutant_id="M07",
        module="telemetry",
        rel_path="app/telemetry.py",
        ast_category="IfExp",
        description="Break child span parent_span_id linkage to root span",
        old_snippet=(
            "active_pid = parent_span_id if is_root "
            "else (parent_span_id or _CURRENT_SPAN_ID.get())"
        ),
        new_snippet="active_pid = parent_span_id if is_root else None",
        pytest_expr="test_m2_w3c",
    ),
    MutantSpec(
        mutant_id="M08",
        module="telemetry",
        rel_path="app/telemetry.py",
        ast_category="BoolOp",
        description="Drop propagation of injected slow child duration to root span",
        old_snippet="if not is_root and span.injected_duration_ms > 0.0:",
        new_snippet="if False and span.injected_duration_ms > 0.0:",
        pytest_expr="test_m4_trace_triage",
    ),
    MutantSpec(
        mutant_id="M09",
        module="metrics_store",
        rel_path="app/metrics_store.py",
        ast_category="If",
        description="Disable banned high-cardinality label check in validate_metric_labels",
        old_snippet="if bad:",
        new_snippet="if False:",
        pytest_expr="test_m3_prometheus",
    ),
    MutantSpec(
        mutant_id="M10",
        module="metrics_store",
        rel_path="app/metrics_store.py",
        ast_category="Constant",
        description="Misname ato_fallback_total Prometheus counter",
        old_snippet='"ato_fallback_total",',
        new_snippet='"ato_fallback_errors_total",',
        pytest_expr="test_m3_fault",
    ),
    MutantSpec(
        mutant_id="M11",
        module="metrics_store",
        rel_path="app/metrics_store.py",
        ast_category="For",
        description="Skip incrementing ato_rule_hits_total in record_rule_hits",
        old_snippet="for rule_id in triggered_rules:",
        new_snippet="for rule_id in []:",
        pytest_expr="test_m3_fault",
    ),
    MutantSpec(
        mutant_id="M12",
        module="login_api",
        rel_path="app/login_api.py",
        ast_category="If",
        description="Omit outbound W3C traceparent HTTP response header",
        old_snippet="if out_traceparent:",
        new_snippet="if False:",
        pytest_expr="test_m2_w3c",
    ),
    MutantSpec(
        mutant_id="M13",
        module="login_api",
        rel_path="app/login_api.py",
        ast_category="Keyword",
        description="Drop trace_id field in LoginEvaluateResponse JSON payload",
        old_snippet="trace_id=root_span.trace_id,",
        new_snippet="trace_id=None,",
        pytest_expr="test_m2_w3c",
    ),
    MutantSpec(
        mutant_id="M14",
        module="velocity_store",
        rel_path="app/velocity_store.py",
        ast_category="Call",
        description="Omit ato_fallback_total increment on velocity_timeout",
        old_snippet='tel.record_fallback("velocity_store", "velocity_timeout")',
        new_snippet="pass",
        pytest_expr="test_m3_fault",
    ),
    MutantSpec(
        mutant_id="M15",
        module="velocity_store",
        rel_path="app/velocity_store.py",
        ast_category="Compare",
        description="Ignore deterministic velocity_slow_ms injected latency on span",
        old_snippet="if slow_ms > 0.0:",
        new_snippet="if slow_ms < 0.0:",
        pytest_expr="test_m4_trace_triage",
    ),
    MutantSpec(
        mutant_id="M16",
        module="rule_eval",
        rel_path="app/rule_eval.py",
        ast_category="Constant",
        description="Shift BLOCK_THRESHOLD from 70 to 85 breaking ATO parity",
        old_snippet="BLOCK_THRESHOLD = 70",
        new_snippet="BLOCK_THRESHOLD = 85",
        pytest_expr="test_m4_ato_decision_parity",
    ),
    MutantSpec(
        mutant_id="M17",
        module="rule_eval",
        rel_path="app/rule_eval.py",
        ast_category="Constant",
        description="Shift CHALLENGE_THRESHOLD from 35 to 50 breaking ATO parity",
        old_snippet="CHALLENGE_THRESHOLD = 35",
        new_snippet="CHALLENGE_THRESHOLD = 50",
        pytest_expr="test_m4_ato_decision_parity",
    ),
    MutantSpec(
        mutant_id="M18",
        module="challenge_sink",
        rel_path="app/challenge_sink.py",
        ast_category="Call",
        description="Stop persisting trace_id into ato_decisions table",
        old_snippet=(
            "                    degraded_fallback,\n"
            "                    trace_id,\n"
            "                    ts,"
        ),
        new_snippet=(
            "                    degraded_fallback,\n"
            "                    None,\n"
            "                    ts,"
        ),
        pytest_expr="test_m2_w3c",
    ),
    MutantSpec(
        mutant_id="M19",
        module="challenge_sink",
        rel_path="app/challenge_sink.py",
        ast_category="Call",
        description="Drop error status and error_code on sink_error span",
        old_snippet='span.set_status("error", error_code="sink_error")',
        new_snippet='span.set_status("ok")',
        pytest_expr="test_m4_trace_triage",
    ),
    MutantSpec(
        mutant_id="M20",
        module="slo_evaluator",
        rel_path="tools/slo_evaluator.py",
        ast_category="BoolOp",
        description="Disable latency_timeout_burn alert condition",
        old_snippet="if p95_ms > cfg.p95_budget_ms or timeout_rate > cfg.timeout_rate_threshold:",
        new_snippet="if False:",
        pytest_expr="test_m4_virtual_clock_slo",
    ),
    MutantSpec(
        mutant_id="M21",
        module="slo_evaluator",
        rel_path="tools/slo_evaluator.py",
        ast_category="Compare",
        description="Invert fail_open_spike threshold comparison",
        old_snippet="if fail_open_rate > cfg.fail_open_threshold:",
        new_snippet="if fail_open_rate < -1.0:",
        pytest_expr="test_m4_virtual_clock_slo",
    ),
    MutantSpec(
        mutant_id="M22",
        module="slo_evaluator",
        rel_path="tools/slo_evaluator.py",
        ast_category="Compare",
        description="Trigger silent_block_drop symmetrically on block-rate surge (false positive)",
        old_snippet="if block_rate < base_mean and drop > cfg.block_drop_sigma * eff_sigma:",
        new_snippet="if abs(drop) > cfg.block_drop_sigma * eff_sigma:",
        pytest_expr="test_m4_virtual_clock_slo",
    ),
    MutantSpec(
        mutant_id="M23",
        module="slo_evaluator",
        rel_path="tools/slo_evaluator.py",
        ast_category="BinOp",
        description="Over-inflate sigma threshold so genuine >3-sigma block drop escapes",
        old_snippet="drop > cfg.block_drop_sigma * eff_sigma",
        new_snippet="drop > 50.0 * eff_sigma",
        pytest_expr="test_m4_virtual_clock_slo",
    ),
    MutantSpec(
        mutant_id="M24",
        module="trace_triage",
        rel_path="tools/trace_triage.py",
        ast_category="Call",
        description="Select fastest instead of slowest stage in summarize_trace",
        old_snippet=(
            "slowest_stage, slowest_stage_ms = "
            "max(child_candidates, key=lambda pair: pair[1])"
        ),
        new_snippet=(
            "slowest_stage, slowest_stage_ms = "
            "min(child_candidates, key=lambda pair: pair[1])"
        ),
        pytest_expr="test_m4_trace_triage",
    ),
)
