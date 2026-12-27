# SPDX-License-Identifier: MIT
"""VirtualClock SLO burn-rate & silent-drift evaluator (baseline stub).

Pillar 3 requires implementing offline VirtualClock-windowed evaluation of
JSONL spans to detect:
  1. latency_timeout_burn: p95 latency > budget OR timeout rate > threshold
  2. fail_open_spike: degraded_fallback ratio > threshold (min sample guard)
  3. silent_block_drop: block rate drops > 3 sigma below rolling healthy baseline mean
with zero false positives on healthy windows and attack-surge windows.

Pillar 4 also exposes a `triage` CLI subcommand summarizing slowest/failing
stages by trace_id.
"""

from __future__ import annotations

import argparse
from dataclasses import dataclass
from pathlib import Path
from typing import Any


@dataclass(frozen=True)
class SLOConfig:
    """Configurable SLO thresholds for VirtualClock window evaluation."""

    window_seconds: int = 300
    p95_budget_ms: float = 100.0
    timeout_rate_threshold: float = 0.02
    fail_open_threshold: float = 0.05
    min_window_samples: int = 20
    min_baseline_windows: int = 6
    block_drop_sigma: float = 3.0


def load_spans(spans_path: str | Path) -> list[dict[str, Any]]:
    """Load JSONL span records from disk (unimplemented in opaque baseline)."""
    raise NotImplementedError("SLO span loader is not implemented in the opaque baseline")


def evaluate_slo_windows(
    spans: list[dict[str, Any]],
    *,
    config: SLOConfig | None = None,
) -> dict[str, Any]:
    """Evaluate VirtualClock windows for SLO burn-rate and silent block-rate drift alerts."""
    raise NotImplementedError("VirtualClock SLO evaluator is not implemented in baseline")


def evaluate_slo_file(
    spans_path: str | Path,
    *,
    config: SLOConfig | None = None,
) -> dict[str, Any]:
    """Load span JSONL from disk and evaluate VirtualClock SLO windows."""
    spans = load_spans(spans_path)
    return evaluate_slo_windows(spans, config=config)


def build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Offline VirtualClock SLO evaluator and trace triage CLI."
    )
    sub = parser.add_subparsers(dest="command", required=True)

    ev = sub.add_parser("evaluate", help="Evaluate VirtualClock SLO windows over span JSONL.")
    ev.add_argument("--spans", required=True, help="Path to span JSONL file.")
    ev.add_argument("--window-seconds", type=int, default=300)
    ev.add_argument("--p95-budget-ms", type=float, default=100.0)
    ev.add_argument("--timeout-threshold", type=float, default=0.02)
    ev.add_argument("--fail-open-threshold", type=float, default=0.05)
    ev.add_argument("--block-drop-sigma", type=float, default=3.0)
    ev.add_argument("--json", action="store_true", dest="as_json")

    tr = sub.add_parser("triage", help="Summarize slowest/failing stages by trace_id.")
    tr.add_argument("--spans", required=True, help="Path to span JSONL file.")
    tr.add_argument("--trace-id", default=None, help="Optional trace_id to inspect.")
    tr.add_argument("--top", type=int, default=5, help="Top N slowest traces when no trace_id.")
    tr.add_argument("--failing-only", action="store_true")
    tr.add_argument("--json", action="store_true", dest="as_json")
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_arg_parser()
    args = parser.parse_args(argv)
    raise NotImplementedError(f"CLI command '{args.command}' is not implemented in baseline")


if __name__ == "__main__":
    raise SystemExit(main())
