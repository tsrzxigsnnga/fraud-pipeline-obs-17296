# SPDX-License-Identifier: MIT
"""Trace triage CLI summarizing slowest and failing stages by trace_id (baseline stub)."""

from __future__ import annotations

import argparse
from pathlib import Path
from typing import Any


def summarize_trace(spans: list[dict[str, Any]], trace_id: str) -> dict[str, Any]:
    """Summarize stages, linkage validity, slowest stage, and failures for one trace_id."""
    raise NotImplementedError("Trace triage summary is not implemented in the opaque baseline")


def triage_traces(
    spans: list[dict[str, Any]],
    *,
    trace_id: str | None = None,
    top_n: int = 5,
    failing_only: bool = False,
) -> dict[str, Any]:
    """Triage one trace_id or rank top slowest/failing traces from span records."""
    raise NotImplementedError("Trace triage CLI is not implemented in the opaque baseline")


def triage_file(
    spans_path: str | Path,
    *,
    trace_id: str | None = None,
    top_n: int = 5,
    failing_only: bool = False,
) -> dict[str, Any]:
    """Load spans from JSONL and run trace triage."""
    raise NotImplementedError("Trace triage file loader is not implemented in the opaque baseline")


def build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="ATO trace triage CLI.")
    parser.add_argument("--spans", required=True, help="Path to span JSONL file.")
    parser.add_argument("--trace-id", default=None)
    parser.add_argument("--top", type=int, default=5)
    parser.add_argument("--failing-only", action="store_true")
    parser.add_argument("--json", action="store_true", dest="as_json")
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_arg_parser()
    parser.parse_args(argv)
    raise NotImplementedError("Trace triage CLI is not implemented in the opaque baseline")


if __name__ == "__main__":
    raise SystemExit(main())
