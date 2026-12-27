# SPDX-License-Identifier: MIT
"""Opaque baseline telemetry stub for the ATO login-risk pipeline.

In the M1 baseline, tracing, PII redaction, and Prometheus /metrics are NOT
implemented. Retrofitting Pillar 1 (W3C traceparent + PII redaction) and
Pillar 2 (bounded Prometheus /metrics) replaces these stubs while preserving
100% ATO decision parity and keeping p95 latency overhead below 5%.
"""

from __future__ import annotations

import os
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path
from typing import Any

DEFAULT_TRACE_JSONL_PATH = "/tmp/ato_spans.jsonl"

BANNED_PROMETHEUS_LABELS: frozenset[str] = frozenset(
    {
        "user_id",
        "ip",
        "ip_address",
        "email",
        "device_id",
        "event_id",
        "trace_id",
    }
)


def hash_pii(value: str) -> str:
    """Return a deterministic SHA-256 prefix for PII values (unimplemented in baseline)."""
    raise NotImplementedError("PII hashing is not implemented in the opaque baseline")


def redact_pii(text: str) -> str:
    """Scrub raw emails and IPv4/IPv6 addresses from free-form text (unimplemented in baseline)."""
    raise NotImplementedError("PII redaction is not implemented in the opaque baseline")


def validate_metric_labels(label_names: tuple[str, ...] | list[str]) -> None:
    """Reject banned high-cardinality labels on Prometheus metrics (unimplemented in baseline)."""
    raise NotImplementedError("Prometheus label cardinality guard is not implemented in baseline")


class _NoOpSpan:
    """No-op span placeholder used by the opaque baseline."""

    def __init__(self) -> None:
        self.trace_id: str | None = None
        self.span_id: str | None = None
        self.parent_span_id: str | None = None

    def set_attribute(self, key: str, value: Any) -> None:
        return None

    def set_status(self, status: str, error_code: str | None = None) -> None:
        return None

    def add_injected_duration_ms(self, duration_ms: float) -> None:
        return None


class TelemetryService:
    """Opaque baseline telemetry facade (all observability features disabled)."""

    def __init__(self, trace_path: str | Path | None = None) -> None:
        raw = str(trace_path) if trace_path is not None else os.environ.get(
            "ATO_TRACE_JSONL_PATH", DEFAULT_TRACE_JSONL_PATH
        )
        self.trace_path = Path(raw)
        self.enabled: bool = False

    def parse_or_create_traceparent(
        self, header_value: str | None
    ) -> tuple[str | None, str | None, str | None]:
        """Opaque baseline ignores incoming W3C traceparent headers."""
        return None, None, None

    def format_traceparent(self, trace_id: str | None, span_id: str | None) -> str | None:
        """Opaque baseline emits no traceparent response header."""
        return None

    @contextmanager
    def start_span(
        self,
        stage: str,
        *,
        attributes: dict[str, Any] | None = None,
        timestamp_iso: str | None = None,
        trace_id: str | None = None,
        parent_span_id: str | None = None,
    ) -> Iterator[_NoOpSpan]:
        """Opaque baseline yields a no-op span and writes zero JSONL records."""
        yield _NoOpSpan()

    def record_stage_duration(self, stage: str, outcome: str, duration_seconds: float) -> None:
        """No-op in opaque baseline."""
        return None

    def record_rule_hits(self, triggered_rules: list[str], action: str) -> None:
        """No-op in opaque baseline."""
        return None

    def record_fallback(self, stage: str, reason: str) -> None:
        """No-op in opaque baseline."""
        return None

    def flush(self) -> None:
        """No-op in opaque baseline."""
        return None

    def close(self) -> None:
        """No-op in opaque baseline."""
        return None

    def render_metrics(self) -> tuple[bytes, str]:
        """Opaque baseline has no Prometheus /metrics endpoint."""
        raise NotImplementedError("Prometheus /metrics is not instrumented in the opaque baseline")
