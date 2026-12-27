# SPDX-License-Identifier: MIT
"""Synthetic VirtualClock SLO span fixtures and reference ATO parity oracle."""

from __future__ import annotations

from collections.abc import Iterator
from contextlib import contextmanager
from datetime import UTC, datetime, timedelta
from typing import Any

_REF_HIGH_RISK_ASNS: frozenset[int] = frozenset({14061, 16509, 24940, 396982, 9009})


def expected_ato_decision(req: Any, signals: Any) -> tuple[str, int, list[str]]:
    """Independent reference ATO decision specification for 100% parity verification."""
    triggered: list[str] = []
    score = 0
    country = req.country.strip().upper()

    if signals.ip_fail_5m >= 8 or signals.ip_distinct_users_15m >= 6:
        triggered.append("R01_IP_STUFFING")
        score += 65
    if signals.user_fail_15m >= 5:
        triggered.append("R02_USER_BRUTEFORCE")
        score += 50
    if (
        country != signals.home_country
        and signals.last_country_60m is not None
        and signals.last_country_60m != country
    ):
        triggered.append("R03_IMPOSSIBLE_TRAVEL")
        score += 45
    if signals.is_new_device and req.asn != signals.home_asn:
        triggered.append("R04_NEW_DEVICE_FOREIGN_ASN")
        score += 35
    if req.asn in _REF_HIGH_RISK_ASNS:
        triggered.append("R05_DATACENTER_ASN")
        score += 30
    if signals.risk_tier == "watched" and signals.is_new_device:
        triggered.append("R06_WATCHED_NEW_DEVICE")
        score += 25
    if (not req.password_ok) and signals.is_new_device:
        triggered.append("R07_FAILED_PASSWORD_NEW_DEVICE")
        score += 20
    if signals.degraded_fallback:
        triggered.append("R08_VELOCITY_DEGRADED")
        score += 15

    capped = min(score, 100)
    action = "block" if capped >= 70 else ("challenge" if capped >= 35 else "allow")
    return action, capped, triggered


class ReplayCursor:
    """Zero-jitter DB-API cursor replaying pre-fetched Postgres rows for delta timing."""

    def __init__(self, rows_by_event: dict[str, tuple[Any, ...]]) -> None:
        self._rows_by_event = rows_by_event
        self._last_row: tuple[Any, ...] | None = None

    def execute(self, sql: str, params: tuple[Any, ...] = ()) -> None:
        if "FROM accounts" in sql and len(params) >= 8:
            self._last_row = self._rows_by_event.get(str(params[7]))
        else:
            self._last_row = None

    def fetchone(self) -> tuple[Any, ...] | None:
        return self._last_row

    def close(self) -> None:
        return None


class ReplayDB:
    """Drop-in DatabaseClient replay shim eliminating shared-host Postgres fsync jitter."""

    def __init__(self, rows_by_event: dict[str, tuple[Any, ...]]) -> None:
        self._cursor = ReplayCursor(rows_by_event)

    @contextmanager
    def cursor(self, commit: bool = False) -> Iterator[ReplayCursor]:
        yield self._cursor


def build_slo_window_spans(
    window_specs: list[dict[str, Any]],
    *,
    start_iso: str = "2026-04-01T00:00:00+00:00",
    window_seconds: int = 300,
) -> list[dict[str, Any]]:
    """Construct realistic 4-stage span records across VirtualClock windows for SLO testing."""
    origin = datetime.fromisoformat(start_iso).astimezone(UTC)
    spans: list[dict[str, Any]] = []
    seq = 0

    for w_idx, spec in enumerate(window_specs):
        w_start = origin + timedelta(seconds=w_idx * window_seconds)
        total = int(spec.get("total", 40))
        block_count = int(spec.get("blocks", 5))
        timeout_count = int(spec.get("timeouts", 0))
        fallback_count = int(spec.get("fallbacks", timeout_count))
        base_ms = float(spec.get("base_ms", 6.0))
        slow_count = int(spec.get("slow_count", 0))
        slow_ms = float(spec.get("slow_ms", 160.0))

        for i in range(total):
            seq += 1
            tid = f"{seq:032x}"
            root_sid = f"{seq * 4 + 1:016x}"
            vel_sid = f"{seq * 4 + 2:016x}"
            rule_sid = f"{seq * 4 + 3:016x}"
            sink_sid = f"{seq * 4 + 4:016x}"
            ts_iso = (w_start + timedelta(seconds=i * 3)).isoformat()

            is_block = i < block_count
            is_timeout = i < timeout_count
            is_fallback = i < fallback_count
            is_slow = i < slow_count
            dur = slow_ms if is_slow else base_ms
            action = "block" if is_block else "allow"

            vel_attrs: dict[str, Any] = {
                "event_id": f"slo_evt_{seq}",
                "degraded_fallback": is_fallback,
                "email_hash": "sha256:001122334455",
                "ip_hash": "sha256:66778899aabb",
            }
            vel_status = "error" if is_timeout else "ok"
            if is_timeout:
                vel_attrs["error_code"] = "velocity_timeout"

            spans.extend(
                [
                    {
                        "trace_id": tid,
                        "span_id": vel_sid,
                        "parent_span_id": root_sid,
                        "stage": "velocity_store.fetch",
                        "service": "ato-login-pipeline",
                        "status": vel_status,
                        "start_time_iso": ts_iso,
                        "duration_ms": dur * 0.7,
                        "attributes": vel_attrs,
                    },
                    {
                        "trace_id": tid,
                        "span_id": rule_sid,
                        "parent_span_id": root_sid,
                        "stage": "rule_eval.score",
                        "service": "ato-login-pipeline",
                        "status": "degraded" if is_fallback else "ok",
                        "start_time_iso": ts_iso,
                        "duration_ms": 0.4,
                        "attributes": {
                            "event_id": f"slo_evt_{seq}",
                            "action": action,
                            "risk_score": 80 if is_block else 0,
                            "triggered_rules": ["R01_IP_STUFFING"] if is_block else [],
                        },
                    },
                    {
                        "trace_id": tid,
                        "span_id": sink_sid,
                        "parent_span_id": root_sid,
                        "stage": "challenge_sink.dispatch",
                        "service": "ato-login-pipeline",
                        "status": "ok",
                        "start_time_iso": ts_iso,
                        "duration_ms": 1.0,
                        "attributes": {
                            "event_id": f"slo_evt_{seq}",
                            "action": action,
                            "dispatch_status": "dispatched" if is_block else "skipped",
                            "challenge_id": f"chg_slo_evt_{seq}" if is_block else None,
                        },
                    },
                    {
                        "trace_id": tid,
                        "span_id": root_sid,
                        "parent_span_id": None,
                        "stage": "login_api.evaluate",
                        "service": "ato-login-pipeline",
                        "status": "degraded" if (is_timeout or is_fallback) else "ok",
                        "start_time_iso": ts_iso,
                        "duration_ms": dur,
                        "attributes": {
                            "event_id": f"slo_evt_{seq}",
                            "action": action,
                            "risk_score": 80 if is_block else 0,
                            "degraded_fallback": is_fallback,
                            "email_hash": "sha256:001122334455",
                            "ip_hash": "sha256:66778899aabb",
                            "triggered_rule_count": 1 if is_block else 0,
                            **({"error_code": "velocity_timeout"} if is_timeout else {}),
                        },
                    },
                ]
            )
    return spans
