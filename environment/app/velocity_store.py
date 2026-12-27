# SPDX-License-Identifier: MIT
"""Velocity and account-posture store backed by PostgreSQL 16."""

from __future__ import annotations

from datetime import UTC, timedelta
from typing import Any

from app.db import DatabaseClient
from app.models import LoginEvaluateRequest, VelocitySignals
from app.telemetry import TelemetryService


class VelocityTimeoutError(RuntimeError):
    """Raised when the velocity lookup exceeds its latency budget."""


_VELOCITY_QUERY = """
WITH acct AS (
    SELECT home_country, home_asn, risk_tier
    FROM accounts
    WHERE user_id = %s
),
dev AS (
    SELECT EXISTS(
        SELECT 1 FROM known_devices
        WHERE user_id = %s AND device_id = %s
    ) AS device_known
),
user_hist AS (
    SELECT
        COUNT(*) FILTER (
            WHERE NOT password_ok AND occurred_at >= %s
        ) AS user_fail_15m,
        (
            SELECT country FROM login_events
            WHERE user_id = %s
              AND occurred_at >= %s
              AND occurred_at <= %s
              AND event_id <> %s
            ORDER BY occurred_at DESC
            LIMIT 1
        ) AS last_country_60m
    FROM login_events
    WHERE user_id = %s
      AND occurred_at >= %s
      AND occurred_at <= %s
      AND event_id <> %s
),
ip_hist AS (
    SELECT
        COUNT(*) FILTER (
            WHERE NOT password_ok AND occurred_at >= %s
        ) AS ip_fail_5m,
        COUNT(DISTINCT user_id) AS ip_distinct_users_15m
    FROM login_events
    WHERE ip_address = %s
      AND occurred_at >= %s
      AND occurred_at <= %s
      AND event_id <> %s
)
SELECT
    COALESCE((SELECT home_country FROM acct), %s),
    COALESCE((SELECT home_asn FROM acct), %s),
    COALESCE((SELECT risk_tier FROM acct), 'standard'),
    (SELECT device_known FROM dev),
    COALESCE((SELECT user_fail_15m FROM user_hist), 0),
    COALESCE((SELECT ip_fail_5m FROM ip_hist), 0),
    COALESCE((SELECT ip_distinct_users_15m FROM ip_hist), 0),
    (SELECT last_country_60m FROM user_hist)
"""


def parse_slow_ms(fault_mode: str | None) -> float:
    """Parse optional deterministic simulated latency from X-ATO-Fault-Mode header."""
    if not fault_mode or not fault_mode.startswith("velocity_slow_ms:"):
        return 0.0
    try:
        ms = float(fault_mode.split(":", 1)[1])
        return max(0.0, ms)
    except ValueError:
        return 0.0


class VelocityStore:
    """Fetches historical velocity counters and account posture from Postgres 16."""

    def __init__(
        self,
        db: DatabaseClient,
        telemetry: TelemetryService | None = None,
        fault_overrides: dict[str, Any] | None = None,
    ) -> None:
        self.db = db
        self.telemetry = telemetry
        self.fault_overrides = fault_overrides or {}

    def fallback_signals(self, req: LoginEvaluateRequest) -> VelocitySignals:
        """Safe degraded velocity defaults used when velocity_store times out."""
        return VelocitySignals(
            home_country=req.country.upper(),
            home_asn=req.asn,
            risk_tier="standard",
            is_new_device=True,
            user_fail_15m=0,
            ip_fail_5m=0,
            ip_distinct_users_15m=0,
            last_country_60m=None,
            degraded_fallback=True,
        )

    def fetch_signals(
        self,
        req: LoginEvaluateRequest,
        *,
        fault_mode: str | None = None,
    ) -> VelocitySignals:
        """Query PostgreSQL 16 for account posture and sliding-window velocity signals."""
        timeout_events = self.fault_overrides.get("velocity_timeout_events", set())
        if fault_mode == "velocity_timeout" or req.event_id in timeout_events:
            raise VelocityTimeoutError(
                f"velocity store timeout for user={req.user_id} "
                f"email={req.email} ip={req.ip_address}"
            )

        ts = req.occurred_at.astimezone(UTC) if req.occurred_at.tzinfo else req.occurred_at
        t_5m = ts - timedelta(minutes=5)
        t_15m = ts - timedelta(minutes=15)
        t_60m = ts - timedelta(minutes=60)

        params = (
            req.user_id,
            req.user_id,
            req.device_id,
            t_15m,
            req.user_id,
            t_60m,
            ts,
            req.event_id,
            req.user_id,
            t_15m,
            ts,
            req.event_id,
            t_5m,
            req.ip_address,
            t_15m,
            ts,
            req.event_id,
            req.country.upper(),
            req.asn,
        )

        with self.db.cursor(commit=False) as cur:
            cur.execute(_VELOCITY_QUERY, params)
            row = cur.fetchone()

        if row is None:
            return self.fallback_signals(req)

        home_country = str(row[0]).strip().upper()
        home_asn = int(row[1])
        risk_tier = str(row[2]).strip()
        device_known = bool(row[3])
        user_fail_15m = int(row[4])
        ip_fail_5m = int(row[5])
        ip_distinct_users_15m = int(row[6])
        last_country = str(row[7]).strip().upper() if row[7] is not None else None

        return VelocitySignals(
            home_country=home_country,
            home_asn=home_asn,
            risk_tier=risk_tier,
            is_new_device=not device_known,
            user_fail_15m=user_fail_15m,
            ip_fail_5m=ip_fail_5m,
            ip_distinct_users_15m=ip_distinct_users_15m,
            last_country_60m=last_country,
            degraded_fallback=False,
        )
