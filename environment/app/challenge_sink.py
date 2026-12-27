# SPDX-License-Identifier: MIT
"""Step-up challenge dispatcher and ATO decision persistence sink."""

from __future__ import annotations

import json
from datetime import UTC
from typing import Any

from app.clock import VirtualClock
from app.db import DatabaseClient
from app.models import (
    ChallengeDispatchResult,
    LoginEvaluateRequest,
    RuleEvaluationResult,
)
from app.telemetry import TelemetryService


class SinkDispatchError(RuntimeError):
    """Raised when downstream challenge dispatch fails."""


_UPSERT_DECISION_SQL = """
INSERT INTO ato_decisions (
    event_id, user_id, action, risk_score, triggered_rules,
    degraded_fallback, trace_id, evaluated_at
)
VALUES (%s, %s, %s, %s, %s, %s, %s, %s)
ON CONFLICT (event_id) DO UPDATE SET
    action = EXCLUDED.action,
    risk_score = EXCLUDED.risk_score,
    triggered_rules = EXCLUDED.triggered_rules,
    degraded_fallback = EXCLUDED.degraded_fallback,
    trace_id = EXCLUDED.trace_id,
    evaluated_at = EXCLUDED.evaluated_at
"""

_UPSERT_CHALLENGE_SQL = """
INSERT INTO challenge_dispatches (
    challenge_id, event_id, user_id, channel, action,
    risk_score, triggered_rules, status, trace_id, dispatched_at
)
VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s)
ON CONFLICT (challenge_id) DO UPDATE SET
    channel = EXCLUDED.channel,
    action = EXCLUDED.action,
    risk_score = EXCLUDED.risk_score,
    triggered_rules = EXCLUDED.triggered_rules,
    status = EXCLUDED.status,
    trace_id = EXCLUDED.trace_id,
    dispatched_at = EXCLUDED.dispatched_at
"""


class ChallengeSink:
    """Persists ATO decisions and dispatches step-up challenges or block notices."""

    def __init__(
        self,
        db: DatabaseClient,
        clock: VirtualClock,
        telemetry: TelemetryService | None = None,
        fault_overrides: dict[str, Any] | None = None,
    ) -> None:
        self.db = db
        self.clock = clock
        self.telemetry = telemetry
        self.fault_overrides = fault_overrides or {}

    def dispatch(
        self,
        req: LoginEvaluateRequest,
        decision: RuleEvaluationResult,
        *,
        degraded_fallback: bool,
        trace_id: str | None = None,
        fault_mode: str | None = None,
    ) -> ChallengeDispatchResult:
        """Persist decision and dispatch step-up challenge when required."""
        ts = req.occurred_at.astimezone(UTC) if req.occurred_at.tzinfo else self.clock.now()
        rules_json = json.dumps(decision.triggered_rules)

        with self.db.cursor(commit=True) as cur:
            cur.execute(
                _UPSERT_DECISION_SQL,
                (
                    req.event_id,
                    req.user_id,
                    decision.action,
                    decision.risk_score,
                    rules_json,
                    degraded_fallback,
                    trace_id,
                    ts,
                ),
            )

        if decision.action == "allow":
            return ChallengeDispatchResult(challenge_id=None, channel=None, status="skipped")

        sink_error_events = self.fault_overrides.get("sink_error_events", set())
        if fault_mode == "sink_error" or req.event_id in sink_error_events:
            raise SinkDispatchError(
                f"challenge sink unavailable for user={req.user_id} "
                f"email={req.email} ip={req.ip_address}"
            )

        challenge_id = f"chg_{req.event_id}"
        channel = "sms_otp" if decision.action == "challenge" else "risk_block_notice"

        with self.db.cursor(commit=True) as cur:
            cur.execute(
                _UPSERT_CHALLENGE_SQL,
                (
                    challenge_id,
                    req.event_id,
                    req.user_id,
                    channel,
                    decision.action,
                    decision.risk_score,
                    rules_json,
                    "dispatched",
                    trace_id,
                    ts,
                ),
            )

        return ChallengeDispatchResult(
            challenge_id=challenge_id,
            channel=channel,
            status="dispatched",
        )
