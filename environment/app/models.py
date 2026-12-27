# SPDX-License-Identifier: MIT
"""Typed domain models for the ATO login-risk and challenge pipeline."""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime
from typing import Literal

from pydantic import BaseModel, Field

DecisionAction = Literal["allow", "challenge", "block"]


class LoginEvaluateRequest(BaseModel):
    """Incoming login attempt payload submitted to POST /api/v1/login/evaluate."""

    event_id: str = Field(..., min_length=1, max_length=128)
    user_id: str = Field(..., min_length=1, max_length=64)
    email: str = Field(..., min_length=3, max_length=254)
    ip_address: str = Field(..., min_length=3, max_length=64)
    asn: int = Field(..., ge=1)
    country: str = Field(..., min_length=2, max_length=2)
    device_id: str = Field(..., min_length=1, max_length=128)
    user_agent: str = Field(..., min_length=1, max_length=256)
    password_ok: bool
    occurred_at: datetime


@dataclass(frozen=True)
class VelocitySignals:
    """Aggregated velocity and account posture signals fetched from Postgres."""

    home_country: str
    home_asn: int
    risk_tier: str
    is_new_device: bool
    user_fail_15m: int
    ip_fail_5m: int
    ip_distinct_users_15m: int
    last_country_60m: str | None
    degraded_fallback: bool = False


@dataclass(frozen=True)
class RuleEvaluationResult:
    """Deterministic ATO risk score, action, and fired rule identifiers."""

    action: DecisionAction
    risk_score: int
    triggered_rules: list[str]


@dataclass(frozen=True)
class ChallengeDispatchResult:
    """Outcome of step-up challenge or block notification dispatch."""

    challenge_id: str | None
    channel: str | None
    status: Literal["skipped", "dispatched", "failed"]


class LoginEvaluateResponse(BaseModel):
    """HTTP response returned by POST /api/v1/login/evaluate."""

    event_id: str
    user_id: str
    action: DecisionAction
    risk_score: int
    triggered_rules: list[str]
    challenge_id: str | None
    degraded_fallback: bool
    trace_id: str | None = None
