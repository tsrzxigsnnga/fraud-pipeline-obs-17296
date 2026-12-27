# SPDX-License-Identifier: MIT
"""Deterministic Account Takeover (ATO) login-risk rule evaluator."""

from __future__ import annotations

from app.models import (
    DecisionAction,
    LoginEvaluateRequest,
    RuleEvaluationResult,
    VelocitySignals,
)
from app.telemetry import TelemetryService

HIGH_RISK_ASNS: frozenset[int] = frozenset({14061, 16509, 24940, 396982, 9009})

RULE_WEIGHTS: dict[str, int] = {
    "R01_IP_STUFFING": 65,
    "R02_USER_BRUTEFORCE": 50,
    "R03_IMPOSSIBLE_TRAVEL": 45,
    "R04_NEW_DEVICE_FOREIGN_ASN": 35,
    "R05_DATACENTER_ASN": 30,
    "R06_WATCHED_NEW_DEVICE": 25,
    "R07_FAILED_PASSWORD_NEW_DEVICE": 20,
    "R08_VELOCITY_DEGRADED": 15,
}

BLOCK_THRESHOLD = 70
CHALLENGE_THRESHOLD = 35


def evaluate_rules(
    req: LoginEvaluateRequest,
    signals: VelocitySignals,
    *,
    telemetry: TelemetryService | None = None,
) -> RuleEvaluationResult:
    """Evaluate ATO risk rules deterministically using pure integer arithmetic.

    Retrofitting observability into this stage MUST preserve 100% parity on
    (action, risk_score, triggered_rules) for every login event.
    """
    triggered: list[str] = []
    score = 0
    country = req.country.strip().upper()

    if signals.ip_fail_5m >= 8 or signals.ip_distinct_users_15m >= 6:
        triggered.append("R01_IP_STUFFING")
        score += RULE_WEIGHTS["R01_IP_STUFFING"]

    if signals.user_fail_15m >= 5:
        triggered.append("R02_USER_BRUTEFORCE")
        score += RULE_WEIGHTS["R02_USER_BRUTEFORCE"]

    if (
        country != signals.home_country
        and signals.last_country_60m is not None
        and signals.last_country_60m != country
    ):
        triggered.append("R03_IMPOSSIBLE_TRAVEL")
        score += RULE_WEIGHTS["R03_IMPOSSIBLE_TRAVEL"]

    if signals.is_new_device and req.asn != signals.home_asn:
        triggered.append("R04_NEW_DEVICE_FOREIGN_ASN")
        score += RULE_WEIGHTS["R04_NEW_DEVICE_FOREIGN_ASN"]

    if req.asn in HIGH_RISK_ASNS:
        triggered.append("R05_DATACENTER_ASN")
        score += RULE_WEIGHTS["R05_DATACENTER_ASN"]

    if signals.risk_tier == "watched" and signals.is_new_device:
        triggered.append("R06_WATCHED_NEW_DEVICE")
        score += RULE_WEIGHTS["R06_WATCHED_NEW_DEVICE"]

    if (not req.password_ok) and signals.is_new_device:
        triggered.append("R07_FAILED_PASSWORD_NEW_DEVICE")
        score += RULE_WEIGHTS["R07_FAILED_PASSWORD_NEW_DEVICE"]

    if signals.degraded_fallback:
        triggered.append("R08_VELOCITY_DEGRADED")
        score += RULE_WEIGHTS["R08_VELOCITY_DEGRADED"]

    capped_score = min(score, 100)
    if capped_score >= BLOCK_THRESHOLD:
        action: DecisionAction = "block"
    elif capped_score >= CHALLENGE_THRESHOLD:
        action = "challenge"
    else:
        action = "allow"

    return RuleEvaluationResult(
        action=action,
        risk_score=capped_score,
        triggered_rules=triggered,
    )
