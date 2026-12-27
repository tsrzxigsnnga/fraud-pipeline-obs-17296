# SPDX-License-Identifier: MIT
"""FastAPI entrypoint for the ATO login-risk and step-up challenge pipeline."""

from __future__ import annotations

from pathlib import Path
from typing import Any

from fastapi import FastAPI, Header, Response

from app.challenge_sink import ChallengeSink, SinkDispatchError
from app.clock import VirtualClock
from app.db import DatabaseClient
from app.models import (
    ChallengeDispatchResult,
    LoginEvaluateRequest,
    LoginEvaluateResponse,
)
from app.rule_eval import evaluate_rules
from app.telemetry import TelemetryService
from app.velocity_store import VelocityStore, VelocityTimeoutError


class LoginRiskPipeline:
    """Orchestrates velocity lookup, ATO rule evaluation, and challenge dispatch."""

    def __init__(
        self,
        db: DatabaseClient | None = None,
        clock: VirtualClock | None = None,
        telemetry: TelemetryService | None = None,
        fault_overrides: dict[str, Any] | None = None,
    ) -> None:
        self.db = db or DatabaseClient()
        self.clock = clock or VirtualClock()
        self.telemetry = telemetry or TelemetryService()
        self.fault_overrides = fault_overrides or {}
        self.velocity_store = VelocityStore(
            self.db, telemetry=self.telemetry, fault_overrides=self.fault_overrides
        )
        self.challenge_sink = ChallengeSink(
            self.db, self.clock, telemetry=self.telemetry, fault_overrides=self.fault_overrides
        )

    def evaluate_login(
        self,
        req: LoginEvaluateRequest,
        *,
        traceparent: str | None = None,
        fault_mode: str | None = None,
    ) -> tuple[LoginEvaluateResponse, str | None]:
        """Evaluate a single login attempt through all three pipeline stages."""
        try:
            signals = self.velocity_store.fetch_signals(req, fault_mode=fault_mode)
        except VelocityTimeoutError:
            signals = self.velocity_store.fallback_signals(req)

        decision = evaluate_rules(req, signals, telemetry=self.telemetry)

        try:
            dispatch_result = self.challenge_sink.dispatch(
                req,
                decision,
                degraded_fallback=signals.degraded_fallback,
                trace_id=None,
                fault_mode=fault_mode,
            )
        except SinkDispatchError:
            dispatch_result = ChallengeDispatchResult(
                challenge_id=None,
                channel=None,
                status="failed",
            )

        response_model = LoginEvaluateResponse(
            event_id=req.event_id,
            user_id=req.user_id,
            action=decision.action,
            risk_score=decision.risk_score,
            triggered_rules=decision.triggered_rules,
            challenge_id=dispatch_result.challenge_id,
            degraded_fallback=signals.degraded_fallback,
            trace_id=None,
        )
        return response_model, None


def create_app(
    *,
    db: DatabaseClient | None = None,
    clock: VirtualClock | None = None,
    trace_path: str | Path | None = None,
    fault_overrides: dict[str, Any] | None = None,
) -> FastAPI:
    """Create a configured FastAPI instance backed by LoginRiskPipeline."""
    telemetry = TelemetryService(trace_path=trace_path)
    pipeline = LoginRiskPipeline(
        db=db,
        clock=clock,
        telemetry=telemetry,
        fault_overrides=fault_overrides,
    )

    api = FastAPI(title="ATO Login-Risk Pipeline", version="1.0.0")
    api.state.pipeline = pipeline
    api.state.telemetry = telemetry

    @api.get("/health")
    def health() -> dict[str, str]:
        return {"status": "ok", "service": "ato-login-pipeline"}

    @api.post("/api/v1/login/evaluate", response_model=LoginEvaluateResponse)
    def evaluate_endpoint(
        payload: LoginEvaluateRequest,
        response: Response,
        traceparent: str | None = Header(default=None),
        x_ato_fault_mode: str | None = Header(default=None),
    ) -> LoginEvaluateResponse:
        result, out_traceparent = pipeline.evaluate_login(
            payload,
            traceparent=traceparent,
            fault_mode=x_ato_fault_mode,
        )
        if out_traceparent:
            response.headers["traceparent"] = out_traceparent
        return result

    @api.get("/metrics")
    def metrics_endpoint() -> Response:
        try:
            body, content_type = telemetry.render_metrics()
        except NotImplementedError as exc:
            return Response(content=str(exc), status_code=501, media_type="text/plain")
        return Response(content=body, status_code=200, media_type=content_type)

    return api


app = create_app()
