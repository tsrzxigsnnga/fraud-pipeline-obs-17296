-- SPDX-License-Identifier: MIT
-- ATO Login-Risk & Step-Up Challenge Pipeline Schema (PostgreSQL 16)

CREATE TABLE IF NOT EXISTS accounts (
    user_id TEXT PRIMARY KEY,
    email TEXT NOT NULL,
    home_country CHAR(2) NOT NULL,
    home_asn INTEGER NOT NULL,
    risk_tier TEXT NOT NULL CHECK (risk_tier IN ('standard', 'vip', 'watched')),
    created_at TIMESTAMPTZ NOT NULL
);

CREATE TABLE IF NOT EXISTS known_devices (
    user_id TEXT NOT NULL REFERENCES accounts(user_id) ON DELETE CASCADE,
    device_id TEXT NOT NULL,
    first_seen_at TIMESTAMPTZ NOT NULL,
    PRIMARY KEY (user_id, device_id)
);

CREATE TABLE IF NOT EXISTS login_events (
    event_id TEXT PRIMARY KEY,
    user_id TEXT NOT NULL REFERENCES accounts(user_id) ON DELETE CASCADE,
    email TEXT NOT NULL,
    ip_address TEXT NOT NULL,
    asn INTEGER NOT NULL,
    country CHAR(2) NOT NULL,
    device_id TEXT NOT NULL,
    user_agent TEXT NOT NULL,
    password_ok BOOLEAN NOT NULL,
    occurred_at TIMESTAMPTZ NOT NULL,
    scenario_tag TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_login_events_user_time
    ON login_events (user_id, occurred_at DESC);

CREATE INDEX IF NOT EXISTS idx_login_events_ip_time
    ON login_events (ip_address, occurred_at DESC);

CREATE INDEX IF NOT EXISTS idx_login_events_device_time
    ON login_events (device_id, occurred_at DESC);

CREATE TABLE IF NOT EXISTS ato_decisions (
    event_id TEXT PRIMARY KEY,
    user_id TEXT NOT NULL REFERENCES accounts(user_id) ON DELETE CASCADE,
    action TEXT NOT NULL CHECK (action IN ('allow', 'challenge', 'block')),
    risk_score INTEGER NOT NULL CHECK (risk_score >= 0 AND risk_score <= 100),
    triggered_rules TEXT NOT NULL,
    degraded_fallback BOOLEAN NOT NULL DEFAULT FALSE,
    trace_id TEXT,
    evaluated_at TIMESTAMPTZ NOT NULL
);

CREATE TABLE IF NOT EXISTS challenge_dispatches (
    challenge_id TEXT PRIMARY KEY,
    event_id TEXT NOT NULL,
    user_id TEXT NOT NULL REFERENCES accounts(user_id) ON DELETE CASCADE,
    channel TEXT NOT NULL,
    action TEXT NOT NULL CHECK (action IN ('challenge', 'block')),
    risk_score INTEGER NOT NULL CHECK (risk_score >= 0 AND risk_score <= 100),
    triggered_rules TEXT NOT NULL,
    status TEXT NOT NULL CHECK (status IN ('dispatched', 'failed')),
    trace_id TEXT,
    dispatched_at TIMESTAMPTZ NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_challenge_dispatches_event
    ON challenge_dispatches (event_id);
