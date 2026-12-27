# SPDX-License-Identifier: MIT
"""Shared ASGI caller, Prometheus parser, PII leak detector, and DB loader for tests."""

from __future__ import annotations

import asyncio
import ipaddress
import json
import re
from typing import Any

from app.db import DatabaseClient
from app.models import LoginEvaluateRequest

_EMAIL_RE = re.compile(r"\b[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}\b")
_IPV4_RE = re.compile(
    r"\b(?:(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\.){3}(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\b"
)
_IPV6_RE = re.compile(
    r"(?<![0-9A-Fa-f:])(?:[0-9A-Fa-f]{0,4}:){2,7}[0-9A-Fa-f]{0,4}(?![0-9A-Fa-f:])"
)
_PROM_LINE_RE = re.compile(r"^([a-zA-Z_:][a-zA-Z0-9_:]*)(?:\{([^}]*)\})?\s+([^\s]+)")
_PROM_LABEL_RE = re.compile(r'([a-zA-Z_][a-zA-Z0-9_]*)="((?:\\.|[^"\\])*)"')


def asgi_request(
    app: Any,
    method: str,
    path: str,
    *,
    json_body: dict[str, Any] | None = None,
    headers: dict[str, str] | None = None,
) -> tuple[int, dict[str, str], bytes]:
    """Invoke a FastAPI/Starlette ASGI app directly without third-party HTTP clients."""
    body_bytes = json.dumps(json_body).encode("utf-8") if json_body is not None else b""
    req_headers: list[tuple[bytes, bytes]] = []
    if json_body is not None:
        req_headers.append((b"content-type", b"application/json"))
    for key, val in (headers or {}).items():
        req_headers.append((key.lower().encode("latin-1"), val.encode("latin-1")))

    scope = {
        "type": "http",
        "asgi": {"version": "3.0"},
        "http_version": "1.1",
        "method": method.upper(),
        "scheme": "http",
        "path": path,
        "raw_path": path.encode("ascii"),
        "query_string": b"",
        "headers": req_headers,
        "client": ("127.0.0.1", 50000),
        "server": ("testserver", 80),
    }

    sent_body = False
    status_code = 500
    resp_headers: dict[str, str] = {}
    chunks: list[bytes] = []

    async def receive() -> dict[str, Any]:
        nonlocal sent_body
        if not sent_body:
            sent_body = True
            return {"type": "http.request", "body": body_bytes, "more_body": False}
        return {"type": "http.disconnect"}

    async def send(message: dict[str, Any]) -> None:
        nonlocal status_code
        if message["type"] == "http.response.start":
            status_code = int(message["status"])
            for k, v in message.get("headers", []):
                resp_headers[k.decode("latin-1").lower()] = v.decode("latin-1")
        elif message["type"] == "http.response.body":
            chunks.append(message.get("body", b""))

    asyncio.run(app(scope, receive, send))
    return status_code, resp_headers, b"".join(chunks)


def parse_prometheus_text(text: str) -> dict[str, Any]:
    """Parse Prometheus exposition format into series counts, metric names, and label sets."""
    series_count = 0
    metrics: dict[str, list[tuple[dict[str, str], float]]] = {}
    all_label_names: set[str] = set()

    for raw_line in text.splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        match = _PROM_LINE_RE.match(line)
        if not match:
            continue
        metric_name, labels_str, val_str = match.groups()
        labels: dict[str, str] = {}
        if labels_str:
            for lk, lv in _PROM_LABEL_RE.findall(labels_str):
                labels[lk] = lv
                all_label_names.add(lk)
        try:
            val = float(val_str)
        except ValueError:
            val = 0.0
        metrics.setdefault(metric_name, []).append((labels, val))
        series_count += 1

    return {
        "series_count": series_count,
        "metrics": metrics,
        "label_names": all_label_names,
    }


def find_raw_pii_leaks(text: str) -> list[str]:
    """Return any raw emails, IPv4, or IPv6 addresses found in arbitrary text."""
    leaks: list[str] = []
    leaks.extend(_EMAIL_RE.findall(text))
    leaks.extend(_IPV4_RE.findall(text))
    for cand in _IPV6_RE.findall(text):
        try:
            ipaddress.IPv6Address(cand)
            leaks.append(cand)
        except ValueError:
            continue
    return leaks


def load_seeded_requests(
    db: DatabaseClient, limit: int | None = None
) -> list[LoginEvaluateRequest]:
    """Fetch canonical LoginEvaluateRequest records from PostgreSQL login_events."""
    sql = (
        "SELECT event_id, user_id, email, ip_address, asn, country, "
        "device_id, user_agent, password_ok, occurred_at "
        "FROM login_events ORDER BY event_id"
    )
    if limit is not None:
        sql += f" LIMIT {int(limit)}"
    with db.cursor(commit=False) as cur:
        cur.execute(sql)
        rows = cur.fetchall()
    return [
        LoginEvaluateRequest(
            event_id=str(r[0]),
            user_id=str(r[1]),
            email=str(r[2]),
            ip_address=str(r[3]),
            asn=int(r[4]),
            country=str(r[5]).strip(),
            device_id=str(r[6]),
            user_agent=str(r[7]),
            password_ok=bool(r[8]),
            occurred_at=r[9],
        )
        for r in rows
    ]
