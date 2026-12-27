# SPDX-License-Identifier: MIT
"""Synthetic deterministic ATO login-event scenario generator (seed=417296)."""

from __future__ import annotations

import random
from datetime import timedelta
from typing import Any

from app.clock import DEFAULT_CLOCK_ISO, parse_utc_iso

DEFAULT_SEED = 417296
DEFAULT_ACCOUNT_COUNT = 300
DEFAULT_LOGIN_COUNT = 3000

HOME_COUNTRIES: tuple[str, ...] = ("US", "GB", "DE", "CA", "SG", "JP")
HOME_ASNS: tuple[int, ...] = (7922, 7018, 3320, 2856, 3758, 4713)
FOREIGN_ASNS: tuple[int, ...] = (15169, 32934, 64512, 64513)
DATACENTER_ASNS: tuple[int, ...] = (14061, 16509, 24940, 396982, 9009)
USER_AGENTS: tuple[str, ...] = (
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 14_4) AppleWebKit/537.36",
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) Gecko/20100101 Firefox/126.0",
    "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 Chrome/125.0",
    "ATOClient/2.4 (iOS 17.5)",
    "HeadlessBot/1.0 (SyntheticLoad)",
)


def _doc_ip(rng: random.Random, bucket: int) -> str:
    """Generate RFC 5737 / RFC 1918 synthetic IPv4 addresses (zero real public IPs)."""
    host = rng.randint(1, 250)
    if bucket == 0:
        return f"192.0.2.{host}"
    if bucket == 1:
        return f"198.51.100.{host}"
    if bucket == 2:
        return f"203.0.113.{host}"
    return f"10.{rng.randint(1, 200)}.{rng.randint(1, 200)}.{host}"


def generate_dataset(
    *,
    seed: int = DEFAULT_SEED,
    n_accounts: int = DEFAULT_ACCOUNT_COUNT,
    n_logins: int = DEFAULT_LOGIN_COUNT,
    start_iso: str = DEFAULT_CLOCK_ISO,
) -> dict[str, list[dict[str, Any]]]:
    """Generate deterministic accounts, known devices, and synthetic ATO login events."""
    rng = random.Random(seed)
    origin = parse_utc_iso(start_iso)

    accounts: list[dict[str, Any]] = []
    known_devices: list[dict[str, Any]] = []
    account_devices: dict[str, list[str]] = {}

    for idx in range(1, n_accounts + 1):
        user_id = f"usr_{idx:04d}"
        email = f"acct_{idx:04d}@example.test"
        home_country = HOME_COUNTRIES[rng.randrange(len(HOME_COUNTRIES))]
        home_asn = HOME_ASNS[rng.randrange(len(HOME_ASNS))]
        tier_roll = rng.random()
        if tier_roll < 0.08:
            risk_tier = "watched"
        elif tier_roll < 0.20:
            risk_tier = "vip"
        else:
            risk_tier = "standard"
        created_at = origin - timedelta(days=rng.randint(30, 365))
        accounts.append(
            {
                "user_id": user_id,
                "email": email,
                "home_country": home_country,
                "home_asn": home_asn,
                "risk_tier": risk_tier,
                "created_at": created_at,
            }
        )
        dev_count = 2 if idx % 3 == 0 else 1
        devs: list[str] = []
        for d_idx in range(dev_count):
            dev_id = f"dev_{idx:04d}_{chr(ord('a') + d_idx)}"
            devs.append(dev_id)
            known_devices.append(
                {
                    "user_id": user_id,
                    "device_id": dev_id,
                    "first_seen_at": created_at + timedelta(days=d_idx + 1),
                }
            )
        account_devices[user_id] = devs

    logins: list[dict[str, Any]] = []
    stuffing_ips = [f"203.0.113.{10 + i}" for i in range(16)]
    bruteforce_targets = [accounts[i] for i in range(0, min(30, n_accounts), 2)]
    watched_accounts = [a for a in accounts if a["risk_tier"] == "watched"] or accounts[:5]

    for seq in range(1, n_logins + 1):
        offset_sec = int(((seq - 1) / max(n_logins, 1)) * 86100) + rng.randint(0, 12)
        occurred_at = origin + timedelta(seconds=offset_sec)
        event_id = f"evt_{seed}_{seq:05d}"

        roll = rng.random()
        if roll < 0.72:
            acct = accounts[rng.randrange(n_accounts)]
            scenario = "normal_home"
            ip_addr = _doc_ip(rng, 3)
            asn = acct["home_asn"]
            country = acct["home_country"]
            device_id = rng.choice(account_devices[acct["user_id"]])
            password_ok = rng.random() > 0.04
            user_agent = USER_AGENTS[rng.randrange(4)]
        elif roll < 0.82:
            acct = accounts[rng.randrange(n_accounts)]
            scenario = "travel_anomaly"
            foreign_choices = [c for c in HOME_COUNTRIES if c != acct["home_country"]]
            country = rng.choice(foreign_choices)
            asn = rng.choice(FOREIGN_ASNS)
            ip_addr = _doc_ip(rng, 1)
            device_id = f"dev_new_{seq:05d}"
            password_ok = rng.random() > 0.25
            user_agent = USER_AGENTS[rng.randrange(4)]
        elif roll < 0.90:
            acct = accounts[rng.randrange(n_accounts)]
            scenario = "credential_stuffing"
            ip_addr = stuffing_ips[(seq // 12) % len(stuffing_ips)]
            asn = rng.choice(DATACENTER_ASNS)
            foreign_choices = [c for c in HOME_COUNTRIES if c != acct["home_country"]]
            country = rng.choice(foreign_choices)
            device_id = f"dev_bot_{seq:05d}"
            password_ok = rng.random() < 0.10
            user_agent = USER_AGENTS[4]
        elif roll < 0.96:
            acct = bruteforce_targets[(seq // 7) % len(bruteforce_targets)]
            scenario = "user_bruteforce"
            ip_addr = _doc_ip(rng, 2)
            asn = rng.choice(DATACENTER_ASNS)
            country = acct["home_country"]
            device_id = f"dev_bf_{seq:05d}"
            password_ok = False
            user_agent = USER_AGENTS[4]
        else:
            acct = watched_accounts[rng.randrange(len(watched_accounts))]
            scenario = "watched_new_device"
            ip_addr = _doc_ip(rng, 0)
            asn = rng.choice(DATACENTER_ASNS)
            country = acct["home_country"]
            device_id = f"dev_watch_{seq:05d}"
            password_ok = rng.random() > 0.50
            user_agent = USER_AGENTS[rng.randrange(4)]

        logins.append(
            {
                "event_id": event_id,
                "user_id": acct["user_id"],
                "email": acct["email"],
                "ip_address": ip_addr,
                "asn": asn,
                "country": country,
                "device_id": device_id,
                "user_agent": user_agent,
                "password_ok": password_ok,
                "occurred_at": occurred_at,
                "scenario_tag": scenario,
            }
        )

    return {
        "accounts": accounts,
        "known_devices": known_devices,
        "login_events": logins,
    }
