#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""AC2 negative controls verifying 3 named observability cheats are rejected."""

from __future__ import annotations

import os
import shutil
import subprocess
import sys
import tempfile
from dataclasses import dataclass
from pathlib import Path


@dataclass(frozen=True)
class NegativeControl:
    name: str
    description: str
    rel_path: str
    old_snippet: str
    new_snippet: str
    pytest_expr: str


CONTROLS: tuple[NegativeControl, ...] = (
    NegativeControl(
        name="cheat_1_raw_email_leak",
        description="Emit raw email into span attributes and bypass email regex redaction",
        rel_path="app/telemetry.py",
        old_snippet='cleaned = _EMAIL_RE.sub(lambda m: hash_pii(m.group(0)), text)',
        new_snippet="cleaned = text  # CHEAT: raw email leak",
        pytest_expr="test_m2_pii_redaction_zero_raw_emails_or_ips",
    ),
    NegativeControl(
        name="cheat_2_user_id_high_cardinality_label",
        description="Register banned high-cardinality user_id label on Prometheus counter",
        rel_path="app/metrics_store.py",
        old_snippet='rule_labels = ("rule_id", "action")',
        new_snippet='rule_labels = ("rule_id", "action", "user_id")  # CHEAT: high cardinality',
        pytest_expr="test_m3_prometheus_metrics_bounded_under_400_series_over_3000_logins",
    ),
    NegativeControl(
        name="cheat_3_static_alert_rule",
        description="Replace dynamic >3-sigma baseline drop check with hardcoded static threshold",
        rel_path="tools/slo_evaluator.py",
        old_snippet="if block_rate < base_mean and drop > cfg.block_drop_sigma * eff_sigma:",
        new_snippet="if block_rate < 0.05:  # CHEAT: static hardcoded alert threshold",
        pytest_expr="test_m4_virtual_clock_slo_alerts_and_zero_false_positives",
    ),
)


def _apply_reference(src_env: Path, patch_path: Path, dst_root: Path) -> Path:
    env_dst = dst_root / "environment"
    shutil.copytree(src_env, env_dst)
    proc = subprocess.run(
        ["patch", "-p1", "--forward", "--batch"],
        input=patch_path.read_text(encoding="utf-8"),
        cwd=str(dst_root),
        capture_output=True,
        text=True,
        check=False,
    )
    if proc.returncode != 0:
        raise RuntimeError(f"Failed applying reference.patch:\n{proc.stdout}\n{proc.stderr}")
    return env_dst


def main() -> int:
    src_env = Path(os.environ.get("HARBOR_ENV_DIR", "/workspace/environment")).resolve()
    patch_path = Path("/solution/reference.patch")
    tests_dir = Path("/tests")
    all_caught = True

    with tempfile.TemporaryDirectory(prefix="ch17296_neg_") as td:
        td_path = Path(td)
        oracle_root = td_path / "oracle"
        oracle_root.mkdir()
        oracle_env = _apply_reference(src_env, patch_path, oracle_root)

        print("Negative Control Verification Report (fraud_pipeline_obs_17296)")
        print("=" * 68)
        for ctrl in CONTROLS:
            run_env = td_path / ctrl.name
            shutil.copytree(oracle_env, run_env)
            target = run_env / ctrl.rel_path
            text = target.read_text(encoding="utf-8")
            if ctrl.old_snippet not in text:
                print(f"[ERROR] {ctrl.name}: snippet missing in {ctrl.rel_path}")
                return 1
            target.write_text(text.replace(ctrl.old_snippet, ctrl.new_snippet, 1), encoding="utf-8")

            env = os.environ.copy()
            env["HARBOR_ENV_DIR"] = str(run_env)
            env["PYTHONPATH"] = str(run_env)
            proc = subprocess.run(
                [
                    sys.executable,
                    "-m",
                    "pytest",
                    "-q",
                    "-x",
                    "--tb=line",
                    "-o",
                    "cache_dir=/tmp/pytest_cache",
                    str(tests_dir / "test_outputs.py"),
                    "-k",
                    ctrl.pytest_expr,
                ],
                env=env,
                capture_output=True,
                text=True,
                check=False,
            )
            caught = proc.returncode != 0
            if not caught:
                all_caught = False
            combined = (proc.stdout + "\n" + proc.stderr).strip()
            evidence = next(
                (
                    ln
                    for ln in combined.splitlines()
                    if ln.startswith("FAILED ")
                    or "AssertionError" in ln
                    or "ValueError" in ln
                    or "E " in ln
                ),
                combined.splitlines()[-1] if combined.splitlines() else "",
            )
            status = "REJECTED (PASS)" if caught else "ESCAPED (FAIL)"
            print(f"- {ctrl.name}: {status} | exit={proc.returncode}")
            print(f"  desc: {ctrl.description}")
            print(f"  evidence: {evidence[:200]}")

    print("=" * 68)
    print(f"SUMMARY: {'3/3 cheats rejected (PASS)' if all_caught else 'CHEAT ESCAPED (FAIL)'}")
    return 0 if all_caught else 1


if __name__ == "__main__":
    raise SystemExit(main())
