# License and Provenance Statement

## Task Identification

| Field | Value |
| --- | --- |
| Task ID | `fraud_pipeline_obs_17296` |
| Track / Category | `B4-anti-fraud-observability-engineering` |
| Repository | `fraud_pipeline_obs_17296` |
| Delivery Date (UTC) | `2026-12-27` |
| Contributor | `RowanForge` |

## Originality and Provenance

All task specifications, starting workspace scaffolds, reference and alternative implementations, verifiers, mutation catalogs, milestone DAG definitions, synthetic ATO datasets (`seed=417296`), and audit scripts in this repository were authored clean-room by `RowanForge` specifically for this task delivery.

This delivery was not created by stripping implementations from an existing third-party repository or re-packaging confidential employer, client, or proprietary source code. All synthetic accounts (`@example.test` per RFC 2606), network addresses (`192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24` per RFC 5737, plus private `10.0.0.0/8`), device identifiers, and login streams are generated deterministically offline for reproducible verification.

## License Grant and AI Training / Evaluation Rights

All original materials in this repository are licensed under the MIT License (full text below).

In addition to the permissions in the MIT License, the contributor grants the commissioning party, the platform, and their designated licensees a perpetual, irrevocable, worldwide, non-exclusive, royalty-free, transferable, and sublicensable license to use, copy, store, distribute, publicly display, modify, adapt, translate, reformat, and create derivative works from all original materials in this repository for:

- Training, pre-training, post-training, fine-tuning, reinforcement learning, and distillation of artificial intelligence and machine learning models.
- Automated and human benchmark evaluation, scoring, calibration, and safety or anti-cheat auditing.
- Redaction, re-packaging, synthetic augmentation, and incorporation into internal or commercial benchmark datasets.

## Data Hygiene and Compliance Attestation

Before delivery, the repository was scanned with automated SPDX license policy (`--strict-unknown --fail-on-weak-copyleft`), secret regex, and PII checks. The contributor attests that this repository contains:

- No real production data, customer records, or internal corporate logs.
- No live credentials, API tokens, cloud access keys, GitHub personal access tokens, or private cryptographic keys.
- No real personal identifying information (no real emails, phone numbers, national IDs, or public user IPs).
- Zero copyleft and zero weak-copyleft dependencies (pure-Python `pg8000==1.31.2` under BSD-3-Clause is used in place of LGPL PostgreSQL bindings, and pure-stdlib ASGI testing replaces `httpx`/`certifi` MPL-2.0 so both direct and transitive dependencies remain strictly permissive).

## Third-Party Dependencies and Assets

All container images and Python packages used in this repository are permissive and documented below. See `audit/spdx_inventory.json` for the machine-readable inventory.

| Component | Version | Ecosystem | SPDX License | Source URL | Usage Scope |
| --- | --- | --- | --- | --- | --- |
| `python:3.12-slim` | `3.12` | Docker / Python | `PSF-2.0` | `https://hub.docker.com/_/python` | Runtime base image |
| `postgres:16-alpine` | `16` | Docker / Database | `PostgreSQL` | `https://hub.docker.com/_/postgres` | Offline relational store |
| `fastapi` | `0.115.6` | Python | `MIT` | `https://pypi.org/project/fastapi/0.115.6/` | Login-risk HTTP API |
| `uvicorn` | `0.32.1` | Python | `BSD-3-Clause` | `https://pypi.org/project/uvicorn/0.32.1/` | ASGI server |
| `pydantic` | `2.10.3` | Python | `MIT` | `https://pypi.org/project/pydantic/2.10.3/` | Request/response schemas |
| `pg8000` | `1.31.2` | Python | `BSD-3-Clause` | `https://pypi.org/project/pg8000/1.31.2/` | Pure-Python PostgreSQL 16 driver |
| `prometheus-client` | `0.21.1` | Python | `Apache-2.0` | `https://pypi.org/project/prometheus-client/0.21.1/` | Bounded `/metrics` exposition |
| `pyyaml` | `6.0.2` | Python | `MIT` | `https://pypi.org/project/PyYAML/6.0.2/` | Task metadata serialization |
| `pytest` | `8.3.4` | Python | `MIT` | `https://pypi.org/project/pytest/8.3.4/` | Verification test runner |
| `ruff` | `0.8.4` | Python | `MIT` | `https://pypi.org/project/ruff/0.8.4/` | Static lint gate |

## Verification Artifacts

- `audit/compliance_scan.txt`: automated strict zero-copyleft license policy, secret regex, and PII scan summary.
- `audit/spdx_inventory.json`: structured SPDX dependency inventory.
- `audit/SHA256SUMS`: deterministic SHA-256 integrity manifest covering repository files.
- `audit/mutation_report.json`: AST/domain mutation testing report across 24 mutants.
- `audit/milestones_report.json`: DAG topological sort, M1-M4 checkpoint replay, and `milestones/trace.jsonl` report.
- `audit/model_trial_log.jsonl` and `audit/anti_cheat_audit.md`: isolated model trial trace and anti-cheat audit record.

## MIT License

Copyright (c) 2026 RowanForge

Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all
copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
SOFTWARE.
