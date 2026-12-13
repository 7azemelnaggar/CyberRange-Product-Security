# CyberRange - Product Security Review

Secure Software Development final project. The team acts as the product security team for
**CyberRange**, a Flask CTF platform: players register, join teams, solve challenges, submit
flags and view leaderboards; authors publish challenges and files; admins manage the competition.

The starter app was deliberately vulnerable. This repository contains the reviewed, fixed
application plus the full security assessment.

[![CyberRange checks](https://github.com/7azemelnaggar/CyberRange-Product-Security/actions/workflows/tests.yml/badge.svg)](https://github.com/7azemelnaggar/CyberRange-Product-Security/actions/workflows/tests.yml)
[![CyberRange Security CI](https://github.com/7azemelnaggar/CyberRange-Product-Security/actions/workflows/security-ci.yml/badge.svg)](https://github.com/7azemelnaggar/CyberRange-Product-Security/actions/workflows/security-ci.yml)

## Deliverables

| Requirement | Where |
|---|---|
| Threat model + Level 1 DFD (assets, entry points, processes, stores, flows, trust boundaries) | [docs/threat-model/THREAT_MODEL.md](docs/threat-model/THREAT_MODEL.md) |
| Microsoft Threat Modeling Tool model, generated threats reviewed / rejected with justification, missing threats | [docs/threat-model/CyberRange.tm7](docs/threat-model/CyberRange.tm7), [TMT_TRIAGE.md](docs/threat-model/TMT_TRIAGE.md), [missing threats](docs/threat-model/THREAT_MODEL.md#6-missing-threats-not-generated-by-the-tool) |
| Manual code review - 21 findings (>= 8, >= 4 beyond class) | [AGENT_CHALLENGE.md](AGENT_CHALLENGE.md) |
| Prioritisation, attacker role, preconditions, impact, affected assets | [AGENT_CHALLENGE.md section 1](AGENT_CHALLENGE.md#1-prioritised-summary) and each finding |
| Validation with reproducible evidence (all 21) | [evidence/](evidence/README.md) - before: 33 failing tests on the pre-fix app, after: all pass |
| Fixes with separate branches, GitHub Issues, pull requests and meaningful commits | [docs/GIT_WORKFLOW.md](docs/GIT_WORKFLOW.md), Issues tab (CR-001 to CR-021), `git log --graph` |
| Regression tests | [tests/](tests/) (one file per finding) |
| GitHub Actions on push and pull request | [.github/workflows/](.github/workflows/) |
| Team responsibilities | [docs/TEAM.md](docs/TEAM.md) |
| Secure Code Review Agent challenge | [AGENT_CHALLENGE.md](AGENT_CHALLENGE.md) |

## Run locally

Requires Python 3.10+. **Local use only.**

```powershell
python -m venv .venv
.venv\Scripts\activate
pip install -r requirements.txt
$env:SECRET_KEY = python -c "import secrets; print(secrets.token_hex(32))"
python app.py
```

Open http://127.0.0.1:5000. The SQLite database is created automatically in `instance/`.
Set `SHOW_DEMO_CREDENTIALS=1` to show the demo logins on the sign-in page.

| Username | Password | Role |
|---|---|---|
| admin | AdminPass!2026 | admin |
| maya | MayaPass!2026 | player (team 1) |
| omar | OmarPass!2026 | player (team 2) |
| sara | SaraPass!2026 | author |

These demo accounts must be removed or rotated before any non-local deployment.

## Tests

```powershell
python -m pytest -v
```

## Repository layout

```
app.py                      fixed application
tests/                      regression tests (one per finding)
evidence/                   pre-fix baseline app + before/after test runs
AGENT_CHALLENGE.md          findings report (CR-001 .. CR-021)
docs/threat-model/          DFD, TMT model (.tm7) and triage
docs/GIT_WORKFLOW.md        issue -> branch -> PR process, branch map
scripts/                    TMT triage script, GitHub issue creation script
.github/workflows/          CI: tests, Bandit, Semgrep, pip-audit
```

## Safety

Use only localhost or an isolated teaching VM. `evidence/baseline/app.py` is intentionally
vulnerable - never expose it to a network.
