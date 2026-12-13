# Remediation workflow (Git / GitHub)

Fixes follow this flow:

1. **Issue** - one GitHub Issue per finding (`[CR-0xx] title`, labels `security` + `severity:*`),
   body links to its section in [AGENT_CHALLENGE.md](../AGENT_CHALLENGE.md).
2. **Branch** - `fix/CR-0xx-short-name` (or `test/...` for test-only work) cut from `main`.
3. **Failing test first** - a `test(CR-0xx): ...` commit that reproduces the bug and fails.
4. **Fix** - a `fix(CR-0xx): ...` commit that makes it pass, with the reasoning in the message body.
5. **Merge** - into `main` with a merge commit (`--no-ff`) so the branch stays visible in history,
   after CI (`tests.yml`, `security-ci.yml`) is green.

**How this was applied.** CR-001, CR-002/CR-011 and CR-004 went through pull requests
#1-#3 in the team's original repository (`Alysalem25/CyberRange`). The later branches
(CR-019 to CR-021, the extra regression tests, evidence and documentation) were merged
directly with `--no-ff` merge commits rather than through pull requests, and no formal PR
review comments were recorded. Each finding is tracked as a GitHub Issue in this repository.

## Branch -> finding map

| Branch | Findings | Commits |
|---|---|---|
| `fix/CR-001-privilege-escalation` (PR #1) | CR-001 | `test: add regression test for CR-001` -> `fix: prevent users from changing their own role` |
| `fix/ci-missing-requirements` (PR #2) | CR-002, CR-011, CI deps | `test: add SQL injection regression tests` -> `fix: parameterize login and search SQL queries` |
| `fix/CR-004-team-access-control` | CR-004 | `test: add team access control regression tests` -> `fix: enforce team membership authorization` |
| `test/fix-security-regression-tests` (PR #3) | CR-003, CR-005-CR-010, CR-012-CR-018 code fixes + tests | merged into `main` |
| `chore/repo-cleanup` | - | repository layout, stray 2 MB upload removed |
| `fix/CR-019-vulnerable-dependencies` | CR-019 | dependency bump, pip-audit gate, Dependabot |
| `fix/CR-020-invite-code-bruteforce` | CR-020 | failing test -> throttle fix |
| `fix/CR-021-challenge-input-validation` | CR-021 | failing test -> validation fix |
| `test/regression-CR-010-to-CR-018` | CR-010, CR-012-CR-018 | one `test(CR-0xx)` commit per finding |
| `test/baseline-evidence` | all | before/after evidence, stronger login SQLi test |
| `docs/threat-model-triage` | - | DFD, TMT triage of 98 threats |
| `docs/findings-report` | all | this report |

**Known process gap.** Most of the CR-003 to CR-018 code fixes landed in one large commit
(`203b944 "DFD"`) on PR #3 instead of one branch per finding. Rather than rewriting shared
history, the team added one `test(CR-0xx)` commit per finding afterwards
(`test/regression-CR-010-to-CR-018`) so every fix still has its own traceable regression test.

## Creating the Issues

Issues need a GitHub login, so they are created by a team member with the GitHub CLI:

```powershell
winget install GitHub.cli
gh auth login
powershell -ExecutionPolicy Bypass -File scripts/create_github_issues.ps1
```

The script creates `[CR-001]` to `[CR-021]` (closed as completed, each pointing at its branch) and
leaves the two residual risks M-08 and M-09 open.

## CI

| Workflow | Trigger | Jobs |
|---|---|---|
| `.github/workflows/tests.yml` | every push and pull request | pytest (all regression tests), JUnit report artifact |
| `.github/workflows/security-ci.yml` | every push and pull request | Bandit (SAST), Semgrep (SAST), pip-audit `--strict` (SCA) |
| `.github/dependabot.yml` | weekly | pip and GitHub Actions updates |
