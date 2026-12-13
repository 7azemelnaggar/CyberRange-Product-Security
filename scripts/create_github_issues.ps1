# Creates one GitHub Issue per finding in the CyberRange repo, links it to the fix branch,
# and closes it as fixed. Requires the GitHub CLI: winget install GitHub.cli ; gh auth login
# Usage:  powershell -ExecutionPolicy Bypass -File scripts/create_github_issues.ps1
param([string]$Repo = "7azemelnaggar/CyberRange-Product-Security")
$ErrorActionPreference = "Stop"
foreach ($l in @("security","severity:critical","severity:high","severity:medium","severity:low")) {
  gh label create $l --repo $Repo --force --color "B60205" | Out-Null
}
$findings = @(
  @{ Id="CR-001"; Title="Privilege escalation through profile update"; Sev="critical"; Branch="fix/CR-001-privilege-escalation" },
  @{ Id="CR-002"; Title="SQL injection in challenge search"; Sev="high"; Branch="fix/ci-missing-requirements" },
  @{ Id="CR-003"; Title="Reflected XSS in search"; Sev="medium"; Branch="test/fix-security-regression-tests" },
  @{ Id="CR-004"; Title="Broken object-level authorization on teams (IDOR)"; Sev="high"; Branch="fix/CR-004-team-access-control" },
  @{ Id="CR-005"; Title="Path traversal in challenge file download"; Sev="high"; Branch="test/fix-security-regression-tests" },
  @{ Id="CR-006"; Title="Unrestricted and unauthorised challenge file upload"; Sev="high"; Branch="test/fix-security-regression-tests" },
  @{ Id="CR-007"; Title="Duplicate / race-condition score submission"; Sev="high"; Branch="test/fix-security-regression-tests" },
  @{ Id="CR-008"; Title="Flag hash and hidden challenge data exposed via API"; Sev="medium"; Branch="test/fix-security-regression-tests" },
  @{ Id="CR-009"; Title="Stored XSS in challenges and announcements"; Sev="high"; Branch="test/fix-security-regression-tests" },
  @{ Id="CR-010"; Title="Hardcoded Flask SECRET_KEY"; Sev="critical"; Branch="test/fix-security-regression-tests" },
  @{ Id="CR-011"; Title="SQL injection in login allows authentication bypass"; Sev="critical"; Branch="fix/ci-missing-requirements" },
  @{ Id="CR-012"; Title="Server-side template injection (SSTI)"; Sev="critical"; Branch="test/fix-security-regression-tests" },
  @{ Id="CR-013"; Title="Unpublished challenges visible and solvable by players"; Sev="high"; Branch="test/fix-security-regression-tests" },
  @{ Id="CR-014"; Title="Correct flags stored in plaintext and exposed via activity API"; Sev="high"; Branch="test/fix-security-regression-tests" },
  @{ Id="CR-015"; Title="Cross-site request forgery on state-changing routes"; Sev="medium"; Branch="test/fix-security-regression-tests" },
  @{ Id="CR-016"; Title="Debug mode, credential disclosure, missing security headers"; Sev="high"; Branch="test/fix-security-regression-tests" },
  @{ Id="CR-017"; Title="No brute-force protection on login"; Sev="medium"; Branch="test/fix-security-regression-tests" },
  @{ Id="CR-018"; Title="Session fixation / stale role in session"; Sev="medium"; Branch="test/fix-security-regression-tests" },
  @{ Id="CR-019"; Title="Known-vulnerable Flask / Werkzeug / pytest versions"; Sev="medium"; Branch="fix/CR-019-vulnerable-dependencies" },
  @{ Id="CR-020"; Title="Team invite codes can be brute-forced"; Sev="medium"; Branch="fix/CR-020-invite-code-bruteforce" },
  @{ Id="CR-021"; Title="Missing validation on challenge creation"; Sev="low"; Branch="fix/CR-021-challenge-input-validation" }
)
foreach ($f in $findings) {
  $body = @"
**Finding:** $($f.Id) - $($f.Title)
**Severity:** $($f.Sev)

Full write-up (route, attacker, preconditions, reproduction, expected vs actual, impact, STRIDE,
severity rationale, remediation, evidence, regression test): AGENT_CHALLENGE.md

Fix branch: ``$($f.Branch)``
"@
  $url = gh issue create --repo $Repo --title "[$($f.Id)] $($f.Title)" --body $body --label "security" --label "severity:$($f.Sev)"
  Write-Host "created $url"
  gh issue close $url --repo $Repo --reason completed --comment "Fixed on branch ``$($f.Branch)`` and merged into main. Regression test listed in evidence/README.md."
}

# Residual risks from the threat model stay OPEN as tracked work.
gh issue create --repo $Repo --label "security" --title "[M-08] No global rate limiting on HTTP entry points" --body "Accepted for local deployment. Production: add reverse-proxy rate limiting. See docs/threat-model/THREAT_MODEL.md section 6."
gh issue create --repo $Repo --label "security" --title "[M-09] No security audit log (logins, role changes, challenge edits)" --body "Repudiation gap. See docs/threat-model/THREAT_MODEL.md section 6."
