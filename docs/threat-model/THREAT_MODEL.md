# CyberRange - Threat Model

**Scope:** the CyberRange Flask application (`app.py`), its SQLite database and its upload
directory, running on one host. The model was built in Microsoft Threat Modeling Tool
([`CyberRange.tm7`](CyberRange.tm7)); this page is the written companion. The triage of
every tool-generated threat is in [TMT_TRIAGE.md](TMT_TRIAGE.md).

## 1. System overview

Players register, join teams, open challenges, submit flags and view leaderboards.
Challenge authors publish challenges, upload challenge files and post announcements.
Administrators manage the competition. All users talk to one Flask process over HTTP;
the process reads and writes a local SQLite file and a local upload folder.

## 2. Level 1 Data Flow Diagram

```mermaid
flowchart LR
  %% External entities
  E1["E1 Player"]:::ext
  E2["E2 Challenge Author"]:::ext
  E3["E3 Administrator"]:::ext

  subgraph TB0["TB0 - Internet / browser (untrusted)"]
    E1
    E2
    E3
  end

  subgraph TB1["TB1 - CyberRange application server (trusted)"]
    P1(("P1 Account mgmt<br/>& authentication"))
    P2(("P2 Competition &<br/>challenge browsing"))
    P3(("P3 Team<br/>management"))
    P4(("P4 Flag validation<br/>& scoring"))
    P5(("P5 Challenge &<br/>announcement mgmt"))
    P6(("P6 Challenge<br/>file download"))
    P7(("P7 Leaderboard"))

    subgraph TB2["TB2 - Data tier (SQLite file + upload dir)"]
      D1[("D1 Users")]
      D2[("D2 Teams & Members")]
      D3[("D3 Competitions & Challenges")]
      D4[("D4 Submissions")]
      D5[("D5 Solves & Scores")]
      D6[("D6 Announcements")]
      D7[("D7 Uploaded files")]
    end
  end

  E1 -->|"register / login / profile"| P1
  E2 -->|"login"| P1
  E3 -->|"login"| P1
  P1 -->|"session cookie, account data"| E1
  P1 <-->|"user, password hash, role"| D1

  E1 -->|"browse / search / API"| P2
  P2 -->|"challenges, announcements"| E1
  P2 <-->|"published challenges"| D3
  P2 <-->|"announcements"| D6

  E1 -->|"join team (invite code), view team"| P3
  P3 -->|"team members, activity"| E1
  P3 <-->|"membership"| D2
  P3 <-->|"member accounts"| D1
  P3 <-->|"team submissions"| D4

  E1 -->|"flag submission"| P4
  P4 -->|"correct / incorrect"| E1
  P4 <-->|"flag hash, points"| D3
  P4 <-->|"membership check"| D2
  P4 -->|"submission record"| D4
  P4 <-->|"solve insert / existing solve"| D5

  E2 -->|"challenge, file, announcement"| P5
  E3 -->|"management requests"| P5
  P5 -->|"operation result"| E2
  P5 -->|"challenge create"| D3
  P5 -->|"announcement insert"| D6
  P5 -->|"file write"| D7

  E1 -->|"file download request"| P6
  P6 -->|"file content"| E1
  P6 <-->|"registered file / visibility"| D3
  P6 <-->|"file bytes"| D7

  E1 -->|"leaderboard request"| P7
  P7 -->|"team scores"| E1
  P7 <-->|"awarded points"| D5
  P7 <-->|"competition challenge ids"| D3

  classDef ext fill:#fde9c9,stroke:#b07a1e,color:#000
```

**Trust boundaries**

| ID | Boundary | Why it matters |
|---|---|---|
| TB0 -> TB1 | Browser / Internet -> Flask app | Every request, cookie, form field, URL parameter and uploaded file is attacker-controlled. All validation, authentication and authorization must happen on the server side of this line. |
| TB1 -> TB2 | Application logic -> SQLite / filesystem | Data crossing here must be parameterized (SQL) or canonicalised (paths). Data read back is still untrusted when rendered (stored XSS / SSTI). |
| Role boundary inside TB1 | player < author < admin | Not a network boundary but a privilege boundary: P5 must only be reachable by author/admin. |

## 3. Assets

| Asset | Where | Why an attacker wants it |
|---|---|---|
| Challenge flags (hashes) and unpublished challenges | D3 | Score without solving; leak future challenges. |
| Scores / solves | D5 | Win the competition (integrity of results). |
| User accounts, password hashes, roles | D1 | Account takeover, privilege escalation to author/admin. |
| Session cookie + `SECRET_KEY` | Browser, app config | Forging the key = forging any session (impersonation of admin). |
| Team membership & invite codes | D2 | Join a rival team, read its activity. |
| Team submission history | D4 | Learn rivals' attempts and (if stored) correct flags. |
| Uploaded challenge files | D7 | Integrity (malware/HTML served to players), confidentiality of unpublished files. |
| Server host / filesystem | TB1 | RCE via SSTI or file upload; read arbitrary files via path traversal. |
| Availability of the competition | whole system | Denial of service during a timed event. |

## 4. Entry points

| Entry point | Route(s) | Auth level | Processes |
|---|---|---|---|
| Registration / login / logout | `POST /register`, `POST /login`, `POST /logout` | anonymous | P1 |
| Profile | `GET/POST /profile`, `GET /api/me` | player | P1 |
| Dashboard / competition / challenge / search | `GET /dashboard`, `/competition/<id>`, `/challenge/<id>`, `/search?q=` | player | P2 |
| Challenge JSON API | `GET /api/challenge/<id>` | player | P2 |
| Teams | `POST /team/join`, `GET /team/<id>`, `GET /api/team/<id>/activity` | player (member) | P3 |
| Flag submission | `POST /submit/<id>` | player | P4 |
| Challenge management | `GET /manage`, `GET/POST /manage/new`, `POST /manage/announcement` | author / admin | P5 |
| File download | `GET /challenge-file/<path>` | player | P6 |
| Leaderboard | `GET /leaderboard/<id>` | player | P7 |
| Session cookie | every request | - | all |

## 5. STRIDE per element (summary)

| Element | S | T | R | I | D | E | Key findings |
|---|---|---|---|---|---|---|---|
| P1 Auth | session forgery, fixation | login SQLi | no auth audit log | user enumeration | password guessing | role edit | CR-001, CR-010, CR-011, CR-015, CR-017, CR-018 |
| P2 Browse | - | SQLi / SSTI in search | - | unpublished challenges, flag hash in API | - | SSTI -> RCE | CR-002, CR-003, CR-008, CR-012, CR-013 |
| P3 Teams | invite guessing | - | - | other team's members/activity | - | join any team | CR-004, CR-014, CR-020 |
| P4 Scoring | - | duplicate / race scoring | no submission audit | correct flags stored | flag guessing | - | CR-007, CR-014 |
| P5 Management | CSRF as author | stored XSS, bad points | who changed a challenge | - | large uploads | missing role check on `/manage/new` | CR-006, CR-009, CR-021 |
| P6 Download | - | - | - | path traversal | - | - | CR-005 |
| D1-D7 | - | via SQLi | - | via IDOR / API | - | - | see above |
| Platform | - | vulnerable libs | - | debug mode, demo creds | - | debugger console | CR-016, CR-019 |

## 6. Missing threats (not generated by the tool)

The SDL template only generated Spoofing, Elevation, Resource-consumption and Weak-access-control
threats because the model uses generic stencils. The following threats are **missing from the
tool output** and were added by the team:

| ID | STRIDE | Threat | Element | Status |
|---|---|---|---|---|
| M-01 | T / I | SQL injection in login and search | P1, P2 -> D1, D3 | Fixed (CR-002, CR-011) |
| M-02 | T / E | Server-side template injection leading to code execution | P2, LAYOUT rendering | Fixed (CR-012) |
| M-03 | T | Reflected and stored XSS | P2, P5 | Fixed (CR-003, CR-009) |
| M-04 | I | Path traversal on file download / upload filename | P6, P5 -> D7 | Fixed (CR-005, CR-006) |
| M-05 | T | Race condition / replay of a correct flag (double scoring) | P4 -> D5 | Fixed (CR-007) |
| M-06 | S / T | Cross-site request forgery on state-changing routes | all POST routes | Fixed (CR-015) |
| M-07 | E | Broken object-level authorization (IDOR) on teams / activity / unpublished challenges | P2, P3 | Fixed (CR-004, CR-013) |
| M-08 | D | No global / per-IP rate limiting on HTTP entry points | TB0 -> TB1 | **Open - accepted for local deployment**; put a reverse proxy with rate limiting in front for production. |
| M-09 | R | No security audit log (logins, role changes, flag submissions, challenge edits) | P1, P4, P5 | **Open** - submissions are recorded, but admin/author actions and authentication events are not. |
| M-10 | I | Secrets in configuration (hardcoded `SECRET_KEY`) | Platform | Fixed (CR-010) |
| M-11 | T / E | Vulnerable third-party components (Flask / Werkzeug) | Platform | Fixed (CR-019) + Dependabot |
| M-12 | S | Online brute force of passwords and invite codes | P1, P3 | Fixed (CR-017, CR-020) |
| M-13 | I | Session cookie sent without `Secure` over plain HTTP | Platform | Configurable (`SESSION_COOKIE_SECURE=1`) - must be enabled behind HTTPS. |
| M-14 | T | Business-logic abuse: negative / huge challenge points | P5 -> D3 | Fixed (CR-021) |

## 7. Residual risk

* **M-08 / M-09** stay open: the app is a single-process teaching deployment. Both are
  infrastructure concerns (reverse proxy rate limiting, central logging) and are documented
  as accepted risks rather than silently ignored.
* Throttling counters are in-memory and reset on restart; a multi-instance deployment would
  need a shared store (e.g. Redis).
* Demo accounts with known passwords are still seeded; they must be removed or rotated
  before any non-local deployment.
