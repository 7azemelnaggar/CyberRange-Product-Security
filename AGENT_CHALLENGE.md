# CyberRange - Security Findings Report

Product security review of the CyberRange CTF platform (`app.py`).
Every finding below was found by **manual code review**, then **validated against the running
local application** and turned into an automated regression test. Scanner output (Bandit,
Semgrep, pip-audit in CI) was used only as a cross-check.

* Pre-fix code: [`evidence/baseline/app.py`](evidence/baseline/app.py) (commit `aba53d3`)
* Before/after test runs: [`evidence/before_pytest.txt`](evidence/before_pytest.txt) (33 failed) ->
  [`evidence/after_pytest.txt`](evidence/after_pytest.txt) (all passed)
* Threat model: [`docs/threat-model/THREAT_MODEL.md`](docs/threat-model/THREAT_MODEL.md)

Demo accounts used in the reproduction steps: `maya` / `omar` (players, teams 1 / 2),
`sara` (author), `admin`. Run the app locally only: `python app.py` -> http://127.0.0.1:5000.

## 1. Prioritised summary

Severity uses CVSS v3.1-style reasoning (attack vector network, the privileges needed, and the
impact on the competition's confidentiality / integrity / availability), then is ordered by
how directly the bug lets a player win or take over the platform.

| Priority | ID | Title | Severity | Attacker | STRIDE | Beyond class* |
|---|---|---|---|---|---|---|
| 1 | CR-012 | Server-side template injection (SSTI) -> code execution | **Critical** | Player | T, E, I | yes |
| 2 | CR-011 | SQL injection in login -> authentication bypass as admin | **Critical** | Anonymous | S, T, E | |
| 3 | CR-010 | Hardcoded Flask `SECRET_KEY` -> forged admin session | **Critical** | Anonymous | S, E | yes |
| 4 | CR-001 | Privilege escalation through profile update | **Critical** | Player | E | |
| 5 | CR-016 | Debug mode, credential disclosure, missing security headers | High | Anonymous | I, E | |
| 6 | CR-002 | SQL injection in challenge search | High | Player | T, I | |
| 7 | CR-005 | Path traversal in challenge file download | High | Player | I | |
| 8 | CR-006 | Unrestricted, unauthorised challenge file upload | High | Player | T, E | |
| 9 | CR-014 | Correct flags stored in plaintext and exposed via activity API | High | Player | I | |
| 10 | CR-004 | Broken object-level authorization on teams (IDOR) | High | Player | I, E | |
| 11 | CR-013 | Unpublished challenges visible / solvable by players | High | Player | I | |
| 12 | CR-007 | Duplicate / race-condition score submission | High | Player | T | yes |
| 13 | CR-009 | Stored cross-site scripting (challenges, announcements) | High | Author | T, E | |
| 14 | CR-015 | Cross-site request forgery on state-changing routes | Medium | External site | S, T | |
| 15 | CR-008 | Flag hash and hints of hidden challenges exposed via API | Medium | Player | I | |
| 16 | CR-003 | Reflected cross-site scripting in search | Medium | External / player | T | |
| 17 | CR-017 | No brute-force protection on login | Medium | Anonymous | S | |
| 18 | CR-020 | Team invite codes can be brute-forced | Medium | Player | S, E | yes |
| 19 | CR-018 | Session fixation / stale role in session | Medium | Anonymous | S | yes |
| 20 | CR-019 | Known-vulnerable Flask / Werkzeug / pytest versions | Medium | Varies | T, I, D | yes |
| 21 | CR-021 | Missing validation on challenge creation (points, flag, title) | Low | Author | T | yes |

\* *Beyond class* marks the findings the team considers not directly covered in lectures
(SSTI, secret management, race conditions, session fixation, vulnerable components, invite-code
brute force, business-logic validation). **Team: confirm this column against your module syllabus.**

### Status

All 21 findings are fixed on `main` and covered by regression tests that run on every push and
pull request (GitHub Actions `tests.yml`), plus SAST/SCA in `security-ci.yml`.
Open residual risks (no global rate limiting, no audit log) are in the threat model, section 7.

---

## 2. Findings

Each finding: affected route/function, attacker and preconditions, affected assets, reproduction,
expected vs actual, impact, STRIDE, severity rationale, remediation, evidence, regression test.

### CR-012 - Server-side template injection (SSTI) -> code execution

| | |
|---|---|
| Route / function | `GET /search?q=` (`search()`), `GET /dashboard`, `/competition/<id>`, `/team/<id>`, `/leaderboard`, `/manage` - all via `page()` |
| Attacker / preconditions | Any logged-in player (search). Author for stored variants (announcement / challenge text). |
| Affected assets | Server host, `SECRET_KEY`, database, every flag |
| STRIDE | Tampering, Information disclosure, Elevation of privilege |

**Root cause.** `page(body)` called `render_template_string(body)`, and route handlers built
`body` by concatenating user data into the template *source* (e.g. `"...value='" + q + "'..."`).
Jinja2 therefore compiled attacker text as template code.

**Reproduction (baseline).**
1. Log in as `maya`.
2. Open `/search?q={{ 7*191 }}`.
3. The page shows `1337` - the expression was executed.
4. `/search?q={{ config.SECRET_KEY }}` prints the session signing key; Jinja2 sandbox escapes from
   here lead to OS command execution.

**Expected:** the query is shown literally. **Actual:** it is evaluated on the server.

**Impact.** Full server compromise from a normal player account: read the key and forge an admin
session (CR-010), read the database, execute commands.

**Severity rationale - Critical.** Network-reachable, low privilege (any registered player,
and registration is open), no user interaction, total impact on C/I/A.

**Remediation (done).** Templates are now static strings; all user data is passed as template
*variables* (`page(template, **ctx)`) so Jinja2 autoescaping applies and nothing user-supplied is
ever compiled. CSP `script-src 'none'` added as defence in depth.

**Evidence.** Before: `test_ssti.py` - 3 failures in `before_pytest.txt`. After: 3 pass.
**Regression test:** `tests/test_ssti.py`.

---

### CR-011 - SQL injection in login -> authentication bypass

| | |
|---|---|
| Route / function | `POST /login` (`login()`) |
| Attacker / preconditions | Anonymous; network access to the login page |
| Affected assets | Every account incl. admin, D1 Users |
| STRIDE | Spoofing, Tampering, Elevation of privilege |

**Root cause.** `"SELECT * FROM users WHERE username = '%s' OR email = '%s'" % (identity, identity)`.

**Reproduction (baseline).**
1. Generate a Werkzeug hash for a password you choose.
2. Submit the login form with identity
   `x' UNION SELECT 1,'admin','a@b','<that hash>','admin' -- ` and your chosen password.
3. The injected row is returned, its hash matches your password, and the session becomes
   `{'user_id': 1, 'role': 'admin'}` - logged in as the administrator without knowing the password.

**Expected:** "Invalid credentials". **Actual:** admin session (see `before_pytest.txt`:
`assert 'user_id' not in <SecureCookieSession {'role': 'admin', 'user_id': 1}>`).
The team's original manual test also showed a bare `'` breaking the query and
returning an error page.

**Impact.** Complete account takeover of any user, including admin, without credentials.

**Severity rationale - Critical.** Unauthenticated, network, low complexity, full compromise.

**Remediation (done).** Parameterized query `WHERE username = ? OR email = ?`; session cleared
and regenerated on login; generic error message.

**Regression test:** `tests/test_sql_injection.py::test_login_union_injection_cannot_forge_a_user`,
`::test_login_rejects_sql_injection_payloads` (now sends a valid CSRF token so the query is really
exercised - the original version passed vacuously with HTTP 400).

---

### CR-010 - Hardcoded default Flask `SECRET_KEY`

| | |
|---|---|
| Route / function | Application configuration (`app.config["SECRET_KEY"]`) |
| Attacker / preconditions | Anyone who has read the source (public repo) when `SECRET_KEY` env var is unset - which is the default `python app.py` |
| Affected assets | Session integrity for every user |
| STRIDE | Spoofing, Elevation of privilege |

**Reproduction (baseline).** The source contains
`os.environ.get("SECRET_KEY", "cyberrange-dev-secret-change-me")`. Using Flask's own
`SecureCookieSessionInterface` with that key, sign a cookie `{"user_id": 1}`, set it in the
browser, and open `/manage` - you are admin.

**Expected:** an unpredictable key from the environment. **Actual:** a public constant.

**Impact.** Impersonate any user without credentials.

**Severity rationale - Critical.** Unauthenticated, trivial once source is known (it is public),
full integrity loss.

**Remediation (done).** No constant fallback: `os.environ.get("SECRET_KEY") or secrets.token_hex(32)`
(random per process start; production must set the env var). The exposed key must be considered
burned. CI uses a repository secret.

**Regression test:** `tests/test_secret_key.py` - asserts the constant is gone and that two fresh
processes without `SECRET_KEY` get different >= 32-char keys.

---

### CR-001 - Privilege escalation through profile update

| | |
|---|---|
| Route / function | `POST /profile` (`profile()`) |
| Attacker / preconditions | Any logged-in player |
| Affected assets | Roles in D1, all admin functions |
| STRIDE | Elevation of privilege |

**Reproduction (original code).**
1. Log in as `maya` and open `/profile`; the form has a "Role preference" field.
2. Change it to `admin` (or send `role=admin` with any HTTP client) and save.
3. `/manage` now loads; the database shows `role = 'admin'`.

**Expected:** players cannot change their role. **Actual:** the server stored the client-supplied role.

Original failing test output recorded by the team:

```
E       AssertionError: Privilege escalation confirmed: expected 'player', but database contains 'admin'
E       assert 'admin' == 'player'
FAILED tests/test_auth_security.py::test_player_cannot_promote_themselves
```

**Impact.** Any player becomes admin: create/alter challenges, read all flags' metadata.

**Severity rationale - Critical.** Low-privilege, trivial, full privilege escalation.

**Remediation (done).** `role` is ignored entirely; only `email` is updatable (with validation and
uniqueness handling); the role is displayed read-only. Role checks read the DB, never the cookie.

**Evidence.** Fixed in `aba53d3` (branch `fix/CR-001-privilege-escalation`, PR #1).
**Regression test:** `tests/test_auth_security.py`.

---

### CR-016 - Debug mode, credential disclosure and missing security headers

| | |
|---|---|
| Route / function | `app.run(debug=True)`, `/login` template, all responses, `GET /logout` |
| Attacker / preconditions | Anonymous |
| Affected assets | Server host, all demo accounts |
| STRIDE | Information disclosure, Elevation of privilege |

**Reproduction (baseline).**
1. Start with `python app.py`: Werkzeug's interactive debugger is enabled; any unhandled
   exception (e.g. the CR-011 quote) returns a traceback page with source and, with the PIN, a Python console.
2. Open `/login`: it prints all four demo usernames *and passwords*, including admin.
3. Response headers contain no `X-Frame-Options`, `Content-Security-Policy`, `X-Content-Type-Options`.
4. Logout was a `GET` link, so any `<img src=/logout>` logs users out.

**Impact.** Admin login handed to anyone; stack traces disclose code and paths; clickjacking possible.

**Severity rationale - High.** Unauthenticated and trivial; the admin password disclosure alone is
a full takeover of the demo deployment, the debugger is RCE-adjacent.

**Remediation (done).** `debug=False`; demo credentials only shown when `SHOW_DEMO_CREDENTIALS=1`;
`security_headers()` adds CSP, `X-Frame-Options: DENY`, `nosniff`, `Referrer-Policy`; logout is
`POST` + CSRF; `HttpOnly`, `SameSite=Lax`, optional `Secure` cookie flags.

**Regression test:** `tests/test_hardening.py`, `tests/test_csrf.py::test_logout_is_not_a_get`.

---

### CR-002 - SQL injection in challenge search

| | |
|---|---|
| Route / function | `GET /search?q=` (`search()`) |
| Attacker / preconditions | Logged-in player |
| Affected assets | D1 users (password hashes, roles, emails), D3 challenges incl. unpublished and flag hashes |
| STRIDE | Tampering, Information disclosure |

**Reproduction (baseline).**
1. Log in as `maya`. `/search?q=zzzz` returns nothing.
2. `/search?q=zzzz' OR '1'='1` returns *every* challenge including unpublished ones.
3. A `UNION SELECT` in `q` returns rows from `users` (usernames, emails, password hashes) in the
   result list.

**Expected:** only titles matching the literal text. **Actual:** the query structure is attacker-controlled.

**Impact.** Dump all accounts and flag hashes (offline cracking), reveal hidden challenges.

**Severity rationale - High.** Low privilege, trivial; high confidentiality impact. Not Critical
because SQLite here does not allow stacked queries/writes through `execute()`.

**Remediation (done).** Parameterized `LIKE ?` with the wildcard added in Python; unpublished
filter for players.

**Regression test:** `tests/test_sql_injection.py::test_search_does_not_return_all_challenges`.

---

### CR-005 - Path traversal in challenge file download

| | |
|---|---|
| Route / function | `GET /challenge-file/<path:filename>` (`challenge_file()`) |
| Attacker / preconditions | Logged-in player |
| Affected assets | Any file readable by the app process - notably `instance/cyberrange.sqlite` one level above the upload folder, `app.py`, environment files |
| STRIDE | Information disclosure |

**Reproduction (baseline).**
1. Log in as `maya`.
2. Request `/challenge-file/%2e%2e%2fcyberrange.sqlite` (URL-encoded `../`).
3. The SQLite database downloads (all password hashes and flag hashes).

**Expected:** only files registered on a visible challenge, only from the upload folder.
**Actual:** `os.path.join(UPLOAD_FOLDER, filename)` + `send_file` served any path.

**Impact.** Full database disclosure -> offline cracking of flags and passwords.

**Severity rationale - High.** Low privilege, trivial, high confidentiality impact.

**Remediation (done).** The filename must be registered on a challenge the user can see; served with
`send_from_directory`, which rejects paths resolving outside the folder.

**Regression test:** `tests/test_path_traversal.py`.

---

### CR-006 - Unrestricted and unauthorised challenge file upload

| | |
|---|---|
| Route / function | `POST /manage/new` (`new_challenge()`) |
| Attacker / preconditions | **Any logged-in player** - the `@role_required("admin","author")` decorator was commented out |
| Affected assets | D3 challenges, D7 uploads, the server filesystem, players' browsers |
| STRIDE | Tampering, Elevation of privilege |

**Reproduction (baseline).** See [`docs/http/manage_new_path_traversal.rest`](docs/http/manage_new_path_traversal.rest).
1. Log in as `maya` (player) and POST a multipart form to `/manage/new` with a file named `../try.txt`.
2. The challenge is created (published) and the file is written **outside** `instance/uploads`
   because `f.save(os.path.join(UPLOAD_FOLDER, f.filename))` trusts the client filename.
3. Any extension (`.html`, `.py`) and any size is accepted.

**Expected:** only authors/admins upload; safe name, allowed type, bounded size, stored in the upload dir.
**Actual:** players can publish challenges and write files anywhere the process can write.

**Impact.** Fake challenges and scoreboard manipulation; overwriting files (e.g. templates or
`app.py` -> code execution on restart); hosting malicious HTML for other players.

**Severity rationale - High.** Low privilege, high integrity impact on the host.

**Remediation (done).** Role check restored; `save_upload()` applies `secure_filename`, an extension
allow-list, a random UUID prefix, writes only inside `UPLOAD_FOLDER`; `MAX_CONTENT_LENGTH = 5 MB`.

**Regression test:** `tests/test_file_upload.py` (unit tests of `save_upload`).
The baseline run errors on this file because `save_upload` did not exist yet.

---

### CR-014 - Correct flags stored in plaintext and exposed via activity API

| | |
|---|---|
| Route / function | `POST /submit/<id>` (`submit()`), `GET /api/team/<id>/activity` |
| Attacker / preconditions | Logged-in player; combined with CR-004, a member of *another* team |
| Affected assets | Challenge flags, competition integrity |
| STRIDE | Information disclosure |

**Reproduction (baseline).**
1. `maya` (team 1) submits the correct flag for challenge 1.
2. `omar` (team 2) opens `/api/team/1/activity`.
3. The JSON contains `"submitted_flag": "flag{cookie_crumbs}"`. Omar submits it and scores.

**Expected:** correct flags never stored in plaintext; other teams cannot read the log.
**Actual:** the raw flag is stored and returned to anyone.

**Impact.** Flag sharing at scale: every solve leaks the answer to all competitors.

**Severity rationale - High.** Low privilege, trivial, directly defeats the purpose of the platform.

**Remediation (done).** Correct submissions are stored as `[correct]`; activity API requires team
membership (CR-004).

**Regression test:** `tests/test_flag_storage.py`, `tests/test_access_control.py`.

---

### CR-004 - Broken object-level authorization on teams (IDOR)

| | |
|---|---|
| Route / function | `GET /team/<team_id>`, `GET /api/team/<tid>/activity` |
| Attacker / preconditions | Logged-in player |
| Affected assets | D2 team membership, D4 submissions |
| STRIDE | Information disclosure, Elevation of privilege |

**Reproduction (baseline).** Log in as `maya` (team 1). Open `/team/2` and
`/api/team/2/activity`. Both return team 2's members and full submission history.

**Expected:** HTTP 403 unless member or admin. **Actual:** HTTP 200 with data.

**Impact.** Spy on rival teams' progress and (with CR-014) their flags.

**Severity rationale - High.** Trivial ID enumeration, confidentiality of competition data.

**Remediation (done).** `can_access_team()` membership check on both routes (branch
`fix/CR-004-team-access-control`).

**Regression test:** `tests/test_access_control.py`.

---

### CR-013 - Unpublished challenges visible and solvable by players

| | |
|---|---|
| Route / function | `/competition/<id>`, `/challenge/<id>`, `/api/challenge/<id>`, `/search`, `POST /submit/<id>` |
| Attacker / preconditions | Logged-in player |
| Affected assets | Unpublished challenges 3 and 4 (D3), scores |
| STRIDE | Information disclosure |

**Reproduction (baseline).** As `maya`, open `/competition/1`: "Team Spirit" and
"The Scorekeeper" (`is_published = 0`) are listed. `/challenge/3` opens and accepts submissions.

**Expected:** 404 for players until published. **Actual:** fully visible and scorable.

**Impact.** Early access to future challenges -> unfair advantage, early flag leaks.

**Severity rationale - High.** Trivial, breaks competition fairness (integrity of results).

**Remediation (done).** `get_visible_challenge()` used by every challenge route; listings and search
filter `is_published = 1` for players.

**Regression test:** `tests/test_unpublished_challenges.py`.

---

### CR-007 - Duplicate / race-condition score submission

| | |
|---|---|
| Route / function | `POST /submit/<challenge_id>` (`submit()`) |
| Attacker / preconditions | Logged-in player who knows one correct flag |
| Affected assets | D5 solves / leaderboard integrity |
| STRIDE | Tampering |

**Reproduction (baseline).** Submit the correct flag for challenge 1 twice (or 20 times in parallel).
Each submission inserts a new `solves` row; the leaderboard adds 100 points every time.

**Expected:** one solve per team per challenge. **Actual:** unlimited points.

**Impact.** Any team can top the leaderboard with a single easy flag.

**Severity rationale - High.** Trivial, total loss of scoreboard integrity. A naive "check then insert"
fix would still race; the fix must be atomic.

**Remediation (done).** `UNIQUE(team_id, challenge_id)` index + `INSERT OR IGNORE` (atomic in
SQLite), historical duplicates removed at startup, leaderboard scoped per competition.

**Regression test:** `tests/test_duplicate_score.py`.

---

### CR-009 - Stored cross-site scripting

| | |
|---|---|
| Route / function | `POST /manage/new` -> `GET /challenge/<id>` (`{{ c.description|safe }}`); `POST /manage/announcement` -> `/dashboard`; competition / manage / leaderboard lists |
| Attacker / preconditions | Author (or any player while CR-006 existed) |
| Affected assets | Sessions and actions of every player and admin viewing the page |
| STRIDE | Tampering, Elevation of privilege |

**Reproduction (baseline).** As `sara`, create a challenge whose description is
`<script>alert(document.domain)</script>`. Any player opening the challenge executes the script.

**Expected:** markup shown as text. **Actual:** executed in viewers' browsers.

**Impact.** Act as the admin who views the page (create challenges, change data via their session).

**Severity rationale - High.** Needs author rights (or CR-006), but hits every user including admin.

**Remediation (done).** `|safe` removed, all values autoescaped as template variables; CSP
`script-src 'none'` blocks inline script even if escaping regresses.

**Regression test:** `tests/test_stored_xss.py`.

---

### CR-015 - Cross-site request forgery

| | |
|---|---|
| Route / function | All POST routes (`/profile`, `/submit`, `/team/join`, `/manage/*`) and `GET /logout` |
| Attacker / preconditions | Malicious website visited by a logged-in user |
| Affected assets | User email (account recovery), team membership, challenges |
| STRIDE | Spoofing, Tampering |

**Reproduction (baseline).** Host a page with an auto-submitting form to
`http://127.0.0.1:5000/profile` setting `email=attacker@evil.test`. A logged-in victim who visits it
has their email changed (and, before CR-001 was fixed, their role).

**Expected:** request rejected without a valid token. **Actual:** accepted.

**Impact.** Account takeover via email change; forced team joins; authors tricked into publishing content.

**Severity rationale - Medium.** Needs user interaction; impact is high on the affected account.

**Remediation (done).** Per-session CSRF token checked with `hmac.compare_digest` on every non-GET
request; `SameSite=Lax` cookie; logout is POST.

**Regression test:** `tests/test_csrf.py`.

---

### CR-008 - Flag hashes and hidden challenge data exposed via API

| | |
|---|---|
| Route / function | `GET /api/challenge/<cid>` (`api_challenge()`) |
| Attacker / preconditions | Logged-in player |
| Affected assets | Flag hashes, unpublished challenges |
| STRIDE | Information disclosure |

**Reproduction (baseline).** `/api/challenge/4` returns `jsonify(dict(row))`: includes `flag_hash`
and the unpublished challenge's content.

**Impact.** Offline guessing of flags against the hash; leak of hidden challenges.

**Severity rationale - Medium.** Hashes are salted PBKDF2/scrypt, which slows but does not stop
guessing of low-entropy flags like `flag{one_solve_one_score}`.

**Remediation (done).** Field allow-list `PUBLIC_CHALLENGE_FIELDS`; visibility check.

**Regression test:** `tests/test_api_data_exposure.py`.

---

### CR-003 - Reflected cross-site scripting in search

| | |
|---|---|
| Route / function | `GET /search?q=` |
| Attacker / preconditions | Attacker sends a link to a logged-in user |
| Affected assets | Victim's session actions |
| STRIDE | Tampering |

**Reproduction (baseline).** `/search?q='><script>alert(1)</script>` - the value is inserted raw into
the HTML (`value='" + q + "'`). The team's first manual attempt returned an error because the
same concatenation also triggers CR-012 (Jinja parses the input); a payload without `{`/`%`
characters reflects and executes, confirmed by `test_reflected_xss.py` failing on the baseline.

**Expected:** escaped output. **Actual:** script reflected.

**Impact.** Actions as the victim (e.g. submit/join/profile change).

**Severity rationale - Medium.** Requires the victim to click a link.

**Remediation (done).** Autoescaped template variable + CSP.

**Regression test:** `tests/test_reflected_xss.py`.

---

### CR-017 - No brute-force protection on login

| | |
|---|---|
| Route / function | `POST /login` |
| Attacker / preconditions | Anonymous |
| Affected assets | User accounts |
| STRIDE | Spoofing |

**Reproduction (baseline).** Send 1000 wrong passwords for `admin`; every request is processed,
none blocked.

**Remediation (done).** In-memory throttle: 10 failures per client+identity per 5 minutes -> HTTP 429.
(Residual: per-process memory; production needs a shared store / proxy rate limit - threat M-08.)

**Severity rationale - Medium.** Password policy (>= 8 chars) and hashing limit impact.

**Regression test:** `tests/test_login_bruteforce.py`.

---

### CR-020 - Team invite codes can be brute-forced

| | |
|---|---|
| Route / function | `POST /team/join` (`join_team()`) |
| Attacker / preconditions | Logged-in player |
| Affected assets | D2 team membership; via CR-004/CR-014 a rival team's data |
| STRIDE | Spoofing, Elevation of privilege |

**Reproduction (pre-fix `main`).** Codes follow a guessable pattern (`NULL-2026`,
`PACKET-2026`) and the endpoint allowed unlimited guesses. Ten wrong codes followed by the right one
joined team 1 - test `test_invite_code_guessing_is_throttled` failed before the fix commit.

**Expected:** guessing throttled. **Actual:** unlimited attempts.

**Impact.** Join any team, see its members and activity, share its score.

**Severity rationale - Medium.** Requires a guessable code; impact limited to one team.

**Remediation (done).** Failed attempts count against a per-user throttle (10 / 5 min, HTTP 429).
Recommendation: generate random invite codes (`secrets.token_urlsafe`) instead of seeded patterns.

**Regression test:** `tests/test_invite_bruteforce.py`. Branch `fix/CR-020-invite-code-bruteforce`.

---

### CR-018 - Session fixation / stale role in session

| | |
|---|---|
| Route / function | `POST /login`, `POST /register` |
| Attacker / preconditions | Attacker able to plant a session cookie in the victim's browser |
| Affected assets | Victim's session |
| STRIDE | Spoofing |

**Reproduction (baseline).** Values set in the session before login (e.g. `planted`) survive login,
and login copies `role` into the client-side cookie, where it is never refreshed if the role changes.

**Remediation (done).** `session.clear()` before setting `user_id` on login and registration; role
removed from the cookie and read from the DB on every request (`current_role()`).

**Severity rationale - Medium.** Needs a prior foothold to plant the cookie.

**Regression test:** `tests/test_session_fixation.py`.

---

### CR-019 - Known-vulnerable third-party components

| | |
|---|---|
| Affected component | `requirements.txt`: Flask 3.1.0, Werkzeug 3.1.3, pytest 8.3.4 |
| STRIDE | Tampering, Information disclosure, Denial of service (per advisory) |

**Reproduction.** `pip-audit -r requirements.txt` reports PYSEC-2026-1377 / 2151 (Flask),
PYSEC-2026-2044 / 2046 / 2320 / 4312 (Werkzeug), PYSEC-2026-1845 (pytest). The
"Dependency Vulnerability Audit" CI job failed on every run because of this.

**Remediation (done).** Flask 3.1.3, Werkzeug 3.1.9, pytest 9.2.0; `pip-audit --strict` gate in CI;
Dependabot weekly updates.

**Severity rationale - Medium.** Exploitability depends on the advisory; the framework is on every
request path so it is treated as at least Medium.

**Regression test:** `tests/test_dependencies.py` + `security-ci.yml` (`pip-audit`).

---

### CR-021 - Missing validation on challenge creation

| | |
|---|---|
| Route / function | `POST /manage/new` |
| Attacker / preconditions | Author (semi-trusted) - or any player while CR-006 existed |
| Affected assets | Leaderboard integrity, challenge catalogue |
| STRIDE | Tampering |

**Reproduction (pre-fix `main`).** As `sara`, create a challenge with `points=-5000`,
`points=99999999`, an empty title or an empty flag. All are stored; an empty flag is "solved" by
submitting nothing.

**Remediation (done).** Title 1-120 chars, flag 1-200 chars, points 1-1000, other text truncated;
validated before the upload is written.

**Severity rationale - Low.** Needs author rights, but silently corrupts scoring.

**Regression test:** `tests/test_challenge_validation.py`. Branch `fix/CR-021-challenge-input-validation`.

---

## 3. Scanner cross-check (not used as findings on their own)

| Tool | Result on fixed code |
|---|---|
| Bandit (`-ll`) | No medium/high issues |
| pip-audit | No known vulnerabilities after CR-019 |
| Semgrep `p/python`, `p/flask` | Run in CI; `render_template_string` hits are reviewed false positives - templates are static strings and user data is only passed as autoescaped variables (CR-012). |
