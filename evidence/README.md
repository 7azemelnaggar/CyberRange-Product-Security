# Validation evidence

All findings were first confirmed by hand against a local copy of the application,
then encoded as regression tests so the result is reproducible by anyone.

| File | What it is |
|---|---|
| `baseline/app.py` | The pre-fix application (`git show aba53d3:app.py`). Only CR-001 was already patched in this revision; everything else is vulnerable. **Local use only.** |
| `before_pytest.txt` | The current regression suite run against `baseline/app.py` - 33 failures, each one a confirmed vulnerability. |
| `after_pytest.txt` | The same suite against the fixed `app.py` on `main` - all tests pass. |

## Reproduce

```powershell
# AFTER (fixed code)
python -m pytest -rA

# BEFORE (vulnerable baseline) - run from an empty scratch folder
mkdir $env:TEMP\cr-before; cd $env:TEMP\cr-before
copy <repo>\evidence\baseline\app.py .; xcopy /e /i <repo>\tests tests
python -m pytest -rA --continue-on-collection-errors
```

`test_file_upload.py` errors on the baseline because it unit-tests `save_upload()`, a
helper that only exists after the CR-006 fix; CR-006 is evidenced manually in
`AGENT_CHALLENGE.md` and via `docs/http/manage_new_path_traversal.rest`.
CR-001 is shown passing on the baseline because that revision already contained the fix;
the original failing output is reproduced in `AGENT_CHALLENGE.md`.

## Test -> finding map

| Finding | Regression test(s) | Before | After |
|---|---|---|---|
| CR-001 Privilege escalation via profile | `test_auth_security.py` | (fixed in baseline) | pass |
| CR-002 SQLi in search | `test_sql_injection.py::test_search_does_not_return_all_challenges` | FAIL | pass |
| CR-003 Reflected XSS in search | `test_reflected_xss.py` | FAIL | pass |
| CR-004 Team IDOR | `test_access_control.py` | FAIL | pass |
| CR-005 Path traversal download | `test_path_traversal.py` | FAIL | pass |
| CR-006 Unrestricted upload | `test_file_upload.py` | ERROR (helper absent) | pass |
| CR-007 Duplicate scoring | `test_duplicate_score.py` | FAIL | pass |
| CR-008 Flag hash in API | `test_api_data_exposure.py` | FAIL | pass |
| CR-009 Stored XSS | `test_stored_xss.py` | FAIL | pass |
| CR-010 Hardcoded secret key | `test_secret_key.py` | FAIL | pass |
| CR-011 Login SQLi auth bypass | `test_sql_injection.py::test_login_union_injection_cannot_forge_a_user` | FAIL (session became admin) | pass |
| CR-012 SSTI | `test_ssti.py` | FAIL | pass |
| CR-013 Unpublished challenge disclosure | `test_unpublished_challenges.py` | FAIL | pass |
| CR-014 Plaintext flags in activity | `test_flag_storage.py` | FAIL | pass |
| CR-015 Missing CSRF | `test_csrf.py` | FAIL | pass |
| CR-016 Debug/info disclosure/headers | `test_hardening.py` | FAIL | pass |
| CR-017 Login brute force | `test_login_bruteforce.py` | FAIL | pass |
| CR-018 Session fixation | `test_session_fixation.py` | FAIL | pass |
| CR-019 Vulnerable dependencies | `test_dependencies.py` + pip-audit CI job | pip-audit FAIL | pass |
| CR-020 Invite-code brute force | `test_invite_bruteforce.py` | FAIL | pass |
| CR-021 Challenge input validation | `test_challenge_validation.py` | FAIL | pass |
