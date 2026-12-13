# Team and responsibilities

The brief requires 5-6 members, each with a clearly assigned responsibility, and every member
able to explain any part. **Fill in the names before submission.** Only one member submits.

| Member | Primary responsibility | Deliverables they own | Backup area |
|---|---|---|---|
| _name_ | Threat modelling | `docs/threat-model/` (DFD, TMT model, triage, missing threats) | Findings CR-004, CR-013 |
| _name_ | Code review - injection | CR-002, CR-011, CR-012, CR-003, CR-009 | CI |
| _name_ | Code review - access control & sessions | CR-001, CR-004, CR-010, CR-013, CR-015, CR-018 | Threat model |
| _name_ | Business logic & files | CR-005, CR-006, CR-007, CR-014, CR-020, CR-021 | Evidence |
| _name_ | Testing & CI | `tests/`, `.github/workflows/`, `evidence/`, CR-016, CR-017, CR-019 | Injection |
| _name_ (optional 6th) | Agent challenge & report | `AGENT_CHALLENGE.md` deliverable, final report / slides | Business logic |

## Demo checklist (each member should be able to do this live)

1. `python -m pytest -v` - all green.
2. Run the baseline (`evidence/README.md`) and show your findings' tests failing.
3. Reproduce one of your findings by hand against the baseline, then show it blocked on `main`.
4. Walk through your fix commit and its regression test.
5. Explain where your finding sits on the DFD and which STRIDE category it maps to.
