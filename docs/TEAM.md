# Team and responsibilities


| Member | Primary responsibility | Deliverables they own | Backup area |
|---|---|---|---|
| Aly Salem ElSayed | Threat modelling | `docs/threat-model/` (DFD, TMT model, triage, missing threats) | Findings CR-004, CR-013 |
| Baraa Ashraf Ahmed | Code review - injection | CR-002, CR-011, CR-012, CR-003, CR-009 | CI |
| Ahmed Mohamed Ibrahim | Code review - access control & sessions | CR-001, CR-004, CR-010, CR-013, CR-015, CR-018 | Threat model |
| Jana Mohamed ElDesouky | Business logic & files | CR-005, CR-006, CR-007, CR-014, CR-020, CR-021 | Evidence |
| Hazem MOhamed ElNaggar | Testing & CI | `tests/`, `.github/workflows/`, `evidence/`, CR-016, CR-017, CR-019 | Injection |

##  checklist

1. `python -m pytest -v` - all green.
2. Run the baseline (`evidence/README.md`) and show your findings' tests failing.
3. Reproduce one of your findings by hand against the baseline, then show it blocked on `main`.
4. Walk through your fix commit and its regression test.
5. Explain where your finding sits on the DFD and which STRIDE category it maps to.
