# Spec 006: Seed rule set (15 rules), fixtures and benign baseline

| Field | Value |
|---|---|
| Status | Ready |
| Traces to | G1, FR-005, NFR-008, DESIGN.md §1.2 (technique list), §5.6 (benign baseline) |
| Milestone | M2 |
| Depends on | Specs 004, 005 |

## Summary
Grow the rule set to 15 Windows credential access rules, each with at least one true-positive case on public attack telemetry and at least one true-negative case on the shared benign baseline. Build benign baseline v1 to the size DESIGN.md §5.6 sets.

## User stories
- As a SOC manager, I want 15 credential access rules that are each proven against real attack data, so that "tested" coverage means something.
- As the maintainer, I want a benign baseline chosen without looking at the rules, so that true-negative cases are not rigged to pass.

## Acceptance criteria (EARS)
- AC-1: THE rule set SHALL contain 15 rules under `rules/windows/credential_access/`, all `status: experimental`, lint-clean, and together covering at least 10 distinct techniques from DESIGN.md §1.2.
- AC-2: EVERY rule SHALL have ≥1 `true_positive` case on a `public-dataset` fixture imported with spec 004's importer, and `forge test` SHALL pass it in the fast tier.
- AC-3: EVERY rule SHALL have ≥1 `true_negative` case on a fixture under `tests/benign/`, and `forge test --require-coverage` SHALL pass.
- AC-4: THE benign baseline SHALL hold ≥ 1,000 Sysmon events (process creation and process access) and ≥ 500 Security-log events including event IDs 4624, 4662, 4768 and 4769 (DESIGN.md §5.6).
- AC-5: THE benign baseline SHALL be selected by a rule-independent method recorded in `tests/benign/README.md`: background events from public captures of techniques outside TA0006, filtered only by event type and by excluding the attack's own processes as named in the dataset's metadata. Events SHALL NOT be dropped because a rule matched them; any rule hit on the baseline is investigated and either fixed in the rule or documented as a known false positive.
- AC-6: EVERY fixture SHALL have a provenance sidecar that passes `forge cases check`, and the total committed fixture size SHALL stay under 10 MB.
- AC-7: THE README SHALL list the 15 rules with their techniques and TP fixture sources.

## Out of scope
- Backend-tier validation (spec 007). Promotion to `test` (spec 009). Lab captures (M5).

## Open questions
None.
