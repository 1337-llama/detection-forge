# Tasks 009: Sabotage check and promotion check

- [ ] T1: Resolve the VERIFY on author `COMMENT` reviews; confirm the pySigma condition classes; record in the spec. *Partly done:* pySigma 2.4.0 exports `ConditionAND`, `ConditionOR`, `ConditionNOT`, `ConditionIdentifier` and `ConditionSelector` from `sigma.conditions` (checked in the build environment). The build uses pySigma only to decide whether a rule parses (SB011). Polarity comes from a small recursive-descent parser over the Sigma condition grammar in `forge/sabotage.py`, because pySigma's parsed tree swaps identifiers for resolved detections, which makes selection names awkward to recover. The parser is covered by the table tests. The `COMMENT` review VERIFY waits on the D-15 decision.
- [x] T2: `forge/sabotage.py` polarity and rule classification; table tests for SB001–SB011 and the additive cases, each with a fast-tier check (AC-1, AC-2, AC-5)
- [x] T3: Evidence flags SB020–SB023 and SB030 with a temporary git repo (AC-3)
- [x] T4: `forge sabotage-check` command, report schema, exit codes, determinism (AC-4)
- [ ] T5: `forge/gate.py` and `forge sabotage-gate` to the solo-maintainer path the maintainer picks for D-15; recorded-response tests (AC-7, AC-9)
- [ ] T6: `sabotage-gate` job in `ci.yml` with base tooling; summary section and comment row; workflow tests (AC-6, AC-8). *Partly done:* the summary section, the comment row and an advisory `sabotage-check` step in the `checks` job are in place. The step runs PR code, so it reports but does not block. The `sabotage-gate` job, which runs base tooling and blocks, lands with T5.
- [x] T7: `DF050` promotion lint, `--promotion-report`, lint after the fast tier in CI; table tests (AC-10–AC-12)
- [ ] T8: Evidence on the build PR: a deliberately narrowed rule on a throwaway branch is flagged and blocked, then the gate passes after review (recorded in this file)
