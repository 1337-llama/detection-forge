# Tasks 009: Sabotage check and promotion check

- [x] T1: Resolve the VERIFY on `web-flow` commits and reading the signing key fingerprint; confirm the pySigma condition classes; record in the spec. pySigma 2.4.0 exports `ConditionAND`, `ConditionOR`, `ConditionNOT`, `ConditionIdentifier` and `ConditionSelector`; polarity uses a small recursive-descent parser in `forge/sabotage.py`. The `web-flow` and fingerprint findings are recorded in the spec (Resolved questions); the fallback endpoint names stay VERIFY until T8.
- [x] T2: `forge/sabotage.py` polarity and rule classification; table tests for SB001–SB011 and the additive cases, each with a fast-tier check (AC-1, AC-2, AC-5)
- [x] T3: Evidence flags SB020–SB023 and SB030 with a temporary git repo (AC-3)
- [x] T4: `forge sabotage-check` command, report schema, exit codes, determinism (AC-4)
- [x] T5: `forge/gate.py` and `forge sabotage-gate`: approval path and signed acknowledgement commit path (D-15); `.github/forge-signers.txt`; recorded-response tests (AC-7, AC-9)
- [x] T6: `sabotage-gate` job (in its own `sabotage-gate.yml`) with base tooling; summary section and comment row; workflow tests (AC-6, AC-8). The job checks out the base and head separately, installs and runs only base code, and re-runs on reviews. A base without the gate command (this PR's own run) fails closed on any flag.
- [x] T7: `DF050` promotion lint, `--promotion-report`, lint after the fast tier in CI; table tests (AC-10–AC-12)
- [ ] T8 (partial: README setup and bootstrap steps done; the evidence run needs the maintainer's signing key): README setup and bootstrap steps (signing, verified commit email, first `forge-signers.txt` entry before the ruleset). Evidence on the build PR: a deliberately narrowed rule on a throwaway branch is flagged and blocked, then the gate passes after a signed acknowledgement commit pushed by the maintainer (recorded in this file)
