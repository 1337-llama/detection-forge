# Tasks 009: Sabotage check and promotion check

- [ ] T1: Resolve the VERIFY on `web-flow` commits and reading the signing key fingerprint; confirm the pySigma condition classes; record in the spec
- [ ] T2: `forge/sabotage.py` polarity and rule classification; table tests for SB001–SB011 and the additive cases, each with a fast-tier check (AC-1, AC-2, AC-5)
- [ ] T3: Evidence flags SB020–SB023 and SB030 with a temporary git repo (AC-3)
- [ ] T4: `forge sabotage-check` command, report schema, exit codes, determinism (AC-4)
- [ ] T5: `forge/gate.py` and `forge sabotage-gate`: approval path and signed acknowledgement commit path (D-15); `.github/forge-signers.txt`; recorded-response tests (AC-7, AC-9)
- [ ] T6: `sabotage-gate` job in `ci.yml` with base tooling; summary section and comment row; workflow tests (AC-6, AC-8)
- [ ] T7: `DF050` promotion lint, `--promotion-report`, lint after the fast tier in CI; table tests (AC-10–AC-12)
- [ ] T8: README setup and bootstrap steps (signing, verified commit email, first `forge-signers.txt` entry before the ruleset). Evidence on the build PR: a deliberately narrowed rule on a throwaway branch is flagged and blocked, then the gate passes after a signed acknowledgement commit pushed by the maintainer (recorded in this file)
