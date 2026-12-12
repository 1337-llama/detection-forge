# Tasks 012: Agent PR and issue creation, traces

- [ ] T1: Resolve the VERIFY items (Workflows permission, fine-grained token on another account's repo, commit signing, machine-account terms); bot account setup steps in README: maintainer creates the account and token (or the GitHub App fallback) and adds the login to `.github/forge-bots.txt`, which the sabotage check flags (SB030) so the maintainer approves it
- [ ] T2: GitHub client and fake; token handling and redaction (AC-1, AC-2)
- [ ] T3: Path guard and base check (AC-3, AC-4)
- [ ] T4: Commit, PR and issue; templates and safe rendering (AC-5–AC-8)
- [ ] T5: Committed trace and `DF060` (AC-9, AC-10)
- [ ] T6: `forge agent pr`, `forge agent run`, `--dry-run`; tests (AC-11, AC-12)
