# Tasks 012: Agent PR and issue creation, traces

- [x] T1: Resolve the VERIFY items (Workflows permission, fine-grained token on another account's repo, commit signing, machine-account terms); bot account setup steps in README: maintainer creates the account and token (or the GitHub App fallback) and adds the login to `.github/forge-bots.txt`, which the sabotage check flags (SB030) so the maintainer approves it
- [x] T2: GitHub client and fake; token handling and redaction (AC-1, AC-2)
- [x] T3: Path guard and base check (AC-3, AC-4)
- [x] T4: Commit, PR and issue; templates and safe rendering (AC-5–AC-8)
- [x] T5: Committed trace and `DF060` (AC-9, AC-10)
- [x] T6: `forge agent pr`, `forge agent run`, `--dry-run`; tests (AC-11, AC-12)
- [ ] T8: Mint App installation tokens in code (AC-13, D-29)
- [ ] T7 (maintainer): set up the agent's GitHub identity (README, Agent pull requests) and do the first real run; confirm a token without Workflows permission can't write `.github/workflows/`
