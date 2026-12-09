# Repository settings

Settings that live in GitHub rather than in files. Spec 001 AC-14.

## Branch ruleset: `protect-main`

| Setting | Value |
|---|---|
| Target | Default branch (`main`) |
| Enforcement | Active |
| Restrict deletions | On |
| Block force pushes | On |
| Require a pull request before merging | On |
| Required approvals | 1 |
| Require review from Code Owners | On (owners in `.github/CODEOWNERS`) |
| Dismiss stale approvals when new commits are pushed | On |
| Require status checks to pass | `test` |
| Bypass list | Repository admin role only, mode **pull requests only**. No bypass for the bot account |

**Why the bypass exists:** GitHub does not let a PR author approve their own PR. With one maintainer as the only code owner, the maintainer's own PRs (including PRs opened by Claude under the maintainer's account) could never merge. The bypass applies only to merging a pull request, never to direct pushes. GitHub records each bypass in the ruleset insights log. Remove the bypass when a second maintainer joins.

## How to apply

Settings → Rules → Rulesets → New branch ruleset, and enter the values above. To check: `gh api repos/<owner>/detection-forge/rulesets` lists the ruleset, and `gh api repos/<owner>/detection-forge/rulesets/<id>` shows its rules and bypass actors.
