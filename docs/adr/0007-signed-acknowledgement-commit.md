# ADR-0007: Signed acknowledgement commit unblocks a flagged solo-maintainer PR

| Field | Value |
|---|---|
| Status | Accepted |
| Date | 2026-12-11 |
| Design sections | DESIGN.md §5.5, D-15 |
| Requirements affected | FR-017, NFR-003; threats T-02, T-11 |

## Context
The sabotage gate (spec 009) fails a PR that could make a detection fire less, until a human signs off on the current head commit. The normal sign-off is an approval from a CODEOWNER of `rules/`. GitHub doesn't let a PR author approve their own PR, and this project has one maintainer, so the maintainer's own flagged PRs need another path.

The actors the gate must exclude are the agent's bot account and AI sessions. In this project, Claude Code sessions commit as a separate account, but they can also call the GitHub API with the maintainer's token. So any path that only needs "the maintainer's account did X" can be met by a session, with only a written rule in the way.

## Options considered
| Option | Pros | Cons | Fit with NFRs |
|---|---|---|---|
| A. Author `COMMENT` review starting `sabotage-check: acknowledged` on the head SHA | Nothing to set up; easy to test with recorded API responses | Any session using the maintainer's token can post it; the guarantee is a CLAUDE.md rule | Weak on NFR-003: the control rests on policy |
| B. Signed, empty acknowledgement commit at the head, signed with a key listed for a CODEOWNER on the base commit | Needs the maintainer's private key, which no session has; API- and web-created commits carry GitHub's `web-flow` signature and never qualify; bound to the head because any later push replaces it | The maintainer sets up local commit signing once and lists the key; the gate must read the signing key from the commits API (VERIFY in spec 009 T1) | Strong: the control is a secret, not a rule |
| C. Admin bypass of the required check at merge | No code | Leaves no record in the gate; any session with admin rights can do it | Fails NFR-003's audit expectation |

## Decision
We will use option B. The gate passes a flagged PR on the solo-maintainer path only when the head commit:
1. has a message whose first line starts with `sabotage-check: acknowledged`;
2. is empty (one parent, same tree), so it acknowledges the reviewed tree and changes nothing;
3. is verified by GitHub (`verification.verified` true, `reason` `valid`);
4. is signed by a key whose fingerprint `.github/forge-signers.txt` on the **base** commit lists for a non-bot CODEOWNER of `/rules/`; and
5. has that CODEOWNER as both author and committer, and a committer other than `web-flow`.

The maintainer chose this on 2026-12-10, from a decision card that recommended it.

## Consequences
- The maintainer sets up SSH or GPG commit signing locally and adds `<login> <fingerprint>` to `.github/forge-signers.txt` in a normal PR. Until then, path (b) can't pass, and a flagged maintainer PR needs another reviewer's approval.
- Bootstrap: the first `forge-signers.txt` entry must merge before the ruleset makes the gate required, because that PR can pass neither path. A lost key needs a one-off admin bypass recorded in the PR; rotation with a working old key needs none.
- Edits to `forge-signers.txt`, `forge-bots.txt` and `CODEOWNERS` are flagged (`SB030`) and judged by the base copy, so a PR can't list a key for itself.
- Spec 009 T1 must confirm, with one web-created and one locally signed commit, how `web-flow` commits appear and how to read the signing key from the commits API. If the fingerprint can't be read from `verification.signature`, the fallback passes only when every signing key registered on the login is listed, and otherwise fails closed.
- CLAUDE.md forbids sessions from creating, signing or pushing an acknowledgement commit, approving a flagged PR, or editing the signer list. Unlike option A, the gate doesn't depend on that rule.
- Revisit when a second maintainer joins, since a normal approval then covers every PR.
