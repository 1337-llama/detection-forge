# Security policy

Detection Forge is security tooling, and parts of it (the sabotage gate, the agent, the CI workflows) are security boundaries. Reports about them are welcome.

## Reporting a vulnerability

Please report vulnerabilities **privately** through GitHub's private vulnerability reporting: open the repository's **Security** tab and choose **Report a vulnerability**. Don't open a public issue, pull request or discussion for a suspected vulnerability.

Please include:
- what is affected (file, command, workflow or rule) and the commit or release;
- steps to reproduce, using fictional data only (`example.com`, RFC 5737 addresses);
- the impact you expect.

The maintainer aims to acknowledge a report within 7 days and to agree on a disclosure date with the reporter. This is a one-maintainer project, so these are goals rather than guarantees.

## Supported versions

| Version | Supported |
|---|---|
| Latest release | Yes |
| `main` | Yes |
| Older releases | No |

## In scope

| Area | Examples |
|---|---|
| Sabotage gate (spec 009, ADR-0007) | A change that narrows a rule or the test tooling and passes the gate without the maintainer's acknowledgement |
| CI workflows | A pull request that gets write permissions or secrets, or poisons the comment job's artifact (T-03, T-13) |
| Agent (specs 010–013) | Prompt injection in a report that makes the agent widen a filter, leave its worktree, read held-out data, or act outside its GitHub App permissions (T-01, T-11, T-12) |
| Release workflow (spec 017) | Assets that a tag on an unreviewed commit, or a dependency, can change |
| Rules | A rule that a trivial, realistic change to attacker behavior evades (a detection gap rather than a vulnerability, but still welcome privately if it is not public) |

## Out of scope

- Findings that need the maintainer's credentials or GitHub App key.
- Detection gaps already listed in the coverage layer as not covered.
- Real attack telemetry or exploit code. Please don't send any. Use public datasets or Atomic Red Team in an isolated lab.

The threat model is in [DESIGN.md §7](DESIGN.md).
