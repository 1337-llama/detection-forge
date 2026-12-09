# ADR-0005: Fixture storage (Git excerpts plus pointers)

| Field | Value |
|---|---|
| Status | Proposed (accepted when the maintainer merges the design PR) |
| Date | 2026-12-09 |
| Design sections | DESIGN.md §5.6 |
| Requirements affected | NFR-001, NFR-002, NFR-008, T-09 |

## Context
Fixtures must be available to CI quickly and reproducibly, and the repo may only redistribute data whose license allows it. Splunk attack_data is Apache-2.0. OTRF Security-Datasets has an MIT LICENSE file but its README states GPL-3.0, so its terms are ambiguous.

## Options considered
| Option | Pros | Cons | Fit with NFRs |
|---|---|---|---|
| A. Commit trimmed excerpts (≤ 1 MB) from clearly licensed sources; pointers (URL + SHA-256) for the rest | Fast CI for most cases; honest licensing; hash pins block tampering | Two code paths; pointer fetches need a cache | Good |
| B. Git LFS for everything | Simple model | Bandwidth quotas; still a redistribution question | Medium |
| C. Pointers only | No redistribution at all | Every CI run depends on third-party hosts; slower | Weak on NFR-001/002 |

## Decision
We will use option A. Excerpts keep attribution in their provenance sidecar and a `NOTICE` file lists sources.

## Consequences
- `forge fixtures fetch` and a CI cache are needed (spec 004).
- Revisit if a source's license is clarified, or if total committed fixture size passes 50 MB.
