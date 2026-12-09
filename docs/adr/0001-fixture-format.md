# ADR-0001: Fixture format (native Windows event JSON)

| Field | Value |
|---|---|
| Status | Proposed (accepted when the maintainer merges the design PR) |
| Date | 2026-12-09 |
| Design sections | DESIGN.md §5.3, §5.6, §6.2 |
| Requirements affected | FR-003, FR-004, FR-019, NFR-002 |

## Context
Every test case needs events in one shape that both test tiers can load. Public sources export Windows events in different shapes, and Sigma rules for Windows are written against native field names (`Image`, `TargetImage`, `GrantedAccess`, `EventID`).

## Options considered
| Option | Pros | Cons | Fit with NFRs |
|---|---|---|---|
| A. Native: flat JSONL with Windows event field names | Matches Sigma rules directly; minimal pipeline mapping; easy to read in review | Each source needs an importer; Security-log and Sysmon names differ by channel | Good: simple loading keeps NFR-001; deterministic |
| B. ECS-normalized | Matches Elastic's default mapping | Adds a mapping layer to every tier; ties fixtures to one vendor's schema; mapping bugs hide in both rule and fixture | Medium |
| C. OCSF-normalized | Vendor-neutral schema | Few public datasets in OCSF; pySigma support is thin; largest translation effort | Poor for v0.1 |

## Decision
We will store fixtures as flat JSONL with native Windows event field names, plus `Channel`, `Provider_Name`, `EventID` and `Computer`. Importers in `forge/importers/` convert each source's export shape into this format.

## Consequences
- Pipelines stay thin and identical across tiers, so differential tests compare engines rather than mappings.
- Importers are new code and need golden-file tests (spec 004).
- Revisit if a second platform (Linux auditd, v0.2) needs a different shape; the format is per platform, not global.
