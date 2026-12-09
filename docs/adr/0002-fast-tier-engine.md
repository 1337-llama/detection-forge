# ADR-0002: Fast-tier engine (pySigma SQLite backend)

| Field | Value |
|---|---|
| Status | Proposed (accepted when the maintainer merges the design PR) |
| Date | 2026-12-09 |
| Design sections | DESIGN.md §5.3 |
| Requirements affected | FR-003, FR-019, NFR-001 |

## Context
Every PR needs per-case results in under 3 minutes without starting a search engine. The engine must follow Sigma semantics closely and be maintainable by one person.

## Options considered
| Option | Pros | Cons | Fit with NFRs |
|---|---|---|---|
| A. Own in-process Sigma matcher | Full control; no extra dependency | Re-implements Sigma semantics (modifiers, wildcards, case rules), the area most likely to have subtle bugs | Fast, but correctness risk |
| B. Zircolite | Mature, SQLite-based, made for EVTX/JSON | LGPL-3.0 tool with its own CLI and rule handling; another conversion path to keep in sync | Good speed; integration friction |
| C. Chainsaw | Fast Rust tool with Sigma support | GPL-3.0 CLI; its own Sigma subset; subprocess only | Good speed; partial Sigma coverage |
| D. pySigma SQLite backend (`pySigma-backend-sqlite`, LGPL-3.0) on in-memory SQLite | Uses the same pySigma parser and pipelines as the other backends; maintained by the pySigma ecosystem; ships REGEXP and CIDR runtime helpers; SQLite is in the Python standard library | Its semantics are SQL-flavored and can differ from the target SIEM | Fast, no services, deterministic |
| E. pySigma DuckDB backend | Columnar, fast on JSON | Early version (0.1.x at design time) | Promising later |

## Decision
We will use option D. The backend tier on Elasticsearch stays the ground truth, and differential tests (FR-019) catch any place where SQLite and Elasticsearch disagree.

## Consequences
- No custom evaluator to maintain; the fast tier exercises real pySigma conversion.
- LGPL dependency used unmodified as a library, compatible with Apache-2.0.
- Revisit if differential tests show frequent disagreements, or if the DuckDB backend matures and is measurably faster.
