# ADR-0003: Execution backend (Elasticsearch with ES|QL)

| Field | Value |
|---|---|
| Status | Proposed (accepted when the maintainer merges the design PR) |
| Date | 2026-12-09 |
| Design sections | DESIGN.md §5.2, §5.3, §11 |
| Requirements affected | FR-002, FR-004, NFR-006, NFR-007 |

## Context
At least one real SIEM-class engine must run converted queries so tests reflect production behavior. It must run free, locally and in CI with Docker.

## Options considered
| Option | Pros | Cons | Fit with NFRs |
|---|---|---|---|
| A. Elasticsearch, ES\|QL output from `pySigma-backend-elasticsearch` | Widely used SIEM engine; free to run locally; the backend package supports Lucene, EQL and ES\|QL output | Heavier container; distributed under Elastic's license choices (we only run it, never redistribute it) | Meets NFR-006 on 8 GB; NFR-007 achievable |
| B. OpenSearch | Apache-2.0; similar API | ES\|QL not available; Lucene/DSL output only; separate pySigma backend | Similar |
| C. Splunk (free/dev license) | Popular SIEM | License terms and container setup are awkward for public CI | Poor in CI |

## Decision
We will execute against Elasticsearch with ES\|QL queries. Splunk SPL is converted and checked but not executed in v0.1. OpenSearch is a v0.2 second execution backend.

## Consequences
- The project owns an index template (`pipelines/es_index_template.json`) so string matching behaves as Sigma expects; differential tests confirm it.
- CI images pin the Elasticsearch version.
- Revisit if ES\|QL conversion lacks a modifier our rules need; fall back to the Lucene output for that rule and record it.
