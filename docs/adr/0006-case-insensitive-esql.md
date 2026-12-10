# ADR-0006: Case-insensitive matching in the Elasticsearch tier

| Field | Value |
|---|---|
| Status | Proposed |
| Date | 2026-12-10 |
| Design sections | DESIGN.md §5.3 (case sensitivity), §5.2 |
| Requirements affected | FR-004, FR-019, NFR-002 |

## Context
Sigma string matching is case-insensitive unless the `cased` modifier is used. The ES|QL produced by `pySigma-backend-elasticsearch` 2.2.1 compares strings as stored: `==`, `like`, `starts_with` and `ends_with` are case-sensitive on `keyword` fields. Real Sysmon data mixes case (`C:\Windows\system32\lsass.exe`, `0X1410`), so a straight run would make the backend tier miss matches that the fast tier (SQLite, `COLLATE NOCASE`) finds. The differential test (FR-019) would then fail for an engine reason, not a rule defect. DESIGN.md §5.3 requires both tiers to match case-insensitively and leaves the mechanism to this spec.

## Options considered
| Option | Pros | Cons | Fit with NFRs |
|---|---|---|---|
| A. Index template: every string as `keyword` with a `lowercase` normalizer, plus a `cased` sub-field that keeps the original; a thin `ForgeESQLBackend` subclass lowercases plain string values unless the rule uses `cased`, and points `re` and `cased` comparisons at the sub-field | Matching happens in the engine, as a production deployment with the same template would do; queries stay readable; one place to reason about | Committed ES\|QL queries change (golden files regenerate); depends on ES\|QL reading normalized doc values (VERIFY below); a production index without the template behaves differently | Deterministic (NFR-002) |
| B. Rewrite each comparison to `TO_LOWER(field) == "value"` in a backend subclass | No index template dependency | Per-row function calls in every query; diverges further from what users deploy; `ends_with`/`like` on `TO_LOWER` needs checking for each operator | OK for 50 rules |
| C. Post-process the query string (regex replace) | No subclass | Fragile: string literals, escapes and `rlike` patterns are easy to corrupt; hard to test exhaustively | Risky |
| D. Lowercase the fixtures at load time | Trivial | Hides real behavior; queries with uppercase literals silently miss; the differential test can no longer catch case bugs | Defeats FR-019 |

## Decision
We will use **option A**, provided the spec 007 spike (task T1) confirms the two VERIFY items below. If either fails, we fall back to **option B** and record the result here.

- VERIFY: ES|QL on Elasticsearch 9.5 evaluates `==`, `like`, `starts_with` and `ends_with` against the normalized (lowercased) doc values of a `keyword` field with a `lowercase` normalizer. Check with a mixed-case document and each operator.
- VERIFY: `rlike` against a plain `keyword` sub-field (no normalizer) matches case-sensitively, so `re` keeps Sigma semantics and `re|i` can be expressed with `(?i)`. Check against the Elasticsearch regular expression syntax docs for 9.5.

## Consequences
- `pipelines/es_index_template.json` becomes part of the detection contract. Anyone deploying the ES|QL output should use the same template; the README says so.
- The `esql` golden files regenerate once, in the spec 007 PR, and the diff is reviewed as a behavior change.
- `ForgeESQLBackend` lives in `forge/` and is registered in `pipelines/forge.yml` in place of the stock `esql` backend; Splunk and SQLite are unchanged.
- Revisit if a later `pySigma-backend-elasticsearch` release adds a case-insensitive option, or if ES|QL gains case-insensitive operators.
