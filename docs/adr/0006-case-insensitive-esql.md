# ADR-0006: Case-insensitive matching in the Elasticsearch tier

| Field | Value |
|---|---|
| Status | Accepted (2026-12-10, PR #12) |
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

## Spike results (2026-12-10)
Run [48662705101](https://github.com/1337-llama/detection-forge/actions/runs/48662705101) on branch `spike/007-es-case`: Elasticsearch 9.5.7 single node, one mixed-case document (`Image = C:\Windows\System32\LSASS.EXE`, `GrantedAccess = 0X1410`), dynamic template as in option A.

| Check | Rows | Meaning |
|---|---|---|
| `Image == "<lowercase path>"` | 1 | Equality compares normalized doc values |
| `Image == "<mixed-case path>"` | 1 | Equality also normalizes the literal |
| `ends_with`, `starts_with`, `like` (contains, wildcard) with lowercase literals | 1 each | Pattern operators work on normalized values, so literals must be lowercased |
| `GrantedAccess == "0x1410"` | 1 | Hex values match across case |
| `Image.cased rlike ".*LSASS\\.EXE"` / `".*lsass\\.exe"` | 1 / 0 | `rlike` on the `cased` sub-field is case-sensitive, as Sigma `re` requires |
| `Image.cased rlike "(?i).*lsass\\.exe"` | 0 | Inline `(?i)` is **not** supported (Lucene regex syntax) |
| `Image.cased == "<exact original>"` | 1 | `cased` modifier can use the sub-field |
| ES\|QL result values | lowercased | Returned field values are the normalized ones; the `cased` sub-field returns the original |
| `from * \| stats count(*) by _index` (with `metadata _index`) | `other-index`, `forge-spike` | `*` skips hidden/system indices but reads **every** other index |

Follow-up run [48663291107](https://github.com/1337-llama/detection-forge/actions/runs/48663291107) (PR #12 review):

| Check | Result | Meaning |
|---|---|---|
| `EventID == 10` with `EventID` mapped `keyword` | HTTP 400, type error | The committed ES\|QL uses integer literals, so `EventID` must be numeric |
| `EventNum == 10` with the field mapped `long` | 1 row | Numeric mapping works with the generated literal |
| `EventNum == "10"` on `long` | HTTP 400 | Types must match in both directions |
| `"STRAßE.EXE"` stored, `== "straße.exe"` / `== "STRASSE.EXE"` | 1 / 0 | Lowercasing is Unicode-aware (`É`→`é`) but does not fold `ß`→`ss` |
| 300-character value, `like "*tail-marker*"` with `ignore_above: 32766` | 1 row | Long command lines are indexed when `ignore_above` is set explicitly |

Both VERIFY items are resolved: the first holds, and the second holds for case-sensitive `re`; `re|i` can't use an inline flag.

## Decision
We will use **option A**:
- Every string field is `keyword` with a `lowercase` normalizer, `ignore_above: 32766` (set explicitly; the dynamic default of 256 would drop long command lines from the index) and a `cased` sub-field (`pipelines/es_index_template.json`).
- `EventID` is mapped explicitly as `long`, because the generated queries compare it with integer literals. Any other field a rule compares numerically gets an explicit numeric mapping in the template, in the PR that adds the rule.
- `ForgeESQLBackend` lowercases plain (non-`cased`) string values for every operator, and sends `re` and `cased` comparisons to `<field>.cased`.
- `re|i` raises a conversion error naming this ADR (no seed rule uses it). A later spec can add it by lowercasing the pattern's literal characters, with tests.
- Because the generated query reads `from *`, the backend runner refuses to run (exit 2, "cluster is not dedicated") when any non-hidden index, data stream or alias other than its own exists. The committed ES\|QL stays deployable, with no test-only index name in it.

## Consequences
- `pipelines/es_index_template.json` becomes part of the detection contract. Anyone deploying the ES|QL output should use the same template; the README says so.
- The `esql` golden files regenerate once, in the spec 007 PR, and the diff is reviewed as a behavior change.
- Elasticsearch lowercases with Unicode rules, while the fast tier's `COLLATE NOCASE` folds ASCII only. For a value with non-ASCII cased letters (for example `É` vs `é`), the tiers can disagree. The differential test includes a non-ASCII case so that this shows up as a named, documented difference rather than a silent one; Windows fields in the seed scope are ASCII.
- Found in the first full run (spec 007): `not X` is written `not coalesce(X, false)`, and the runner maps every field a query references, so missing fields behave as in Sigma and the fast tier.
- Results are returned lowercased, so any future feature that shows matched values must read the `cased` sub-field.
- `ForgeESQLBackend` lives in `forge/` and is registered in `pipelines/forge.yml` in place of the stock `esql` backend; Splunk and SQLite are unchanged.
- Revisit if a later `pySigma-backend-elasticsearch` release adds a case-insensitive option, or if ES|QL gains case-insensitive operators.
