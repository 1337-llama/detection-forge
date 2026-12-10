# Plan 007: Backend tier and differential tests

## Approach
1. **Spike (T1, done).** Elasticsearch 9.5.7 in GitHub Actions confirmed option A; results are in ADR-0006.
2. `forge/esql.py`: `ForgeESQLBackend(ESQLBackend)` lowercases non-`cased` plain string values and routes `re`/`cased` comparisons to `<field>.cased`. Register it in `pipelines/forge.yml` as the `esql` target; regenerate the `esql` golden files.
3. `pipelines/es_index_template.json`: a dynamic template maps every string to `keyword` with a `lowercase` normalizer, explicit `ignore_above: 32766` and a `cased` sub-field; `EventID` is mapped `long` because the generated ES|QL compares it with integer literals (a `keyword` mapping is a type error, per the ADR-0006 follow-up spike).
4. `forge/backend_es.py`: a small client on `urllib` (no new dependency): health wait, create index, `_bulk`, refresh, `_query`, delete. Errors map to `BackendUnavailable` (exit 3).
5. `forge/testing.py`: tiers become pluggable (`sqlite`, `elastic`); `--differential` runs both and compares hit counts per case.
6. `docker-compose.backend.yml` and `.github/workflows/backend.yml`.

## Modules and files
| Path | New/Changed | Responsibility |
|---|---|---|
| `forge/esql.py` | New | Case-handling ES\|QL backend subclass |
| `forge/backend_es.py` | New | Minimal Elasticsearch REST client, health wait, error mapping |
| `forge/testing.py`, `forge/cli.py` | Changed | `--backend`, `--es-url`, `--differential`, `--es-timeout`; exit 3 |
| `forge/junit.py` | Changed | `tier` property per testcase |
| `pipelines/es_index_template.json` | New | String mapping per ADR-0006 |
| `pipelines/forge.yml` | Changed | `esql` target uses `ForgeESQLBackend` |
| `docker-compose.backend.yml`, `.github/workflows/backend.yml` | New | Local and CI runs |
| `tests/unit/test_esql_backend.py`, `tests/unit/test_backend_es.py` | New | Query shape per operator; client against a fake HTTP server |
| `tests/backend/test_backend_tier.py` | New | Marked `backend`; runs only with `--es-url` set |

## Test approach
| Acceptance criterion | Test type | Location |
|---|---|---|
| AC-1, AC-5 | unit (fake HTTP server) + backend run | `test_backend_es.py`, `backend.yml` |
| AC-2 | backend test, mixed-case fixture per operator | `tests/backend/` |
| AC-3 | unit with stubbed tiers that disagree | `test_testing.py` |
| AC-4 | unit: connection refused, 5xx, health timeout → exit 3 | `test_backend_es.py` |
| AC-6, AC-7 | workflow test (pins, permissions, triggers) + CI run | `test_workflows.py` |
| AC-8 | double run compare in `backend.yml` | CI |
| AC-9 | `backend.yml` run on the PR (it touches `pipelines/`) | CI |

## Risks and mitigations
| Risk | Mitigation |
|---|---|
| ADR-0006 VERIFY items fail | Option B fallback is designed in; the spike decides before any build code |
| ES container flaky in CI | Health wait, exit 3 for infrastructure, one retry of the job at most |
| `from *` in the generated query reads other indices | Spike confirmed `*` skips hidden indices but reads all others; the runner refuses a non-dedicated cluster (AC-2a) |
| Heap too large for 8 GB laptops | 1 GB heap in compose; documented |
