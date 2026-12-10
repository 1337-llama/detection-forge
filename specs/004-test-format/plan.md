# Plan 004: Test cases, fixtures, provenance and importers

## Approach
Schemas first, then `forge/fixtures.py` (format, importer, fetch) and `forge/cases.py` (loading and checks). The attack_data importer streams the input line by line (one XML `<Event>` per line), parses each event with the standard library XML parser, which does not resolve external entities, and applies filters before writing.

## Modules and files
| Path | New/Changed | Responsibility |
|---|---|---|
| `forge/schemas/{test_case,provenance,pointer}.schema.json` | New | AC-1 |
| `forge/fixtures.py` | New | Event flattening, attack_data XML importer, size cap, pointer fetch |
| `forge/cases.py` | New | Load cases, integrity and coverage checks |
| `forge/cli.py` | Changed | `fixtures import`, `fixtures fetch`, `cases check` |
| `NOTICE` | New | Dataset attributions (AC-8) |
| `DESIGN.md` | Changed | §5.2 project pipeline note (AC-9) |
| `tests/unit/test_fixtures.py`, `test_cases.py`, `samples/attack_data_sample.log` | New | Small hand-written XML sample using fictional hosts (`ws01.example.com`) |

## Interfaces and data structures
```yaml
# fixtures/attack_data/t1003_001_lsass.provenance.yml
source: public-dataset
origin: splunk/attack_data datasets/attack_techniques/T1003.001/atomic_red_team/windows-sysmon.log
url: https://media.githubusercontent.com/media/splunk/attack_data/master/datasets/...
license: Apache-2.0
retrieved_at: "2026-12-10"
sha256: <of the JSONL>
trimmed_from: <of the source file>
filters: ["EventID=10", "TargetImage~lsass.exe"]
```
```yaml
# fixtures/pointers/<name>.yml
url: https://…
sha256: <of the file>
license: unclear (see NOTICE)
format: jsonl
```

## Test approach
| Acceptance criterion | Test type | Test location |
|---|---|---|
| AC-1, AC-6 | unit (valid/invalid samples) | `test_cases.py` |
| AC-2, AC-3, AC-4 | unit with the sample XML | `test_fixtures.py` |
| AC-5 | unit with a local file URL and a bad hash | `test_fixtures.py` |
| AC-7 | unit | `test_cases.py` |
| AC-8, AC-9 | file assertions | `test_cases.py` |

## Risks and mitigations
| Risk | Mitigation |
|---|---|
| XML entity attacks in downloaded data | Standard-library parser without external entity resolution; one event per line, size-capped input lines (1 MB) |
| Upstream files change | `trimmed_from` hash and pinned commit in `origin`/`url` |
