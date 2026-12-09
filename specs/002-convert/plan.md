# Plan 002: `forge convert`

## Approach
Load `pipelines/forge.yml`, build each backend with its pipelines resolved from pySigma's plugin registry by name, and convert rules one at a time so one failure does not stop the rest. A prototype on the seed rules showed that combining the `sysmon` and `windows-logsources` pipelines repeats the `Channel` condition, so each target applies only the pipelines a rule's log source needs (AC-5).

## Modules and files
| Path | New/Changed | Responsibility |
|---|---|---|
| `pipelines/forge.yml` | New | Targets, backend class names, pipeline names |
| `forge/convert.py` | New | Config loading, backend construction, per-rule conversion, cache, manifest |
| `forge/cli.py` | Changed | `convert` subcommand |
| `pyproject.toml` | Changed | Add `pysigma-backend-elasticsearch`, `pysigma-backend-splunk`, `pysigma-backend-sqlite`, `pysigma-pipeline-sysmon`, `pysigma-pipeline-windows` |
| `tests/unit/test_convert.py` | New | Config, errors, filters, cache, manifest |
| `tests/golden/convert/` | New | Expected queries for the seed rules |

## Interfaces and data structures
```yaml
# pipelines/forge.yml
targets:
  esql:   {backend: elasticsearch.ESQLBackend, pipelines: [sysmon, windows-logsources]}
  splunk: {backend: splunk.SplunkBackend,      pipelines: [sysmon, windows-logsources]}
  sqlite: {backend: sqlite.sqliteBackend,      pipelines: [sysmon, windows-logsources]}
```
```python
@dataclass(frozen=True)
class Conversion: rule_id: str; file: str; target: str; query: str | None; error: str | None
def convert_all(rules: list[Path], cfg: Config, targets=None, rule_id=None) -> list[Conversion]
```

## Test approach
| Acceptance criterion | Test type | Test location |
|---|---|---|
| AC-1, AC-2, AC-4 | unit | `test_convert.py` |
| AC-3 | unit with a rule that a backend rejects | `test_convert.py` |
| AC-5 | unit, count `Channel` occurrences | `test_convert.py` |
| AC-6 | unit, second run reports cache hits | `test_convert.py` |
| AC-7 | unit, two runs byte-compare | `test_convert.py` |
| AC-8 | golden | `tests/integration/test_convert_golden.py` |

## Risks and mitigations
| Risk | Mitigation |
|---|---|
| Pipeline overlap duplicates conditions | AC-5 test; choose pipelines per log source if needed |
| Backend upgrades change output | Golden files plus pinned versions in `uv.lock` |
