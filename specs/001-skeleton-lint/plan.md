# Plan 001: Repo skeleton, rule conventions and `forge lint`

## Approach
A `uv`-managed Python package `forge` with a `click` CLI. Lint is a list of independent checks run per file, each returning `Finding(file, code, path, message)`. Cross-file checks (duplicate IDs) run after the per-file pass. Data files (Sigma schema, ATT&CK bundle hash) are vendored and pinned so results are reproducible offline.

## Modules and files
| Path | New/Changed | Responsibility |
|---|---|---|
| `pyproject.toml`, `uv.lock` | New | Package metadata; deps: `pysigma` 2.x, `mitreattack-python`, `jsonschema`, `pyyaml`, `click`; dev: `pytest` |
| `forge/cli.py` | New | `forge` entry point, `lint` subcommand, exit codes 0/1/2 (DESIGN.md §6.1) |
| `forge/lint/__init__.py` | New | Runs checks, collects and sorts findings, formats text or JSON |
| `forge/lint/checks.py` | New | `yaml_parse`, `sigma_schema`, `pysigma_parse`, `conventions`, `attack_tags`, `tactic_tag`, `regex_safety`, `duplicate_ids` |
| `forge/lint/codes.py` | New | Finding codes `DF001`… with one-line descriptions |
| `forge/attack.py` | New | Loads the ATT&CK bundle from cache, verifies SHA-256 against `forge/data/attack.lock`, returns the set of active technique IDs |
| `forge/data/sigma-detection-rule-schema.json` | New | Vendored from SigmaHQ/sigma-specification tag v2.1.0 (public domain) |
| `forge/data/SOURCES.md` | New | Source URL, tag, and SHA-256 for each vendored data file |
| `forge/data/attack.lock` | New | ATT&CK version (20.1), URL, SHA-256 |
| `scripts/fetch_attack.py` | New | Downloads the pinned bundle into `.cache/attack/` |
| `rules/windows/credential_access/*.yml` | New | Five seed rules (AC-12) |
| `.github/CODEOWNERS` | New | AC-13 |
| `docs/repo-settings.md` | New | Branch ruleset settings (AC-14) |
| `.github/workflows/test.yml` | New | Runs unit tests, and integration tests after fetching the ATT&CK bundle with a cache; `permissions: contents: read` (AC-15) |
| `tests/unit/test_lint_*.py`, `tests/unit/samples/` | New | Valid and invalid rule samples |
| `tests/integration/` | New | CLI, seed-rule and real-bundle tests |

## Interfaces and data structures
```python
@dataclass(frozen=True, order=True)
class Finding:
    file: str
    code: str        # "DF001"…
    path: str        # JSON-pointer-like path inside the rule, "" for file-level
    message: str

Check = Callable[[RuleFile, LintContext], list[Finding]]
```
`LintContext` holds the loaded schema, active ATT&CK technique set, and project settings (`author`, required fields, regex limits).

Codes: DF001 YAML parse · DF002 schema · DF003 pySigma parse · DF010 missing field · DF011 bad author · DF012 bad id · DF020 no technique tag · DF021 unknown/revoked tag · DF022 missing tactic tag · DF030 unsafe regex · DF040 duplicate id.

## Test approach
| Acceptance criterion | Test type | Test location |
|---|---|---|
| AC-1, AC-13 | unit (filesystem assertions) | `tests/unit/test_layout.py` |
| AC-2 | integration (`uv run forge --help`) | `tests/integration/test_cli.py` |
| AC-3 | unit, valid samples | `tests/unit/test_lint_valid.py` |
| AC-4–AC-9 | unit, table of invalid samples → expected codes | `tests/unit/test_lint_invalid.py` |
| AC-10 | unit with a tampered bundle fixture | `tests/unit/test_attack.py` |
| AC-11 | unit, text and JSON, run twice and compare bytes | `tests/unit/test_lint_output.py` |
| AC-12 | integration, `forge lint rules/` + status check | `tests/integration/test_seed_rules.py` |
| AC-14 | manual check against `docs/repo-settings.md`, plus a read of the rulesets API recorded in the PR | `docs/repo-settings.md` |
| AC-15 | CI job fails when the fetch is blocked (verified once by pointing it at a bad hash) | `.github/workflows/test.yml` |

Unit tests use a small ATT&CK subset bundle (`tests/unit/samples/attack-mini.json`) with its own lock entry so they run offline; one integration test uses the real pinned bundle, which CI always fetches (AC-15).

## Risks and mitigations
| Risk | Mitigation |
|---|---|
| The Sigma JSON schema rejects valid pySigma features or the reverse | Both checks run; findings show which one failed; schema version is pinned |
| Regex safety check gives false positives or misses cases | Limited to clear patterns (nested quantifiers, overlapping alternation, length); documented as a heuristic with query timeouts as the backstop; revisit if a real rule needs an exception |
| ATT&CK bundle is large (tens of MB) | Not committed; fetched into `.cache/` and verified by hash |
