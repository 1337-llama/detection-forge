# Plan 017: Release packaging and repository hygiene (v0.1)

## Approach
1. `scripts/release_notes.py`: print the `CHANGELOG.md` section for a version; exit 1 if missing or empty (AC-7).
2. `scripts/check_release.py`: check the tag against both version strings and `origin/main` ancestry (AC-2), and find the newest eval report that passes every AC-4 check; prints the report path, or nothing for versions before 0.1.0.
3. `forge/agent/evaluate.py`, `agent/schemas/eval_report.schema.json`: add `cassettes` to the report (AC-4).
4. `.github/workflows/release.yml`: `build`, `attest` and `release` jobs (AC-1–AC-8).
5. Community files and docs (AC-9, AC-10).
6. Tests in `tests/unit/test_release.py` (AC-11).

## Modules and files
| Path | New/Changed | Responsibility |
|---|---|---|
| `.github/workflows/release.yml` | New | Release job |
| `scripts/release_notes.py`, `scripts/check_release.py` | New | Notes extraction, version, ancestry and eval-report checks |
| `forge/agent/evaluate.py`, `forge/cli.py`, `agent/schemas/eval_report.schema.json` | Changed | `cassettes` field in the eval report |
| `CHANGELOG.md`, `SECURITY.md`, `CONTRIBUTING.md`, `CODE_OF_CONDUCT.md` | New | Community files |
| `.github/ISSUE_TEMPLATE/*.yml`, `.github/pull_request_template.md` | New | Issue forms, PR template |
| `docs/RELEASE.md`, `docs/repo-settings.md` | New / Changed | Release steps, tag ruleset |
| `README.md` | Changed | Badges, links, next steps |
| `tests/unit/test_release.py` | New | AC-11 |

No file in the sabotage-gate matcher paths changes.

## Alternatives considered
| Option | Why not |
|---|---|
| One job with all permissions | Every step, including dependency code run by `uv` and the tests, would hold `contents: write` and could request an OIDC token |
| Publish the release directly from CI | A human reads the draft first (D-34); a bad tag then costs nothing public |
| `softprops/action-gh-release` | One more third-party action with `contents: write`; `gh` is already on the runner |
| Bump the version in this spec's PR | `uv.lock` is a matcher path, and `0.1.0` should not exist before the eval report |
| `cyclonedx-py` for the SBOM | Another dependency; `uv export` reads the same lockfile CI installs from |
