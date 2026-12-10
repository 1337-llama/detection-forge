# Plan 003: CI workflow and PR comment

## Approach
`forge summarize` gathers lint and convert results into `summary.json`. `forge report` renders it to Markdown with strict input handling. The comment job uses `actions/download-artifact` with the run ID, runs `forge report` from a checkout of the base branch, resolves the PR with `GET /repos/{owner}/{repo}/pulls?state=open&head=<head_owner>:<head_branch>` and keeps the one whose `head.sha` equals `workflow_run.head_sha` (works for forks, where `workflow_run.pull_requests` is empty), and updates only a comment with the marker authored by `github-actions[bot]`.

## Modules and files
| Path | New/Changed | Responsibility |
|---|---|---|
| `forge/summary.py` | New | Build `summary.json` from lint findings and conversion results |
| `forge/report.py` | New | Validate, escape and render Markdown (AC-5, AC-6) |
| `forge/schemas/summary.schema.json` | New | Summary schema |
| `forge/cli.py` | Changed | `summarize`, `report` subcommands |
| `.github/workflows/ci.yml` | New | PR job (AC-1, AC-2, AC-7) |
| `.github/workflows/comment.yml` | New | `workflow_run` comment job (AC-3, AC-4) |
| `tests/unit/test_report.py` | New | Schema, size cap, escaping, malformed input |

## Interfaces and data structures
```json
{"version": 1, "commit": "<sha>", "lint": {"findings": [{"file": "", "code": "", "path": "", "message": ""}]},
 "convert": {"results": [{"rule_id": "", "target": "", "ok": true, "error": null}]}}
```
Comment marker: `<!-- detection-forge-summary -->`.

## Test approach
| Acceptance criterion | Test type | Test location |
|---|---|---|
| AC-1, AC-2, AC-8 | workflow lint (zizmor) + a test that parses workflow YAML for permissions and SHA pins | `tests/unit/test_workflows.py` |
| AC-3, AC-4, AC-4a, AC-4b | unit tests of a `resolve_pr` helper with fork and non-fork payloads; test that parses `comment.yml` (no checkout of PR ref); a demo PR | `tests/unit/test_comment_job.py`, `tests/unit/test_workflows.py` |
| AC-5, AC-6 | unit | `tests/unit/test_report.py` |
| AC-7 | job timing recorded in the PR | CI |

## Risks and mitigations
| Risk | Mitigation |
|---|---|
| `workflow_run` runs from the default branch, so changes can't be tested before merge | Unit tests on the workflow files; first real run checked right after merge |
| Artifact poisoning | AC-4–AC-6; schema validation before any use |
