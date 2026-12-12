# Plan 012: Agent PR and issue creation, traces

## Approach
1. `forge/agent/github.py`: minimal REST client (`urllib`, token from `FORGE_BOT_TOKEN`, redacted in every error), `whoami`, Git Data API (`blobs`, `trees`, `commits`, `refs`), `pulls`, `issues`, `labels`. A `FakeGitHub` for tests replays recorded pairs.
2. `forge/agent/publish.py`: path guard (AC-3), base check (AC-4), body rendering with safe fences (AC-6, AC-8), trace assembly and checks (AC-9), PR or issue (AC-5, AC-7, AC-8).
3. `agent/templates/pr.md`, `agent/templates/issue.md`.
4. `forge/lint`: `DF060` check reading `agent/runs/`.
5. `forge agent pr` and `forge agent run` in `forge/cli.py`; README section with the bot setup.

## Modules and files
| Path | New/Changed | Responsibility |
|---|---|---|
| `forge/agent/github.py` | New | REST calls, token handling |
| `forge/agent/publish.py` | New | Guard, rendering, PR or issue |
| `agent/templates/` | New | PR and issue templates |
| `forge/lint/checks.py`, `codes.py` | Changed | `DF060` |
| `forge/cli.py` | Changed | `agent pr`, `agent run` |
| `.gitignore` | Unchanged | `agent/traces/` stays ignored; `agent/runs/` is committed by PRs |
| `tests/unit/test_agent_publish.py` | New | AC-1–AC-12 |

## Test approach
| Acceptance criterion | Test type | Location |
|---|---|---|
| AC-1, AC-2 | Fake API: non-bot login refused; token redaction | `test_agent_publish.py` |
| AC-3, AC-4 | Temporary repo with a spec 011 worktree | `test_agent_publish.py` |
| AC-5–AC-9 | Fake API request log and rendered bodies | `test_agent_publish.py` |
| AC-10 | Lint table test | `test_lint.py` |
| AC-11, AC-12 | CLI with stubs, `--dry-run` | `test_agent_publish.py` |

## Risks and mitigations
| Risk | Mitigation |
|---|---|
| Model text in the PR body pings people or renders tracking images | Fenced code blocks with a long enough fence (AC-6) |
| The token leaks into the trace or logs | Env only; redaction in errors; a test greps output and the committed trace (AC-9, AC-12) |
| An agent PR changes workflows or tooling | Path guard (AC-3), no Workflows permission (AC-2), CODEOWNERS, sabotage gate SB030 |
