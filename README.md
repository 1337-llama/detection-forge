# Detection Forge

> Detection engineering run like software engineering. Sigma rules in Git, every rule proven against real attack telemetry in CI, ATT&CK coverage that is measured instead of claimed, and an AI agent that turns threat reports into tested, reviewable detection PRs.

**Theme:** AI for Security · **Stage:** 3: Build

## Documents
| Doc | Status | What it is |
|---|---|---|
| [IDEA.md](IDEA.md) | Ready for design | Problem, goals, MVP focus, stress test, success metrics |
| [DESIGN.md](DESIGN.md) | Approved (v1.2) | Requirements, architecture, threat model, AI design, milestones and spec backlog. Decisions in [docs/adr](docs/adr/) |
| [CLAUDE.md](CLAUDE.md) | Active | Project context and guardrails for Claude |

## The core idea in one picture

```
threat report ──► AI agent ──► rule + fixtures ──► CI: lint → convert → test → coverage ──► human review ──► merge
                       ▲                                    │
                       └──────── failures fed back ─────────┘
```

## Quickstart
```bash
uv sync                               # Python 3.11+
uv run python scripts/fetch_attack.py # pinned ATT&CK bundle into .cache/
uv run forge lint                     # lint rules/ (exit 0 clean, 1 findings, 2 config error)
uv run forge convert                  # ES|QL, SPL and SQLite queries into build/queries/
uv run forge fixtures fetch           # fetch-on-demand fixtures into .cache/fixtures/
uv run forge cases check              # validate test cases, fixtures and provenance
uv run forge test --require-coverage  # run TP/TN cases in in-memory SQLite (fast tier)
uv run pytest -q
```

## Next steps
1. Spec [006](specs/006-seed-rules/spec.md): benign baseline, TP/TN fixtures and cases for the seed rules (until it lands, `forge test --require-coverage` reports coverage gaps for the five seed rules).
2. Specs 007 onward toward v0.1 (see `DESIGN.md` §15).

## Origin
This project started in the maintainer's idea hub and moved here with its history. The shared workflow (`docs/WORKFLOW.md`), templates (`templates/`), and hard rules (`CLAUDE.md`) were copied over so this repo stands on its own.
