# Detection Forge

> Detection engineering run like software engineering. Sigma rules in Git, every rule proven against real attack telemetry in CI, ATT&CK coverage that is measured instead of claimed, and an AI agent that turns threat reports into tested, reviewable detection PRs.

**Theme:** AI for Security · **Stage:** 0: Idea

## Documents
| Doc | Status | What it is |
|---|---|---|
| [IDEA.md](IDEA.md) | Draft | Problem, goals, scope, success metrics. **Start here and edit freely.** |
| [DESIGN.md](DESIGN.md) | Seeded skeleton | Repo layout, test format, agent loop, threat model, and spec backlog, to be finished section by section with Claude |
| [CLAUDE.md](CLAUDE.md) | Active | Project context and guardrails for Claude |

## The core idea in one picture

```
threat report ──► AI agent ──► rule + fixtures ──► CI: lint → convert → test → coverage ──► human review ──► merge
                       ▲                                    │
                       └──────── failures fed back ─────────┘
```

## Next steps
1. Edit `IDEA.md`: choose the MVP technique focus and add maintainer notes from your detection experience.
2. Ask Claude to stress-test the idea (prompt in [docs/WORKFLOW.md](docs/WORKFLOW.md#stage-0-idea)).
3. Start the design at §1–§2 (Requirements).
4. Early ADRs to write: **fixture format (native vs. normalized)** and **fast-tier evaluation engine**.

## Origin
This project started in the maintainer's idea hub and moved here with its history. The shared workflow (`docs/WORKFLOW.md`), templates (`templates/`), and hard rules (`CLAUDE.md`) were copied over so this repo stands on its own.
