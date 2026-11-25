# Instructions for Claude: Detection Forge

Read the root `CLAUDE.md` first. Its hard rules apply here.

## Current stage
**Stage 0: Idea.** The maintainer is editing `IDEA.md`. Next comes the design (`DESIGN.md`), following `docs/WORKFLOW.md`. **No implementation code yet.**

## Project context
Detection-as-code: Sigma rules in Git, TP/TN tests against real telemetry in CI, honest ATT&CK coverage layers, and an AI agent that turns threat reports into tested detection PRs.

## Domain guardrails
- **CI decides pass/fail, not the model.** Agent output is a proposal. It is never auto-merged, and agent rules always start as `experimental`.
- **Guard against circularity.** Treat any design where the agent writes both a rule and the only evidence that the rule works as a defect. Keep the fixture-provenance and promotion rules in DESIGN.md §5.6.
- **Watch for detection sabotage.** Any change that adds or widens a `filter` / `not` condition deserves explicit scrutiny in design and review tooling.
- **Emulation is lab-only.** Use Atomic Red Team or similar public tests in isolated labs only. Don't write custom attack tooling.
- **Use accurate identifiers.** Validate ATT&CK technique IDs against ATT&CK data. Don't invent Sigma modifiers or pySigma backend names; mark unsure ones `VERIFY:`.
- **Use only clean telemetry.** Never commit logs from real environments. Fixtures come from public datasets (with licenses checked) or lab captures.
- **Use a project handle in the rule `author` field**, never a personal name.

## Useful references
Sigma spec + pySigma · MITRE ATT&CK / Navigator · Atomic Red Team · OTRF Security-Datasets · Splunk attack_data
