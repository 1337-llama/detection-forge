<!-- forge agent pr template (spec 012 AC-6). $placeholders are filled by code; every model- or
report-derived value arrives already inside a fenced code block. -->
## Agent proposal: $count rule(s) for $techniques

Drafted by `forge agent` (run `$run_id`). **This is a proposal.** CI decides whether it passes, and a
CODEOWNER decides whether it merges. Every rule is `experimental`.

> [!IMPORTANT]
> The only true-positive evidence for these rules is synthetic events the agent wrote
> (`fixtures/synthetic/agent/`, `origin: agent`). Coverage counts them as `tagged`, not `tested`,
> until a person adds non-synthetic TP evidence (DESIGN.md D-24).

### Source report
$report

### Rules
$rules

### Not drafted
$skipped

### Run
| Field | Value |
|---|---|
| Model | `$model` |
| Prompt versions | $prompts |
| Cost | USD $cost of USD $budget |
| Trace | `$trace` on this branch |
