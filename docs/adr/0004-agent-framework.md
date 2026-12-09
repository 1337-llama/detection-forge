# ADR-0004: Agent framework (fixed pipeline on the plain SDK)

| Field | Value |
|---|---|
| Status | Proposed (accepted when the maintainer merges the design PR) |
| Date | 2026-12-09 |
| Design sections | DESIGN.md §4.4, §5.7, §8 |
| Requirements affected | FR-008–012, FR-016, NFR-004, NFR-005 |

## Context
The agent turns untrusted reports into rule PRs. It must be testable with recorded responses, cheap, easy to evaluate step by step, and resistant to prompt injection.

## Options considered
| Option | Pros | Cons | Fit with NFRs |
|---|---|---|---|
| A. Fixed four-step pipeline (extract → plan → author → validate) on the plain Anthropic SDK, behind a `ModelClient` interface | Each step has its own schema, test and metric; bounded cost; small dependency surface | Less flexible for unusual reports | Strong on NFR-004/005 |
| B. Free-form autonomous tool loop | Flexible | Hard to evaluate and bound; larger injection blast radius | Weak on NFR-004 |
| C. Agent framework (graph-orchestration libraries) | Built-in state, retries | Extra dependency and abstraction for a small pipeline; harder to record and replay | Medium |

## Decision
We will build option A. The default model is `claude-sonnet-5-5`; the model ID is recorded in every trace and can be changed per run.

## Consequences
- Steps are unit-testable with cassettes; the eval report scores each step.
- Adding another provider means implementing `ModelClient` only.
- Revisit if the authoring step needs open-ended tool use that the fixed loop can't express.
