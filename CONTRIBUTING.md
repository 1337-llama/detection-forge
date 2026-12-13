# Contributing

Thanks for helping. Detection Forge treats detections like code: every rule change is reviewed, tested against real telemetry in CI, and traced to a spec. This page covers how to set up, what a rule needs, and what CI will check.

## Ground rules

- **Fictional data only** in examples, issues and test inputs: `Example Corp`, `example.com`, RFC 5737 addresses (`192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24`), obviously fake credentials (`AKIAEXAMPLE…`).
- **Clean telemetry only.** Fixtures come from public datasets with a compatible license (for example `splunk/attack_data`, Apache-2.0) or from isolated lab captures. Never commit logs from a real environment.
- **Emulation is lab-only.** Use Atomic Red Team or similar public tests in an isolated lab. Don't contribute custom attack tooling or exploit code.
- **No personal information** in files, commit messages or PRs. Use the project handle `detection-forge` in a rule's `author` field.
- Follow the [code of conduct](CODE_OF_CONDUCT.md). Report vulnerabilities privately ([SECURITY.md](SECURITY.md)).

## Setup

```bash
uv sync                               # Python 3.11+
uv run python scripts/fetch_attack.py # pinned ATT&CK bundle into .cache/
uv run forge fixtures fetch           # fetch-on-demand fixtures into .cache/fixtures/
uv run pytest -q                      # unit and integration tests
```

The backend tier needs Docker; see the README quickstart.

## Adding or changing a rule

A rule PR needs all of these. CI checks every item marked ✓.

| | Requirement |
|---|---|
| ✓ | The rule is valid Sigma v2.1.0 under `rules/windows/<tactic>/`, with a new UUID `id`, `status: experimental`, `author: detection-forge`, and ATT&CK tags that exist in the pinned ATT&CK version (`forge lint`) |
| ✓ | It converts to every target (`forge convert`) |
| ✓ | It has a test file in `tests/cases/` with at least one true-positive case on a fixture with a provenance sidecar, and true-negative cases on the benign baseline (`forge cases check`, `forge test --require-coverage`) |
| ✓ | It doesn't narrow an existing rule or the test tooling without the maintainer's acknowledgement (sabotage gate, below) |
| | The PR says which capture the rule was written against and which one its TP uses. A TP on the same capture the rule was written from is allowed but must be marked *same capture* |

`status` moves past `experimental` only through the promotion rules in DESIGN.md §5.6. Agent-written rules start at `experimental`, and a rule whose only TP evidence is agent-written stays at **tagged** in coverage.

## What CI checks

| Check | Workflow | Blocks merge |
|---|---|---|
| Lint, convert, fast tier, coverage diff | `ci.yml` | Yes |
| Sabotage gate | `sabotage-gate.yml` | Yes |
| Backend tier (Elasticsearch) and differential tests | `backend.yml` (nightly, `backend-test` label, `pipelines/` changes) | No |

## The sabotage gate

A change that adds or widens a `filter` or `not` condition, narrows a rule, or touches the matching code and test tooling (for example `pipelines/`, `forge/convert.py`, `forge/testing.py`, `uv.lock`) is flagged. A flagged PR can't merge until the maintainer reviews the head commit and acknowledges it ([ADR-0007](docs/adr/0007-signed-acknowledgement-commit.md)). Only the maintainer can do that. Contributors and automation can't, so expect a flagged PR to wait for a maintainer review.

## Larger changes: specs first

New features follow `docs/WORKFLOW.md`. A change to `forge/` beyond a bug fix needs a spec in `specs/` with status `Ready` before implementation, and every design choice needs a reason and the alternatives considered. Open an issue first to discuss scope.

## Commits and pull requests

- Keep each PR to one concern, and link the spec or issue it implements.
- Fill in the PR template.
- Tests must pass locally (`uv run pytest -q`) before you ask for review.
