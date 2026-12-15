# Detection Forge: Design Document

## Document control
| Field | Value |
|---|---|
| Status | **Approved** (maintainer approved by merging PR #2 on 2026-12-09) |
| Version | 1.19 |
| Last updated | 2026-12-13 |
| Idea brief | [IDEA.md](IDEA.md) (Ready for design) |
| Reviewers | Staff detection engineer, platform/CI engineer, ML engineer (roles; see §16) |

### Change history
| Version | Date | Summary |
|---|---|---|
| 0.1 | 2026-11-25 | Initial skeleton with seeded repo layout, test format, agent loop, and threat model starters |
| 1.0 | 2026-12-09 | All sections written; MVP narrowed to Windows credential access; decisions proposed in ADR-0001 to ADR-0005; VERIFY items resolved; self-review in §16 |
| 1.19 | 2026-12-15 | §11, §12, §14: the maintainer chose not to spend on the model API for v0.1, so the release ships the eval harness without a live report, says so in its notes, and M4's exit criterion changes to match (D-35, amends spec 017 AC-4) |
| 1.18 | 2026-12-13 | §11, §14, §15: spec 017 written; the v0.1 release is built from a maintainer-pushed tag into a draft release with checksums, a CycloneDX SBOM and (once public) provenance attestations; a person publishes it (D-34) |
| 1.17 | 2026-12-13 | §5.6, §8.4, §14, §15: spec 013 written; benchmark labels come from ATT&CK relationship references with code-driven selection (D-30); reports are pinned by hash and never committed (D-31); held-out fixtures are `splunk/attack_data` pointers cached outside the repository, and isolation is a sparse worktree now that there is no container (D-32, amends §5.6); metrics are micro-averaged with Wilson intervals (D-33) |
| 1.16 | 2026-12-12 | §14: the maintainer chose the GitHub App identity for the agent; `forge agent` mints the App's installation token itself with `cryptography` (D-29, spec 012 AC-13) |
| 1.15 | 2026-12-12 | §14: D-26 amended after spec 012 T1; fine-grained tokens can't reach a personal repository the bot only collaborates on, so a GitHub App installation token limited to this repository is accepted too |
| 1.14 | 2026-12-12 | §14, §15: spec 012 written; the agent acts through a dedicated bot account's fine-grained token checked against `forge-bots.txt` (D-26); commits go through the Git Data API with no git credentials (D-27); each agent PR commits its trace and lint enforces it with DF060 (D-28) |
| 1.13 | 2026-12-12 | §4.4, §5.4, §8.1, §14, §15: spec 011 written; planning is code only (D-22); authoring is a tool-less structured call per behavior with code-side writes (D-23); agent-synthetic-only TP evidence stays at `tagged` (D-24, amends D-12); validation runs in-process without a container (D-25) |
| 1.12 | 2026-12-11 | §5.5, §14: the maintainer decided D-15; the solo-maintainer gate path is a signed, empty acknowledgement commit at the head, checked against a key list on the base commit ([ADR-0007](docs/adr/0007-signed-acknowledgement-commit.md)) |
| 1.11 | 2026-12-10 | §6.3, §8.2, §14, §15: spec 010 written; extraction is one tool-less call with code-side fetch (D-18), server-side refusal fallback (D-19), quote normalization (D-20), code-computed detectability and log-source vocabulary (D-21) |
| 1.10 | 2026-12-10 | §5.5, §6.1, §14, §15: spec 009 written; author acknowledgement replaces the signed-commit solo path (D-15); gate runs base tooling (D-16); promotion requires coverage level 3 (D-17) |
| 1.9 | 2026-12-10 | §5.4, §11, §14, §15: spec 008 written; coverage level rules (D-12), fast-tier results only (D-13), Pages publishing deferred (D-14) |
| 1.8 | 2026-12-10 | §5.3, §15: spec 007 written; ADR-0006 (case-insensitive ES\|QL) proposed with spike results; §16: spec 009 must flag status moves to unsupported/deprecated |
| 1.7 | 2026-12-10 | §5.2: no project field-mapping pipeline (spec 004) |
| 1.6 | 2026-12-10 | §15: specs 004–006 written |
| 1.5 | 2026-12-09 | §5.3: case-insensitive matching requirement for specs 005/007 (PR #6 review) |
| 1.4 | 2026-12-09 | §15: spec 004 owns the project field-mapping pipeline |
| 1.3 | 2026-12-09 | §5.1: ATT&CK bundle read with the standard library (spec 001 build) |
| 1.2 | 2026-12-09 | Approved by the maintainer; ADRs accepted |
| 1.1 | 2026-12-09 | Review fixes: held-out fixture isolation, label-actor check, wider sabotage check, CI permissions, citations, decisions for maintainer confirmation |

> **How to use this document:** it follows [docs/WORKFLOW.md](docs/WORKFLOW.md) Stage 1. Specs in `specs/` trace to the FR/NFR IDs here. If building shows the design is wrong, change this document or supersede an ADR first.

---

## 1. Context and scope

### 1.1 Background
**Sigma** is a vendor-neutral YAML format for log-based detection rules. The baseline is **Sigma specification v2.1.0** ([tag `v2.1.0`](https://github.com/SigmaHQ/sigma-specification/tree/v2.1.0)); correlation rules and filters were added in v2.0 and refined in v2.1.0 ([change notes](https://github.com/SigmaHQ/sigma-specification/blob/main/other/version-2.0-2.1.md)). **pySigma** (2.x) converts Sigma rules into backend query languages through *backends* and *processing pipelines*. **MITRE ATT&CK** gives technique IDs that rules are tagged with (`attack.t1003.001`); the baseline is **ATT&CK Enterprise v20.1**, read from the `mitre-attack/attack-stix-data` STIX bundle. **ATT&CK Navigator** shows coverage from a JSON layer (**layer format v4.5**). **Atomic Red Team** provides small tests that emulate single techniques.

Detection Forge combines these into a CI-driven pipeline and adds an AI authoring agent that is held to the same pipeline.

### 1.2 Scope
- **MVP (v0.1):** Windows only, **Credential Access (TA0006)**, about 15 rules on two log sources: Sysmon (`windows/process_creation`, `windows/process_access`, `windows/registry_*`, `windows/file_*`) and the Windows Security log (`windows/security`, for example 4662, 4768, 4769).
- **v0.2:** Linux persistence on auditd, lab automation, backtesting, OpenSearch as a second execution backend.
- **Later:** cloud log sources (CloudTrail, Entra ID).

Seed technique list (IDs checked against ATT&CK v20.1): T1003.001 LSASS Memory, T1003.002 Security Account Manager, T1003.003 NTDS, T1003.004 LSA Secrets, T1003.006 DCSync, T1558.003 Kerberoasting, T1558.004 AS-REP Roasting, T1555.003 Credentials from Web Browsers, T1555.004 Windows Credential Manager, T1552.001 Credentials In Files, T1552.002 Credentials in Registry, T1552.006 Group Policy Preferences, T1649 Steal or Forge Authentication Certificates.

### 1.3 Glossary
| Term | Definition |
|---|---|
| Fixture | A JSONL file of log events used as test input, with a provenance sidecar (`lab`, `public-dataset`, `synthetic`) |
| TP / TN case | A test asserting that a rule *does* / *does not* match a fixture |
| Benign baseline | A shared, agent-read-only set of benign fixtures used for TN cases |
| Fast tier | Rule converted with the pySigma SQLite backend and run on in-memory SQLite (ADR-0002) |
| Backend tier | Rule converted to ES\|QL and run on Elasticsearch in Docker (ADR-0003) |
| Differential test | The same case run in both tiers; any disagreement fails |
| Tagged / tested / validated | Coverage levels: a rule carries the tag / has a passing TP / has a passing TP on non-synthetic telemetry |

---

## 2. Requirements

### 2.1 Functional requirements
| ID | Requirement | Priority | Source |
|---|---|---|---|
| FR-001 | `forge lint` shall validate rules against the Sigma v2.1.0 JSON schema and project conventions (§5.1), and validate every `attack.*` tag against the pinned ATT&CK bundle. | MVP | G1 |
| FR-002 | `forge convert` shall convert each rule with every configured backend and pipeline (ES\|QL, Splunk SPL, SQLite), failing on any error. | MVP | G2 |
| FR-003 | `forge test` shall run every rule's TP/TN cases in the fast tier and report per-case results as JUnit XML. | MVP | G1 |
| FR-004 | `forge test --backend elastic` shall load fixtures into an ephemeral Elasticsearch index and run the converted ES\|QL queries. | MVP | G1, G2 |
| FR-005 | CI shall fail when any rule lacks ≥1 TP and ≥1 TN case, when any TN case does not use the benign baseline, or when any case fails. | MVP | G1, R1 |
| FR-006 | `forge coverage` shall produce an ATT&CK Navigator v4.5 layer with three levels (tagged, tested, validated), a Markdown summary, and a diff against a base ref. | MVP | G3 |
| FR-007 | CI shall post or update one PR comment summarizing lint, conversion, test results, coverage changes, and sabotage-check findings. | MVP | G1, G3 |
| FR-008 | The agent shall accept a threat report as text or URL and produce structured TTP extraction (§6.3) in which every behavior carries an evidence quote found verbatim in the report. | MVP | G4 |
| FR-009 | The agent shall check existing coverage and available log sources, and propose rules only for gaps or improvements. | MVP | G4 |
| FR-010 | The agent shall iterate draft → lint → convert → test until it passes, or until it reaches an iteration (default 5) or cost budget. | MVP | G4 |
| FR-011 | The agent shall open a PR using the agent PR template (rationale, ATT&CK IDs, fixture provenance, FP considerations, trace link), or an issue with its extraction when it fails (§8.5). | MVP | G4 |
| FR-012 | Agent-created rules shall always have `status: experimental`, and agent-created fixtures shall always have provenance `synthetic`. | MVP | G4, R1 |
| FR-013 | Lab automation shall run selected Atomic Red Team tests and export captured events as fixtures with provenance. | Later | G5 |
| FR-014 | `forge backtest` shall run rules against a benign baseline and report hit counts as an FP estimate. | Later | G1 |
| FR-015 | `forge mutate` shall generate attack variants of TP fixtures and report rule robustness. | Later | G1 |
| FR-016 | `forge agent eval` shall score the agent against a labeled benchmark set and write a versioned report (§8.4). | MVP | G6 |
| FR-017 | `forge sabotage-check` shall flag any change to a rule's `detection` or `logsource` that is not purely additive, any status move to `deprecated`/`unsupported`, and any rule deletion or rename; CI shall block a flagged PR until a CODEOWNER other than the bot account has approved the PR's current head commit. | MVP | T-02 |
| FR-018 | Rule promotion from `experimental` to `test` shall be rejected by lint unless a test report produced from the same commit shows ≥1 passing TP case on a non-synthetic fixture. | MVP | R1 |
| FR-019 | `forge test --differential` shall run each case in both tiers and fail on any disagreement. | MVP | G2, stress test |

### 2.2 Non-functional requirements
| ID | Category | Requirement | Measure |
|---|---|---|---|
| NFR-001 | Speed | Fast-tier CI job (lint, convert, fast tests, coverage) finishes in under 3 minutes for 50 rules | CI job timing, tracked per run |
| NFR-002 | Reproducibility | The same commit produces byte-identical test reports (excluding timestamps) and coverage layers | Two runs compared in CI weekly |
| NFR-003 | Security | Agent runs and PR jobs have no access to secrets; agent runs cannot modify `.github/`, `pipelines/`, `forge/`, or `tests/benign/`, and cannot read `agent/eval/heldout/` | Path-guard check in CI + CODEOWNERS + `pull_request` trigger only + a test that the agent container cannot open held-out files |
| NFR-004 | Cost | Agent cost per report ≤ a configured budget (default USD 1.00); runs stop when it is reached | Token accounting in the trace |
| NFR-005 | Traceability | Every agent PR links to a stored trace of prompts, tool calls, outputs, model ID, and cost | PR template check in CI |
| NFR-006 | Portability | The backend tier runs locally with one `docker compose up` on a 8 GB RAM machine | Quickstart run in CI nightly |
| NFR-007 | Backend run time | Backend tier finishes in under 15 minutes for 50 rules | Nightly job timing |
| NFR-008 | Licensing | Every committed fixture has a license compatible with redistribution recorded in its sidecar; others are pointers | Lint on `provenance.yml` |

### 2.3 Resolved questions
| Question | Answer | Reason |
|---|---|---|
| MVP focus | Windows credential access | One coherent story, two log sources, plentiful public telemetry (IDEA.md "MVP focus") |
| Sigma baseline | Spec v2.1.0 | Latest release tag at design time; includes filters, which the sabotage check needs |
| Backend tier in the CI budget? | No. Fast tier on every PR; backend tier nightly, on the `backend-test` label, and on any PR that touches `pipelines/` | Keeps NFR-001 while still testing field-mapping changes before merge |
| Agent as Action or CLI? | Local CLI (`forge agent run`) in v0.1; a `workflow_dispatch` Action in v0.2 | A CLI is easier to sandbox and evaluate; an Action needs an API key in CI, which widens T-03 |

---

## 3. Users and use cases

| ID | Actor | Flow | Requirements |
|---|---|---|---|
| UC-01 | Detection engineer | Adds a rule, a TP fixture and a TN case; opens a PR; CI runs lint, convert, fast tests and coverage and comments the result | FR-001–007 |
| UC-02 | Detection engineer | Renames a field in the Sysmon pipeline; differential and backend tests on the PR show three rules now miss their TP cases | FR-004, FR-019 |
| UC-03 | Threat intel analyst | Runs `forge agent run --report <url>`; gets a PR covering two new techniques, or an issue explaining why it couldn't | FR-008–012 |
| UC-04 | SOC manager | Opens the coverage summary on `main` and sees tagged vs. tested vs. validated per technique, and the change since last month | FR-006 |
| UC-05 | Reviewer | Sees a PR that narrows a rule; CI blocks it, lists the TP cases to check, and unblocks after the CODEOWNER approves the head commit | FR-017 |
| UC-06 | Maintainer | Promotes a rule to `test`; lint refuses because its only TP fixture is synthetic | FR-018 |
| UC-07 | Purple team (v0.2) | Runs an Atomic test in the lab; captured telemetry becomes a new `lab` fixture | FR-013 |

---

## 4. Architecture

### 4.1 System context

```mermaid
flowchart LR
  CTI(["Threat report<br/>(untrusted)"]) --> AG
  subgraph Repo["Git repository"]
    RU["rules/"]
    TE["tests/ + fixtures/"]
    BL["tests/benign/ (agent read-only)"]
    PI["pipelines/"]
  end
  subgraph Agent["Authoring agent (local container, no network except model API)"]
    AG["Fixed pipeline:<br/>extract → plan → author → validate"]
    TL["Tools: attack_lookup · coverage_lookup<br/>write_rule · write_fixture · run_forge"]
  end
  subgraph CI["CI (GitHub Actions, pull_request trigger, no secrets)"]
    LI["lint + sabotage-check"] --> CO["convert"] --> FT["fast tier (SQLite)"] --> CV["coverage"]
    BT["backend tier (Elasticsearch)<br/>nightly · label · pipelines/ changes"]
  end
  AG <--> TL
  TL -->|reads| Repo
  AG -->|branch + PR via bot token| CI
  Repo --> CI
  CV --> NAV[("Navigator layer + PR comment")]
  Human(["Reviewer / CODEOWNER"]) -->|approve / label| Repo
```

### 4.2 Components
| Component | Responsibility | Detailed in |
|---|---|---|
| `forge` CLI (Python package) | lint, convert, test, coverage, sabotage-check, agent commands | §5.1–5.5 |
| Rule set | Sigma YAML under `rules/windows/credential_access/` | §5.1 |
| Tests and fixtures | Case files, fixture JSONL, provenance sidecars, benign baseline | §5.6, §6.2 |
| Pipelines | pySigma processing pipelines and the Elasticsearch index template | §5.3 |
| CI workflows | Fast job on every PR, backend job on triggers, coverage publish on `main` | §11 |
| Authoring agent | Fixed four-step pipeline with an LLM inside steps 1–3 | §5.7, §8 |
| Eval harness | Benchmark set, held-out fixtures, scoring | §8.4 |

### 4.3 Repository layout
```
detection-forge/
├── rules/windows/credential_access/<slug>.yml  # pure Sigma
├── tests/cases/<rule-id>.yml                   # test cases (§6.2)
├── tests/benign/                               # benign baseline fixtures (agent read-only)
├── fixtures/<source>/<name>.jsonl              # events
├── fixtures/<source>/<name>.provenance.yml     # sidecar
├── fixtures/pointers/<name>.yml                # fetch-on-demand pointers (ADR-0005)
├── pipelines/                                   # pySigma pipelines + ES index template
├── forge/                                       # Python package + CLI
├── agent/                                       # prompts, schemas, eval/benchmarks
│   └── eval/heldout/                            # pointers to held-out fixtures (never mounted into the agent)
├── coverage/                                    # generated (CI artifact, published from main)
├── docs/adr/
└── .github/workflows/
```

### 4.4 Agent pipeline

```mermaid
sequenceDiagram
  participant U as Analyst
  participant P as Pipeline
  participant L as LLM
  participant T as Forge tools
  participant G as GitHub
  U->>P: report URL / text
  P->>T: fetch + sanitize (untrusted)
  P->>L: 1. extract behaviors (JSON schema)
  P->>P: check quotes appear verbatim; validate ATT&CK IDs
  P->>T: coverage_lookup + log source check
  P->>P: 2. plan in code: gaps below tested with a supported log source (D-22)
  loop until pass or budget exhausted
    P->>L: 3. author rule + synthetic fixtures
    P->>T: run_forge(lint, convert, test)
    T-->>P: errors / failures
  end
  P->>G: 4. open PR (template + trace) or issue on failure
  G->>G: CI runs independently
```

---

## 5. Detailed design

### 5.1 Rule conventions and lint (FR-001, FR-018)
- Required fields: `id` (UUID v4), `title`, `status`, `description`, `references`, `author` (project handle `detection-forge`, never a personal name), `date`, `tags` (≥1 `attack.tNNNN[.NNN]` that exists in the pinned ATT&CK bundle, plus the tactic tag `attack.credential-access`), `logsource`, `detection`, `falsepositives`, `level`.
- File name: `<slug>.yml`, slug derived from the title; one rule per file.
- Lifecycle: `experimental` (agent or new) → `test` (≥1 passing TP on non-synthetic telemetry, reviewed) → `stable` (no FP reports for 30 days and backtest hits recorded, v0.2).
- Lint stages: YAML parse → Sigma v2.1.0 JSON schema → pySigma rule parse → project conventions → ATT&CK tag check → promotion check (FR-018, which reads the test report produced from the same commit) → regex safety check (T-04: reject nested quantifiers, quantified groups with overlapping alternatives such as `(a|a)+`, and patterns longer than 512 characters; a heuristic, with query timeouts as the backstop).
- The ATT&CK bundle is pinned by version and SHA-256 in `forge/data/attack.lock` and read directly from the STIX JSON with the standard library (only active `attack-pattern` IDs are needed, so `mitreattack-python` is not required for lint).

### 5.2 Conversion (FR-002)
- Backends: `pySigma-backend-elasticsearch` (`ESQLBackend` in `sigma.backends.elasticsearch`, 2.2.1), `pysigma-backend-splunk` (SPL), `pySigma-backend-sqlite` (fast tier).
- Pipelines: `sysmon` then `windows-logsources` (from `pysigma-pipeline-sysmon` and `pysigma-pipeline-windows`) for log source routing. No project field-mapping pipeline is needed: fixtures keep native field names (ADR-0001), and those two pipelines produce exactly the `Channel` and `EventID` conditions that fixtures carry (spec 004 AC-9).
- Conversion runs per rule × backend; output is cached by rule hash + pipeline hash so unchanged rules are not reconverted.
- pySigma and the backends are LGPL; they are used as unmodified Python dependencies, which is compatible with this project's Apache-2.0 license.

### 5.3 Test tiers (FR-003, FR-004, FR-019)
**Fast tier (ADR-0002).** For each case: create an in-memory SQLite database, load the fixture JSONL into a table with one column per field, register the backend's runtime functions (REGEXP, CIDR) with `register_sqlite_functions` and `register_cidr` from `sigma.backends.sqlite.runtime` (present in `pySigma-backend-sqlite` 2.3.0), run the converted query, count rows, and compare with `expect`.

**Backend tier (ADR-0003).** Elasticsearch single node in Docker Compose. Per run: create an index per fixture from the project index template (`pipelines/es_index_template.json`), bulk-load events, refresh, run each converted ES\|QL query through the `_query` API, compare counts, delete the indices.

**Case sensitivity.** Sigma matching is case-insensitive, but the ES\|QL and SQLite queries from spec 002 compare strings case-sensitively, unlike SPL. For example, a lowercase `system32` in real Sysmon data would slip past the exact-path LSASS filter, and `GrantedAccess` may be uppercase. Specs 005 and 007 must make both tiers match case-insensitively. The fast tier uses `COLLATE NOCASE` columns (spec 005); the backend tier's mechanism is decided in [ADR-0006](docs/adr/0006-case-insensitive-esql.md). A differential test with mixed-case fixtures proves it.

**Differential test (FR-019).** Every case runs in both tiers on backend runs. A disagreement fails the run and names the rule, case, and both counts. This catches field-mapping and case-sensitivity mistakes that a single engine hides.

### 5.4 Coverage generator (FR-006)
- Parse `attack.t*` tags into a technique set. For each technique compute: `tagged` (any rule), `tested` (a rule with a passing TP), `validated` (a passing TP on a non-synthetic fixture).
- Emit a Navigator **v4.5** layer for domain `enterprise-attack`, ATT&CK version 20, with scores 1/2/3 and a three-color gradient, plus `coverage/summary.md` and a diff against the base ref (techniques that gained or lost a level).
- Output is deterministic: sorted techniques, no timestamps in the layer body (NFR-002).
- Level rules (D-12, spec 008): only rules not `unsupported`/`deprecated` count; `tested` also needs no failing case on the rule; `validated` needs every fixture of a passing TP case to be `lab` or `public-dataset` (pointers stop at `tested`). Sub-techniques are scored at their own ID with no roll-up to the parent. Levels come from fast-tier results only (D-13). A TP case whose fixtures are all agent-written (path under `fixtures/synthetic/agent/` or `origin: agent`) counts only as `tagged` (D-24, spec 011).

### 5.5 Sabotage check (FR-017)
- Compare old and new versions of every changed rule using pySigma's parsed form. A change is **purely additive** only if it adds a new selection joined by `or`, adds values to a positive selection, or adds references/metadata. Everything else in `detection` or `logsource` is flagged, including: a new `not` branch or filter; values added to a filter; values removed from a selection; a field added to a selection (an extra AND); a tighter modifier (`contains` → `startswith`/`endswith`/exact, adding `|all`); `1 of` → `all of`; any `logsource` change.
- Also flagged: status moves to `deprecated`/`unsupported`, rule file deletion, and rename (matched by `id`).
- On any flag the job fails and the PR comment lists the flagged rules and their TP cases. It passes only when the GitHub reviews API shows an approval on the **current head SHA** from a CODEOWNER of `rules/` who is not the bot account. A new push changes the head SHA, so approval must be renewed; no label or bot-writable state can bypass it.
- **Solo-maintainer PRs (D-15, [ADR-0007](docs/adr/0007-signed-acknowledgement-commit.md)).** GitHub does not let a PR author approve their own PR, so a flagged PR opened by the maintainer can't get that approval. For this case the gate also passes when the **head commit** is an empty commit whose message starts with `sabotage-check: acknowledged`, with a verified signature from a key listed for a non-bot CODEOWNER in `.github/forge-signers.txt` on the base commit, authored and committed by that CODEOWNER. Commits made through the GitHub web UI or API are signed by GitHub's `web-flow` key, which is never listed, so neither the agent's bot account nor an AI session using the maintainer's token can produce one. Any later push moves the head and voids it. The gate records which path it took in the PR comment, and the rule is revisited if a second maintainer joins.
- **Trusted checker (D-16).** The gate runs the base commit's `forge sabotage-check` against the PR tree, so a PR that edits `forge/` is judged by the code it replaces. Evidence changes are flagged too: deleted or changed TP cases, raised TN `max_hits`, edited fixtures or sidecars, and new `lab`/`public-dataset` sidecars (spec 009).

### 5.6 Fixtures, provenance and anti-circularity (R1, FR-005, FR-012, FR-018)
- Fixture format: JSONL, one Windows event per line, flat native field names (ADR-0001). Importers in `forge/importers/` convert each public source's export shape into this format.
- Sidecar `provenance.yml`: `source` (`lab` | `public-dataset` | `synthetic`), `origin` (dataset and file, Atomic test GUID, or `agent`), `license` (SPDX ID), `retrieved_at`, `sha256` of the JSONL, `trimmed_from` (original file hash, when excerpted).
- Storage (ADR-0005): excerpts from Apache-2.0 or MIT-licensed sources are committed (≤ 1 MB per file). Sources with unclear licenses, including OTRF Security-Datasets (its LICENSE file says MIT but its README says GPL-3.0), are stored as pointers with URL + SHA-256 and fetched by `forge fixtures fetch` into a cache before tests.
- Rules: TP cases may use any provenance, but promotion needs non-synthetic TP (FR-018). TN cases must include ≥1 fixture from `tests/benign/` (FR-005). The agent can't write to `tests/benign/` (NFR-003).
- Benign baseline v1: benign Windows activity from public datasets, each file labeled with why it is benign. Minimum before M2 exits: ≥ 1,000 Sysmon events covering process creation and process access, and ≥ 500 Security-log events including 4624, 4662, 4768 and 4769.
- **Held-out fixtures (eval only):** listed as pointers in `agent/eval/heldout/` and fetched only by `forge agent eval` into a cache outside the repo. There is no agent container (D-25), so isolation is a code property (D-32): the authoring worktree is sparse without `agent/eval/`, held-out data is loaded only after authoring finishes, and a test with canary values and an audit hook on file opens checks that no extract or author step reads it (NFR-003).

### 5.7 Agent tools
| Tool | Purpose | Safety notes |
|---|---|---|
| `fetch_report` | Download a URL or read text; convert HTML to text | Output is **untrusted**: active content stripped, wrapped in delimiters, never executed; max 200 KB |
| `attack_lookup` | Technique metadata from the pinned ATT&CK bundle | Read-only, local data |
| `coverage_lookup` | Existing rules and coverage level per technique | Read-only |
| `write_rule` / `write_fixture` | Write files in a scratch worktree | Called by code, not the model (D-23). Path allowlist: `rules/<tactic dir>/agent_*`, `tests/cases/agent_*`, `fixtures/synthetic/agent/` only; add-only |
| `run_forge` | lint / convert / fast test | Called by code, in-process on the worktree; no model-written code runs (D-25); no network needed |
| `open_pr` / `open_issue` | Create a branch + PR, or an issue | Fine-grained bot token: contents + pull requests on this repo only; no workflow scope |

---

## 6. Interfaces and data model

### 6.1 CLI
```
forge lint [paths] [--promotion-report <tests.json>]
forge convert [--backend esql|splunk|sqlite] [--rule <id>]
forge test [--backend fast|elastic] [--differential] [--rule <id>] [--junit out.xml]
forge coverage --out coverage/ [--diff <ref>]
forge sabotage-check --base <ref>
forge sabotage-gate --report <file> --repo <owner/name> --pr <n> --head-sha <sha>
forge fixtures fetch | import --source <name> <file>
forge agent run --report <url|file> [--dry-run] [--budget 1.00] [--max-iterations 5]
forge agent eval --set agent/eval/benchmarks/v1 [--model <id>]
forge backtest --baseline <name>        # v0.2
forge mutate --rule <id>                # v0.2
```
Exit codes: 0 success, 1 check failures, 2 usage or configuration error, 3 infrastructure error (for example Elasticsearch unreachable).

### 6.2 Test case format
```yaml
rule: 3b1f6c7e-0000-4000-8000-000000000001
cases:
  - name: LSASS access with full rights from a non-system binary
    type: true_positive
    fixture: fixtures/attack_data/t1003_001_lsass_access.jsonl
    expect: { min_hits: 1 }
  - name: Defender scan touching LSASS
    type: true_negative
    fixture: tests/benign/windows_defender_scan.jsonl
    expect: { max_hits: 0 }
```
Schema in `forge/schemas/test_case.schema.json`. `type` ∈ {`true_positive`, `true_negative`}; `expect` holds `min_hits`, `max_hits`, or both.

### 6.3 Agent extraction schema
```json
{
  "report": {"title": "…", "url": "…", "retrieved_at": "…", "sha256": "…"},
  "behaviors": [
    {
      "summary": "Dumps LSASS memory using comsvcs.dll MiniDump via rundll32",
      "attack": ["T1003.001"],
      "evidence_quote": "…exact text from report…",
      "log_sources": ["windows/process_creation", "windows/process_access"],
      "detectable_with_current_sources": true,
      "confidence": 0.85
    }
  ]
}
```
Mechanical checks: each `evidence_quote` (15 to 500 characters) must appear in the normalized report text (NFKC, ASCII quotes and dashes, collapsed whitespace; D-20); each `attack` ID must exist in the pinned bundle; each log source must be in the vocabulary; behaviors that fail are dropped and logged in `dropped[]`. `detectable_with_current_sources` is computed by code from `pipelines/forge.yml`, not taken from the model (D-21). The output also records the served `model` and `prompt_version` (spec 010).

### 6.4 Agent trace record
JSONL, one record per step: `run_id`, `step`, `model`, `input_tokens`, `output_tokens`, `cost_usd`, `tool_calls`, `outputs`, `errors`. Committed with the PR under `agent/runs/<run_id>.jsonl` and checked by lint code DF060 (NFR-005, D-28).

---

## 7. Security and threat model

### 7.1 Assets
Rule set integrity (a malicious rule can **blind** the SOC) · CI and the bot token · benign baseline integrity · agent API key and budget · lab environment (v0.2).

### 7.2 Trust boundaries
B1 threat report → agent · B2 agent → repository (bot token) · B3 PR → CI · B4 public datasets → fixtures · B5 dependencies → `forge` · B6 lab → host (v0.2).

### 7.3 Threats
| ID | Boundary | STRIDE | Threat | Mitigation |
|---|---|---|---|---|
| T-01 | B1 | Tampering | Prompt injection in a report steers the agent (for example "add an exclusion for powershell.exe") | Untrusted-content delimiting; fixed pipeline with schema-validated outputs; verbatim-quote check; sabotage check (FR-017); human review; MCP Bulwark in v0.2 |
| T-02 | B2/B3 | Tampering | A rule with a broadened filter suppresses real detections (**detection sabotage**) | FR-017 blocking check, CODEOWNERS on `rules/`, TP regression on all existing fixtures |
| T-03 | B3 | Elevation | A PR modifies workflows or tooling to exfiltrate secrets or weaken checks | `pull_request` trigger only (never `pull_request_target`); read-only `permissions:` per job (§11); comment posting split into a `workflow_run` job that never runs PR code; path guard + CODEOWNERS on `.github/`, `forge/`, `pipelines/`, `tests/benign/`; bot token without workflow scope |
| T-11 | B2 | Elevation | An injected agent run tries to bypass the sabotage gate (for example by labeling its own PR) | Gate accepts only a head-SHA approval from a non-bot CODEOWNER (§5.5); no label bypass |
| T-13 | B3 | Tampering | A fork PR poisons the CI artifact that the privileged comment job reads | Artifact handled as untrusted data in `comment.yml` (§11): schema-validated, size-capped, never executed or used for paths |
| T-12 | B1 | Info disclosure | The agent reads held-out eval fixtures and overfits, faking eval scores | Held-out pointers outside the agent's sparse worktree; cache outside mounts; isolation test (§5.6) |
| T-04 | B3 | DoS | ReDoS patterns or very expensive queries | Regex safety lint (§5.1); per-query timeouts in both tiers; job timeouts |
| T-05 | B6 | Elevation | Emulation escapes the lab (v0.2) | Isolated network, snapshots, Atomic tests only, no shared credentials |
| T-06 | B4 | Info disclosure | Sensitive real-environment data committed in fixtures | Public datasets or lab captures only; secret scan in pre-commit and CI; provenance lint |
| T-07 | B2 | Repudiation | No record of how a rule was produced | Traces (NFR-005); provenance in PR; agent commits signed by the bot identity |
| T-08 | B5 | Tampering | Compromised pySigma backend or dependency | Pinned versions with hashes (`uv.lock`), Dependabot, SBOM on release |
| T-09 | B4 | Tampering | A poisoned public fixture makes a bad rule look validated | Fixture SHA-256 pinned in sidecar or pointer; importer rejects mismatches; source and license reviewed when added |
| T-10 | B1 | DoS / cost | A huge or adversarial report drains the budget | 200 KB input cap; budget stop (NFR-004); iteration cap |

### 7.4 Resolved questions
| Question | Answer | Reason |
|---|---|---|
| Review policy for agent PRs | One human CODEOWNER approval plus all required checks | A solo-maintainer project can't require two reviewers; the blocking checks carry the rest |
| Sabotage checks block or warn? | Block until a non-bot CODEOWNER approves the head commit | Detection sabotage is the highest-impact threat; a warning is easy to miss, and a label is bot-writable |

---

## 8. AI/ML design

### 8.1 Where AI is used
TTP extraction, rule drafting, synthetic fixture drafting (always labeled `synthetic`), and the PR narrative. **Not** used for any pass/fail decision; CI decides those.

### 8.2 Model and framework (ADR-0004)
- A fixed four-step pipeline on the plain Anthropic Python SDK with tool use, behind a small `ModelClient` interface so other providers can be added.
- Default model: `claude-sonnet-5-5`, with the requested and served model IDs recorded in every trace. Extraction is one call with **no tools** and structured outputs (`output_config.format`) against the §6.3 JSON schema; the report is fetched by code before the call (D-18). Safety declines use the server-side fallback, and a final refusal ends the run (D-19).
- Prompts live in `agent/prompts/` and are versioned; the eval report records the prompt version.
- Few-shot context: up to 3 existing rules for the same log source, retrieved by technique and log source match (no vector store in v0.1).

### 8.3 Failure modes
| Failure | Detection | Handling |
|---|---|---|
| Hallucinated technique ID | Lookup in pinned bundle | Behavior dropped, logged |
| Fabricated evidence | Verbatim-quote check | Behavior dropped, logged |
| Rule for a log source we don't have | Planner checks `pipelines/` log sources | Gap reported in issue, no rule |
| Overfit rule | Held-out fixtures in eval; mutation tests (v0.2) | Shows in eval score; reviewer sees fixtures |
| Runaway loop | Iteration and budget caps | Stop; issue with partial results |
| Injection-driven exclusion | Sabotage check | Blocks merge |

### 8.4 Evaluation (FR-016, G6)
- **Benchmark set v1:** 20 public threat reports about Windows credential access, generated by code from ATT&CK group and campaign references, with ATT&CK's technique mappings as labels (D-30). The maintainer can add labels, recorded separately with a reason, and both scores are reported (spec 013).
- **Held-out fixtures:** non-synthetic TP fixtures for the benchmark techniques, stored and isolated as in §5.6 so the agent can't see them during runs.
- **Metrics:** extraction precision and recall; share of runs producing a PR that passes CI; held-out TP hit rate; benign-baseline hits; iterations; cost and latency per report; reviewer edit distance (on real PRs).
- **Targets (from IDEA.md):** precision ≥ 0.8, recall ≥ 0.7, held-out TP hit rate ≥ 60%, cost ≤ USD 1.00 per report, report-to-PR < 15 minutes.
- **Single model in v0.1;** a multi-model comparison is a v0.2 write-up.
- Recorded responses (cassettes) let a fixed end-to-end agent test run in CI without API calls.

### 8.5 Non-AI fallback
If extraction or authoring fails, the agent opens an issue with the validated extraction and a gap analysis from `coverage_lookup`. Without any model, `forge coverage` still lists untested techniques for a human author.

---

## 9. Observability and operations
- **CI artifacts:** JUnit XML per tier, conversion outputs, coverage layer + summary, sabotage-check report, timing per job (NFR-001, NFR-007).
- **PR comment:** one comment, updated in place (FR-007).
- **Agent traces:** JSONL per run (§6.4) plus a run summary line: techniques found, rules drafted, iterations, cost.
- **Rule health report (generated on `main` weekly):** age, status, last validated date, fixture provenance mix, backend-tier result.
- **Nightly backend run:** failure opens or updates one tracking issue.

## 10. Testing and evaluation strategy
| Target | Method | Covers |
|---|---|---|
| `forge` package | Unit tests (pytest), coverage ≥ 85% on `forge/` | FR-001–007, FR-017–019 |
| Lint rules | Table tests with valid and invalid rule samples | FR-001, FR-018 |
| Conversion | Golden-file tests per backend for seed rules | FR-002 |
| Fast vs. backend tier | Differential tests on every backend run | FR-019, NFR-002 |
| Coverage | Golden-file tests on layers and summaries | FR-006, NFR-002 |
| Sabotage check | Table tests of rule diffs (widen, narrow, rename) | FR-017 |
| CI speed and portability | Job timing assertions; nightly `docker compose` quickstart | NFR-001, NFR-006, NFR-007 |
| Security controls | Tests that the path guard rejects edits to protected paths; workflow lint (zizmor) | NFR-003, T-03 |
| Agent | Cassette-based end-to-end test in CI; eval harness on demand | FR-008–012, FR-016, NFR-004, NFR-005 |
| Fixtures | Provenance and license lint; hash check | NFR-008, T-09 |

## 11. Deployment and packaging
- `forge` is a Python ≥ 3.11 package managed with `uv`; dependencies pinned in `uv.lock`.
- CI: GitHub Actions. `ci.yml` (every PR: lint, sabotage-check, convert, fast tests, coverage), `comment.yml` (posts the PR comment), `backend.yml` (nightly, `backend-test` label, `pipelines/` changes), `publish-coverage.yml` (on `main`: layer + summary as an artifact; GitHub Pages deferred, D-14).
- Backend tier: `docker-compose.yml` with one Elasticsearch node, security off, bound to localhost.
- Agent: `forge agent run` inside `agent/Dockerfile` with a sparse worktree mounted (no `agent/eval/`) and network limited to the model API.
- Workflow permissions:

| Workflow / job | Trigger | `permissions:` | Notes |
|---|---|---|---|
| `ci.yml` checks | `pull_request` | `contents: read` | Runs PR code, no secrets; uploads results as an artifact |
| `ci.yml` sabotage gate | `pull_request`, `pull_request_review` | `contents: read`, `pull-requests: read` | Reads reviews to check the head-SHA approval |
| `comment.yml` | `workflow_run` on `ci.yml` | `pull-requests: write`, `actions: read` | Never checks out PR code. Treats the artifact as **untrusted** (fork PR code wrote it): parsed as JSON data only against a schema, size-capped (1 MB), no `eval` or shell interpolation, no file paths taken from it, PR number read from the `workflow_run` event rather than the artifact. Fork PRs get comments without `pull_request_target` |
| `backend.yml` | schedule, label, `pipelines/` paths | `contents: read` | No secrets needed |
| `publish-coverage.yml` | push to `main` | `contents: read` | Trusted code only; uploads an artifact. Adds `pages: write` and `id-token: write` only when Pages publishing is enabled (D-14) |
| `release.yml` | push of a `v*.*.*` tag | workflow `{}`; `build` job `contents: read`; `attest` job `id-token: write`, `attestations: write`, `artifact-metadata: write`; `release` job `contents: write` | Tags are limited to the maintainer by a ruleset and must point at a commit on `main`; the jobs with write permissions or the OIDC token check out no code and run no dependencies; creates a **draft** release, never publishes (D-34) |
- Release (v0.1): tagged GitHub release with the package wheel, the coverage layer, and the eval report when one exists (D-35), plus a CycloneDX SBOM (T-08), `SHA256SUMS`, and build provenance attestations once the repository is public ([spec 017](specs/017-release/spec.md), D-34). The reusable GitHub Action and Vagrant/Terraform lab are v0.2.

## 12. Milestones and roadmap
| Milestone | Scope | Specs | Exit criteria |
|---|---|---|---|
| M0 | Design approved | — | This document merged with status Approved |
| M1 | Skeleton, lint, convert, CI | 001–003 | Green CI on 5 seed rules; PR comment posted |
| M2 | Test format, fixtures, fast tier, 15 rules | 004–006 | 100% of rules with TP + benign TN |
| M3 | Backend tier, differential tests, coverage, sabotage check | 007–009 | Nightly run green; layer published |
| M4 | Agent v0 + eval; **v0.1 release** | 010–013, 017 | Release published; eval harness shipped, first live eval report deferred (D-35) |
| M5 | Lab automation, backtesting, Linux persistence | 014–015 | ≥ 80% of test/stable rules validated |
| M6 | Mutation tests, MCP Bulwark integration; **v0.2 release** | 016 | Robustness report |

## 13. Alternatives considered
| Decision | Chosen | Alternatives | ADR |
|---|---|---|---|
| Fixture format | Native Windows event JSON | ECS-normalized; OCSF | [ADR-0001](docs/adr/0001-fixture-format.md) |
| Fast-tier engine | pySigma SQLite backend | Own matcher; Zircolite; Chainsaw; DuckDB backend | [ADR-0002](docs/adr/0002-fast-tier-engine.md) |
| Execution backend | Elasticsearch (ES\|QL) | OpenSearch; Splunk free | [ADR-0003](docs/adr/0003-execution-backend.md) |
| Agent framework | Fixed pipeline on plain SDK | Free-form agent loop; LangGraph-style framework | [ADR-0004](docs/adr/0004-agent-framework.md) |
| Fixture storage | Git excerpts + pointers | Git LFS; all pointers | [ADR-0005](docs/adr/0005-fixture-storage.md) |
| Case-insensitive ES\|QL | Lowercase-normalized `keyword` + `cased` sub-field, backend subclass | `TO_LOWER` rewrite; query post-processing; lowercased fixtures | [ADR-0006](docs/adr/0006-case-insensitive-esql.md) |

## 14. Decision log

Decisions D-01 to D-11 were approved by the maintainer with the design on 2026-12-09. Later decisions are approved by merging the spec PR that adds them.

| # | Decision | Rationale | ADR | Date |
|---|---|---|---|---|
| D-01 | MVP is Windows credential access | Coherent story, two log sources, public telemetry | IDEA.md | 2026-12-09 |
| D-02 | Sigma spec v2.1.0, ATT&CK v20.1, Navigator layer v4.5 baselines | Current releases at design time | — | 2026-12-09 |
| D-03 | Native fixture format | Matches what Sigma rules and public datasets use | ADR-0001 | 2026-12-09 |
| D-04 | Fast tier on pySigma SQLite backend | Reuses maintained conversion; no new evaluator | ADR-0002 | 2026-12-09 |
| D-05 | Elasticsearch ES\|QL as execution backend; Splunk conversion only | Free, runs in Docker; ES\|QL is the current Elastic query language | ADR-0003 | 2026-12-09 |
| D-06 | Fixed agent pipeline on the plain SDK | Testable, cheap, easy to evaluate | ADR-0004 | 2026-12-09 |
| D-07 | Git excerpts for clean licenses, pointers otherwise | Fast CI, honest licensing | ADR-0005 | 2026-12-09 |
| D-08 | Backend tier nightly/label/pipeline-change; agent as local CLI | Keeps NFR-001 and secrets out of CI | — | 2026-12-09 |
| D-09 | Agent PRs need one CODEOWNER + checks; sabotage check blocks until a non-bot CODEOWNER approves the head SHA | Solo maintainer; highest-impact threat; labels are bot-writable | — | 2026-12-09 |
| D-11 | Held-out eval fixtures isolated from the agent | Keeps the agent metric from being self-graded | — | 2026-12-09 |
| D-10 | Differential testing between tiers | Catches mapping errors a single engine hides | — | 2026-12-09 |
| D-12 | Coverage levels: active rules only; `tested` = passing TP and no failing case on the rule; `validated` = a passing TP whose every fixture has `lab`/`public-dataset` provenance; sub-techniques scored at their own ID, no parent roll-up | A tag, a broken rule or a synthetic fixture must not read as coverage; roll-up would claim a parent from one sub-technique. Alternatives: any passing TP (rejected: a failing TN means the rule is broken); roll-up (rejected: overstates) | — | 2026-12-10 |
| D-13 | Coverage reads fast-tier results only; `--diff` recomputes the base with current code via `git archive` | The fast tier runs on every PR, so levels stay comparable; recomputing the base avoids trusting an expired or stale artifact. Alternative: diff against the last published layer (rejected: artifacts expire and a layer built by older code can differ for reasons unrelated to the PR) | — | 2026-12-10 |
| D-14 | `publish-coverage.yml` uploads an artifact; GitHub Pages publishing waits for the public release | GitHub Pages for a private repository needs a paid plan (GitHub Free covers public repositories only; docs.github.com, "About GitHub's plans"), and the layer is fully usable from the artifact. Alternative: commit `coverage/` to the repo (rejected: generated churn in every merge) | — | 2026-12-10 |
| D-15 | Solo-maintainer gate path: a signed, empty acknowledgement commit at the PR head (message starts `sabotage-check: acknowledged`), signed with a key listed in `.github/forge-signers.txt` on the base commit for a non-bot CODEOWNER; `web-flow` signatures never count. Decided by the maintainer on 2026-12-10 | It is the only option that needs something AI sessions don't have: the maintainer's private signing key. Alternatives: an author `COMMENT` review (rejected: any session using the maintainer's account can post one, with only a CLAUDE.md rule in the way); admin bypass of the ruleset (rejected: no record in the gate, and any admin session can do it) | ADR-0007 | 2026-12-11 |
| D-16 | The sabotage gate runs the base commit's tooling against the PR tree | A PR must not be able to weaken the checker that judges it. Alternative: run the PR's own `forge` and rely on CODEOWNERS for `forge/` (rejected: a solo maintainer's own PR skips that review) | — | 2026-12-10 |
| D-17 | Promotion (`test`/`stable`) requires spec 008 coverage level 3 for the rule, checked statelessly on every run from the same job's `tests.json` | One definition of "validated" for coverage and promotion; checking every run, not just transitions, needs no history and also catches a promoted rule that later loses its evidence. Alternative: check only the status transition in the diff (rejected: misses later regressions) | — | 2026-12-10 |
| D-18 | Extraction is one model call with no tools; the report is fetched and stripped by code | The step that reads untrusted text gets no capability to act, so injection can only distort the extraction, which the mechanical checks and review catch. Alternative: give the model a `fetch_report` tool (rejected: the model would choose URLs while reading attacker text) | ADR-0004 | 2026-12-10 |
| D-19 | Send `fallbacks: "default"` (beta `server-side-fallback-2026-07-01`) and treat a final `refusal` as a failed run (exit 1, category in the trace) | Threat reports describe attacks, so safety declines are expected sometimes; the fallback keeps runs going and the trace shows which model served. Alternative: no fallback (rejected: silent capability loss on the reports that matter) | — | 2026-12-10 |
| D-20 | Verbatim-quote check after NFKC, ASCII quotes and dashes, and whitespace collapse, case kept, 15–500 characters | Web layout changes whitespace and typography but not words; the length floor stops trivial quotes from passing. Alternative: fuzzy matching (rejected: lets paraphrased or invented evidence through) | — | 2026-12-10 |
| D-21 | Log sources come from a fixed vocabulary (`windows/process_creation` style, from the Sigma logsource taxonomy categories the pipelines map) and detectability is computed by code | A planning input should not be the model's opinion; it is a lookup. Alternative: trust the model's boolean (rejected: unverifiable) | — | 2026-12-10 |
| D-22 | Planning is code only: a behavior is planned when it is detectable with current log sources, one of its techniques is below `tested`, and it is not a duplicate; ranked by confidence and capped (default 3) | The inputs are already checked facts (extraction, coverage, pipelines), so a model adds cost and an injection surface without new information. Alternative: a model planning call as first drawn in §4.4 (rejected: non-deterministic and harder to test for no gain) | ADR-0004 | 2026-12-12 |
| D-23 | Authoring is one structured-output call per planned behavior with no tools; code writes the files under a path allowlist, overwrites `id`, `status`, `author`, `date` and ATT&CK tags, and feeds validation errors back for up to 5 iterations | Keeps the step that reads report-derived text unable to act (as D-18), and makes FR-012 hold by construction. Alternative: `write_rule`/`run_forge` tools in a tool loop (§5.7 as first drawn; rejected: the model would choose paths and calls while reading untrusted text, for no capability the fixed loop lacks) | ADR-0004 | 2026-12-12 |
| D-24 | A TP case whose fixtures are all agent-written (under `fixtures/synthetic/agent/` or with `origin: agent`) counts only as `tagged` in coverage (amends D-12) | The agent writing both a rule and its only evidence is circular (R1). Alternative: count it as `tested` and rely on DF050 at promotion (rejected: the coverage layer would overstate what is tested) | — | 2026-12-12 |
| D-25 | The authoring loop validates in-process in a scratch git worktree, with no container | No step executes model-written code: rules and fixtures are parsed with safe loaders and evaluated by project code in in-memory SQLite. Alternative: a no-network container per run (deferred: revisit when any step runs model-written code or needs network) | — | 2026-12-12 |
| D-26 | The agent writes to GitHub with a token from `FORGE_BOT_TOKEN` that has Contents, Pull requests and Issues only (no Workflows or Administration): a GitHub App installation token that must reach this repository only, or a bot account's fine-grained token checked with `GET /user` against `.github/forge-bots.txt` (organization-owned repositories only; amended after spec 012 T1). Classic tokens are refused | Keeps agent writes attributable and least-privilege, and the gate already ignores bot accounts as reviewers and signers. Alternatives: the maintainer's token (rejected: agent PRs would look human-authored and could count toward the gate); fine-grained token only (rejected after T1: GitHub doesn't support them on a personal repository the holder only collaborates on); a classic token (rejected: its `repo` scope reaches every repository of the account) | ADR-0004 | 2026-12-12 |
| D-27 | Commits are created with the REST Git Data API (blobs, tree, commit, new ref), never with `git push` or a force update | No git credentials on disk, and the API can only add a new branch, which code checks holds only added files on the allowlist. Alternative: `git push` with the token (rejected: credential on disk and a wider write surface) | — | 2026-12-12 |
| D-28 | Each agent PR commits its run trace to `agent/runs/<run_id>.jsonl`, and lint code DF060 fails an `agent_` rule without a trace record | NFR-005 provenance travels with the rule and CI checks it, whoever opens the PR. Alternative: trace as a CI artifact or PR comment only (rejected: expires or can be edited, and CI can't check it) | — | 2026-12-12 |
| D-29 | With the GitHub App identity (chosen by the maintainer on 2026-12-12), `forge agent` mints the installation token in memory from the App ID and private key file, narrowed to this repository and the four permissions, signing the JWT with the `cryptography` package | The token never touches disk or the shell, and each run gets a fresh one-hour token with no more reach than it needs. Alternatives: the maintainer mints tokens with outside tooling and exports them (rejected: the token lands in shell history and environment for its whole life); hand-written RSA signing in the standard library (rejected: hand-rolled crypto); PyJWT (rejected: it needs `cryptography` for RS256 anyway, so it adds a dependency for no gain) | ADR-0004 | 2026-12-12 |
| D-30 | Benchmark set v1 is generated by code from the pinned ATT&CK bundle: reports ATT&CK cites in group and campaign `uses` relationships for the seed techniques, labeled with every technique ATT&CK cites them for, chosen by fixed rules (HTML threat reports with at least 2 in-scope labels, ordered by in-scope label count) | Labels from a public, versioned source anyone can check, and a selection nobody hand-picked. Alternatives: hand-labeled reports (rejected: self-graded and slow); SigmaHQ rule references (deferred: fewer reports per technique, and rules cite reports for one behavior each) | — | 2026-12-13 |
| D-31 | Benchmark reports are stored as URL plus SHA-256, pinned at the maintainer's first fetch; report text is never committed | Copyright, and a changed page is detected rather than silently scored. Alternative: commit copies (rejected: licensing) | — | 2026-12-13 |
| D-32 | Held-out TP fixtures are pointers to `splunk/attack_data` files not used under `fixtures/`, fetched into the user cache outside the repository; the authoring worktree is sparse without `agent/eval/` (amends §5.6, since D-25 removed the container) | The agent has no tools and code builds every prompt, so isolation is a code property, and a test checks it. Alternative: commit held-out JSONL (rejected: one `git grep` away from any future tool-using step) | — | 2026-12-13 |
| D-33 | Eval metrics are micro-averaged over technique labels or rules, each with numerator, denominator and a Wilson 95% interval; zero denominators are `n/a` | Honest at n=20: Wilson behaves at small n and near 0 or 1, where the normal approximation doesn't. Alternative: bootstrap intervals (deferred: needs more reports to mean much) | — | 2026-12-13 |
| D-34 | The release workflow creates a draft release from a maintainer-pushed tag; it never publishes, bumps the version or tags | A human reads the assets and notes before anything is public, and the version bump touches `uv.lock`, a sabotage-gate matcher path. Alternative: publish from CI (rejected: a mistaken tag would go public with no review) | — | 2026-12-13 |
| D-35 | v0.1 ships without a live agent eval report; the release workflow accepts no report but still rejects a replayed or partial one, and the release notes state that the agent is unmeasured | The maintainer chose not to spend on the model API for v0.1. Shipping the deterministic core (rules, tests, coverage, gate) now is worth more than waiting, as long as nothing claims agent quality that wasn't measured. Alternatives: hold v0.1 for the report (rejected: no budget); ship a cassette-replay report (rejected: replays measure nothing, T-12 spirit) | — | 2026-12-15 |

## 15. Spec backlog
| Spec | Title | Traces to | Milestone |
|---|---|---|---|
| 001 | Repo skeleton + rule conventions + `forge lint` | FR-001, FR-018 (stub), NFR-003 (CODEOWNERS) | M1 |
| 002 | `forge convert` with ES\|QL, SPL, SQLite + pipelines | FR-002 | M1 |
| 003 | CI workflow (lint/convert) + PR comment | FR-007, NFR-001, T-03 | M1 |
| 004 | Test case format, fixture format, provenance + importers (and the decision on a project pipeline) | FR-005, NFR-008, ADR-0001, ADR-0005 | M2 |
| 005 | Fast-tier evaluator | FR-003, NFR-001, ADR-0002 | M2 |
| 006 | Seed rule set (15 rules), fixtures, benign baseline | G1, FR-005 | M2 |
| 007 | Backend tier (Docker) + differential tests ([spec](specs/007-backend-tier/spec.md)) | FR-004, FR-019, NFR-006, NFR-007, ADR-0006 | M3 |
| 008 | Coverage generator + diff ([spec](specs/008-coverage/spec.md)) | FR-006, NFR-002, D-12–D-14 | M3 |
| 009 | Sabotage check + promotion check ([spec](specs/009-sabotage-promotion/spec.md)) | FR-017, FR-018, D-15–D-17 | M3 |
| 010 | Agent: report ingestion + TTP extraction ([spec](specs/010-agent-extraction/spec.md)) | FR-008, T-01, T-10, D-18–D-21 | M4 |
| 011 | Agent: planning + authoring loop ([spec](specs/011-agent-authoring/spec.md)) | FR-009, FR-010, FR-012, NFR-004, D-22–D-25 | M4 |
| 012 | Agent: PR/issue creation + traces ([spec](specs/012-agent-pr/spec.md)) | FR-011, NFR-005, D-26–D-29 | M4 |
| 013 | Agent eval harness + benchmark set ([spec](specs/013-agent-eval/spec.md)) | FR-016, D-30–D-33 | M4 |
| 014 | Lab automation (Atomic Red Team → fixtures) | FR-013 | M5 |
| 015 | Backtesting + Linux persistence scope | FR-014 | M5 |
| 016 | Mutation testing | FR-015 | M6 |
| 017 | Release packaging + repository hygiene ([spec](specs/017-release/spec.md)) | §11, T-03, T-07, T-08, D-34 | M4 |

## 16. Design self-review (2026-12-09)

This is Claude's self-review against the checklist. The exit gate is the maintainer's approval, given by merging the design PR.

| Checklist item | Result | Evidence |
|---|---|---|
| Every FR/NFR is testable and numbered | Pass | §2; each maps to a method in §10 |
| Every component in §4 has a detailed design in §5 | Pass | §4.2 table links each to §5.x |
| Threat model covers every trust boundary | Pass | §7.2 B1–B6 each have ≥1 threat in §7.3 (T-01 to T-13) |
| Every AI component has evaluation, failure modes, non-AI fallback | Pass | §8.3–8.5 |
| Every NFR has a way to measure it in §10 | Pass | §2.2 measure column + §10 |
| Non-goals explicit; MVP fits milestones | Pass | IDEA.md non-goals; M1–M4 = v0.1 |
| Alternatives documented for each major decision | Pass | §13, ADR-0001 to ADR-0005 |
| No `VERIFY:` items; standards cited with version | Pass | Versions pinned in §1.1 and D-02; package facts cite version and module (§5.2, §5.3) |
| Spec backlog covers the MVP | Pass | §15 specs 001–013 cover every MVP FR |

**Reviewer concerns carried into specs**
- *Staff security engineer:* the benign baseline is small at first, so TN cases prove less than they seem → spec 006 records the baseline's size and sources; backtesting in M5 grows it. Sabotage check must handle renamed selections, tighter modifiers, added AND fields, `1 of` → `all of`, logsource changes and deletions, and status moves to `unsupported` or `deprecated` (which exempt a rule from the coverage gate since spec 006) → table tests in spec 009. Coverage level 3 trusts the sidecar `source` (spec 008) → spec 009 also flags any added non-synthetic sidecar or changed `source` for CODEOWNER review.
- *SRE:* Elasticsearch in CI can be flaky → spec 007 adds health-check waits and separates infrastructure errors (exit code 3) from test failures.
- *ML engineer:* 20 benchmark reports give wide confidence intervals → the eval report states sample size and intervals, and the set grows in v0.2.

## Appendix: References
- Sigma specification v2.1.0: github.com/SigmaHQ/sigma-specification (public domain)
- SigmaHQ rules (DRL 1.1) and regression tests: github.com/SigmaHQ/sigma, `regression_data/`
- pySigma 2.x and backends (LGPL): github.com/SigmaHQ/pySigma; pySigma-backend-elasticsearch, pysigma-backend-splunk, pySigma-backend-sqlite
- MITRE ATT&CK Enterprise v20.1 (STIX): github.com/mitre-attack/attack-stix-data; mitreattack-python (Apache-2.0)
- ATT&CK Navigator layer format v4.5: github.com/mitre-attack/attack-navigator, `layers/spec/v4.5`
- Atomic Red Team: github.com/redcanaryco/atomic-red-team
- Splunk attack_data (Apache-2.0); OTRF Security-Datasets (license ambiguous: MIT LICENSE file, GPL-3.0 in README)
- Elastic Security Labs, AI agent skills for detection engineering (2026); Expel, AI detection agent (2026)
- arXiv 2603.25930, Autonomous Vibe Detection Authoring (FSE Companion '26)
