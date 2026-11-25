# Detection Forge: Design Document

## Document control
| Field | Value |
|---|---|
| Status | Draft (seeded; 🌱 = starting material, 📝 = not yet written) |
| Version | 0.1 |
| Last updated | 2026-11-25 |
| Idea brief | [IDEA.md](IDEA.md) |
| Reviewers | Staff detection engineer, platform/CI engineer, ML engineer (roles) |

### Change history
| Version | Date | Summary |
|---|---|---|
| 0.1 | 2026-11-25 | Initial skeleton with seeded repo layout, test format, agent loop, and threat model starters |

> **How to use this document:** follow [docs/WORKFLOW.md](../docs/WORKFLOW.md) Stage 1. Work through each section's **Questions to resolve** with Claude, replace the seeded material with agreed content, and log decisions in §14.

---

## 1. Context and scope 🌱

### 1.1 Background
**Sigma** is a vendor-neutral YAML format for log-based detection rules. **pySigma** converts Sigma rules into backend query languages through *backends* (for example Splunk, Elasticsearch) and *processing pipelines* (field mappings, log source transformations). **MITRE ATT&CK** gives technique IDs that rules are tagged with (`attack.t1003.001`). **ATT&CK Navigator** visualizes coverage from a JSON "layer". **Atomic Red Team** provides small, documented tests that emulate individual ATT&CK techniques.

Detection Forge combines these into a CI-driven pipeline and adds an AI authoring agent constrained by that pipeline.

### 1.2 Scope
MVP platform scope: **Windows** (Sysmon + Security event log) and **Linux** (auditd), in a focused set of tactics. Cloud log sources (CloudTrail, Entra ID) come later.

### 1.3 Glossary
| Term | Definition |
|---|---|
| Fixture | A file of log events used as test input, labeled with provenance (`lab`, `public-dataset`, `synthetic`) |
| TP / TN case | A test asserting that a rule *does* / *does not* match a fixture |
| Fast tier | In-process rule evaluation for PR feedback |
| Backend tier | Execution against a real search engine with converted queries |
| Validated | A rule with at least one passing TP case on non-synthetic telemetry |

**Questions to resolve**
1. Confirm the MVP tactic and technique focus. Pick a scope that tells a coherent story, for example "credential access on Windows" end to end.
2. Which Sigma specification version is the baseline? (`VERIFY:` current version; Sigma v2 added correlation rules.)

---

## 2. Requirements 🌱

### 2.1 Functional requirements (draft)
| ID | Requirement | Priority | Source |
|---|---|---|---|
| FR-001 | `forge lint` shall validate rules against the Sigma schema and project conventions (required metadata, ATT&CK tags, status, references). | MVP | G1 |
| FR-002 | `forge convert` shall convert each rule with every configured backend and pipeline, failing on errors. | MVP | G2 |
| FR-003 | `forge test` shall run every rule's TP/TN cases in the fast tier and report per-case results. | MVP | G1 |
| FR-004 | `forge test --backend` shall load fixtures into an ephemeral backend and run converted queries. | MVP | G1, G2 |
| FR-005 | CI shall fail when any rule lacks ≥1 TP and ≥1 TN case, or when any case fails. | MVP | G1 |
| FR-006 | `forge coverage` shall produce an ATT&CK Navigator layer with levels: tagged, tested, validated. | MVP | G3 |
| FR-007 | CI shall post a PR comment summarizing lint, conversion, test results, and coverage changes. | MVP | G1, G3 |
| FR-008 | The agent shall accept a threat report (URL, PDF, or text) and produce structured TTP extraction with quoted evidence spans. | MVP | G4 |
| FR-009 | The agent shall check existing coverage and propose rules only for gaps or improvements. | MVP | G4 |
| FR-010 | The agent shall iterate draft → lint → convert → test until it passes, or until it reaches an iteration or cost budget. | MVP | G4 |
| FR-011 | The agent shall open a PR using the agent PR template (rationale, ATT&CK IDs, fixture provenance, FP considerations, trace link). | MVP | G4 |
| FR-012 | Agent-created rules shall always have `status: experimental`. | MVP | G4, R1 |
| FR-013 | Lab automation shall run selected Atomic Red Team tests and export captured events as fixtures with provenance. | Later | G5 |
| FR-014 | `forge backtest` shall run rules against a benign baseline and report hit counts as an FP estimate. | Later | G1 |
| FR-015 | `forge mutate` shall generate attack variants of TP fixtures and report rule robustness. | Later | G1 |
| FR-016 | An agent evaluation harness shall score the agent against a labeled benchmark set. | MVP | G6 |

### 2.2 Non-functional requirements (draft)
| ID | Category | Requirement | Measure |
|---|---|---|---|
| NFR-001 | Speed | Fast-tier CI under 3 minutes for 50 rules | CI timing |
| NFR-002 | Reproducibility | Same commit produces the same test results and coverage layer | Rerun comparison |
| NFR-003 | Security | Agent runs have no access to CI secrets and cannot modify `.github/`, pipelines, or test tooling | Branch protection + CODEOWNERS + path checks |
| NFR-004 | Cost | Agent cost per report ≤ a configured budget (for example $1) | Token accounting |
| NFR-005 | Traceability | Every agent PR links to a stored trace of prompts, tool calls, and outputs | PR template check |
| NFR-006 | Portability | Backend tier runs locally with Docker Compose | Quickstart |

**Questions to resolve**
1. Is the CI time budget realistic once the backend tier is included? Run it nightly or on a PR label?
2. Should the agent run as a GitHub Action, a local CLI, or both?

---

## 3. Users and use cases 📝
Seed use cases:
- **UC-01** A detection engineer adds a rule with fixtures, and CI proves it.
- **UC-02** A log source field rename breaks three rules, and CI catches it before deploy.
- **UC-03** A threat intel analyst submits a report URL, and the agent opens a PR covering two new techniques.
- **UC-04** A SOC manager reviews monthly coverage changes (tagged vs. validated).
- **UC-05** A purple team runs an Atomic test in the lab and the captured telemetry becomes a new fixture (v0.2).

---

## 4. Architecture 🌱

### 4.1 System context

```mermaid
flowchart LR
  CTI(["Threat report<br/>(untrusted)"]) --> AG
  subgraph Repo["Git repository"]
    RU["rules/"]
    TE["tests/ + fixtures"]
    PI["pipelines/"]
  end
  subgraph Agent["Authoring agent (sandboxed)"]
    AG["Agent loop"]
    TL["Tools: extract · coverage_lookup<br/>draft_rule · draft_fixture · run_forge"]
  end
  subgraph CI["CI (GitHub Actions)"]
    LI["lint"] --> CO["convert"] --> FT["fast-tier tests"] --> CV["coverage layer"]
    BT["backend-tier tests<br/>(Elastic/OpenSearch in Docker)"]
  end
  subgraph Lab["Emulation lab (v0.2)"]
    AR["Atomic Red Team"] --> TEL["Sysmon / auditd capture"]
  end
  AG <--> TL
  TL -->|reads| Repo
  AG -->|opens PR| CI
  Repo --> CI
  TEL -->|export fixtures| TE
  CV --> NAV[("Navigator layer + PR comment")]
  Human(["Reviewer"]) -->|approve / edit| Repo
```

### 4.2 Proposed repository layout
```
detection-forge/
├── rules/<platform>/<tactic>/<slug>.yml        # pure Sigma
├── tests/<rule-id>/test.yml                    # test cases (see §6.2)
├── fixtures/<source>/<name>.jsonl              # events + provenance sidecar
├── pipelines/                                   # pySigma processing pipelines
├── baselines/                                   # pointers/fetch scripts for benign data
├── forge/                                       # Python package + CLI
├── agent/                                       # agent loop, prompts, tools, evals
├── lab/                                         # IaC for emulation lab (v0.2)
├── coverage/                                    # generated layers (CI artifacts)
└── .github/workflows/
```

### 4.3 Agent loop

```mermaid
sequenceDiagram
  participant U as Analyst
  participant A as Agent
  participant T as Forge tools
  participant G as GitHub
  U->>A: report URL / file
  A->>T: fetch + sanitize (untrusted)
  A->>A: extract behaviors → ATT&CK IDs, log sources, evidence quotes
  A->>T: coverage_lookup(techniques)
  A->>A: plan: which gaps are detectable with available log sources?
  loop until pass or budget exhausted
    A->>T: draft_rule / draft_fixture
    A->>T: run_forge(lint, convert, test)
    T-->>A: errors / failures
  end
  A->>G: open PR (template + trace link), status: experimental
  G->>G: CI runs independently
```

**Questions to resolve**
1. Should the agent be a single loop or split into specialized steps (extractor → planner → author)? (Recommendation: a fixed pipeline with an LLM inside each step, rather than a free-form autonomous agent. It is more testable, cheaper, and easier to evaluate.)
2. Does the agent run its own `forge` tools in a container, or rely only on CI?

---

## 5. Detailed design 📝 (seed notes)

### 5.1 Rule conventions
- Required: `id` (UUID), `title`, `status`, `description`, `references`, `author` (use a project handle, never a personal name), `date`, `tags` (≥1 `attack.tXXXX`), `logsource`, `detection`, `falsepositives`, `level`.
- Lifecycle: `experimental` (agent or new) → `test` (≥1 validated TP, reviewed) → `stable` (in use, with acceptable measured noise).

### 5.2 Fast-tier evaluator
Options: (a) a minimal in-process Sigma matcher over JSON events, supporting the modifiers the rule set actually uses; (b) reuse an existing engine (`VERIFY:` Zircolite (SQLite-based), Chainsaw, and others, including licenses and Sigma feature coverage); (c) convert to a SQL backend and run on DuckDB/SQLite. Decide by ADR. Whatever the choice, the backend tier remains the ground truth.

### 5.3 Backend tier
Docker Compose Elasticsearch or OpenSearch. Ingest fixtures into a per-test index using pipeline field mappings. Run converted queries. Compare hit counts. Clean up afterwards.

### 5.4 Coverage generator
Parse tags → technique set. For each technique compute: `tagged` (any rule), `tested` (rule with passing TP), `validated` (passing TP on non-synthetic fixture). Emit a Navigator layer (`VERIFY:` current layer format version) with a color scale per level, plus a Markdown summary and a diff against `main`.

### 5.5 Agent tools
| Tool | Purpose | Safety notes |
|---|---|---|
| `fetch_report` | Retrieve and convert a report to text | Output is **untrusted**: strip active content, wrap in delimiters, never executed |
| `attack_lookup` | Technique metadata from ATT&CK STIX data (for example via `mitreattack-python`) | Read-only, local data |
| `coverage_lookup` | Existing rules for a technique | Read-only |
| `draft_rule` / `draft_fixture` | Write files in a scratch worktree | Writes allowed only in `rules/`, `tests/`, `fixtures/` |
| `run_forge` | lint / convert / test | Sandboxed, no network |
| `open_pr` | Create a PR through a bot token with minimal scopes | No access to workflow files |

### 5.6 Fixture provenance and anti-circularity (key design point)
- Every fixture has a sidecar `provenance.yml`: `source` (`lab` | `public-dataset` | `synthetic`), `origin` (dataset name, Atomic test ID, or "agent"), `license`, `captured_at`, `hash`.
- **Promotion rule:** `experimental` → `test` requires ≥1 TP on non-synthetic telemetry.
- **TN independence:** TN cases include ≥1 fixture from the shared benign baseline that the agent cannot edit.
- **Mutation testing (later):** perturb TP fixtures (case changes, argument reordering, renamed binaries) to check that a rule isn't overfit to one sample.

**Questions to resolve**
1. Which fast-tier option? (ADR)
2. Store fixtures in Git directly, with Git LFS, or as fetch-on-demand pointers? (Depends on size and licenses.)

---

## 6. Interfaces and data model 🌱

### 6.1 CLI (draft)
```
forge lint [paths]
forge convert --backend splunk --pipeline sysmon
forge test [--backend elastic] [--rule <id>]
forge coverage --out coverage/layer.json [--diff main]
forge backtest --baseline <name>        # later
forge mutate --rule <id>                # later
forge agent run --report <url|file> [--dry-run] [--budget 1.00]
forge agent eval --set benchmarks/v1
```

### 6.2 Test case format (draft)
```yaml
rule: 3b1f6c7e-0000-4000-8000-000000000001
cases:
  - name: LSASS memory access by unsigned process
    type: true_positive
    fixture: fixtures/otrf/lsass_access_mimikatz.jsonl   # VERIFY dataset
    expect: { min_hits: 1 }
  - name: Defender scan touching LSASS
    type: true_negative
    fixture: fixtures/baseline/windows_defender_scan.jsonl
    expect: { max_hits: 0 }
backends: [elasticsearch-lucene, splunk]
```

### 6.3 Agent output schema (TTP extraction, draft)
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
Evidence quotes are checked mechanically: the quoted text must appear in the report.

---

## 7. Security and threat model 🌱

### 7.1 Assets
Rule set integrity (a malicious rule can **blind** the SOC) · CI secrets and the deploy pipeline · lab environment · agent API keys and budget.

### 7.2 Threats (STRIDE starter)
| ID | Component | STRIDE | Threat | Mitigation (draft) |
|---|---|---|---|---|
| T-01 | Agent input | Tampering | Prompt injection in a threat report steers the agent (for example "add an exclusion for powershell.exe") | Untrusted-content delimiting; mechanical checks on outputs; reviewer checklist flags new exclusions/filters; later Agent Firewall |
| T-02 | Rules | Tampering | A rule with an overly broad filter suppresses real detections (**detection sabotage**) | Diff analysis that highlights `filter`/`not` changes; CODEOWNERS; TP regression on existing fixtures |
| T-03 | CI | Elevation | Agent PR modifies workflows to exfiltrate secrets | `pull_request` (not `pull_request_target`) for untrusted PRs; path restrictions; no secrets in PR jobs |
| T-04 | Queries | DoS | Pathological regex (ReDoS) or very expensive queries | Regex linting, query cost checks, backend timeouts |
| T-05 | Lab | Elevation | Emulation escapes the lab | Isolated network, snapshots, no credentials shared with production; Atomic tests only |
| T-06 | Fixtures | Info disclosure | Real-environment logs with sensitive data get committed | Only public datasets or lab captures; scrubbing script; pre-commit secret scan |
| T-07 | Agent | Repudiation | Can't tell how a rule was produced | Stored traces; provenance in PR |
| T-08 | Supply chain | Tampering | Compromised pySigma backend or dependency | Pinned dependencies with hashes, Dependabot, SBOM |

**Questions to resolve**
1. What review policy applies to agent PRs: always two reviewers, or one plus automated checks?
2. Should detection-sabotage checks block merges or only warn?

---

## 8. AI/ML design 📝 (seed notes)
- **Where AI is used:** TTP extraction, gap planning, rule drafting, fixture drafting (synthetic, clearly labeled), and the PR narrative. **Not** used for pass/fail decisions; CI decides those.
- **Model provider:** a provider-agnostic interface. The default candidate is Claude through the Anthropic API with tool use. Model choice is recorded per run in the trace.
- **Prompting:** system prompts per step, Sigma conventions and examples included, retrieval of similar existing rules as few-shot examples, structured outputs (JSON schemas) for extraction.
- **Evaluation (G6):** a benchmark set of N public reports with labeled techniques, plus reference rules where they exist (for example SigmaHQ rules that cite the report). Metrics: extraction precision/recall, CI pass rate, number of iterations, cost, latency, held-out TP hit rate on real telemetry, reviewer edit distance.
- **Failure modes:** hallucinated technique IDs (validated against ATT&CK data), rules for log sources we don't have (planner check), overfit rules (mutation tests), runaway loops (budgets).
- **Fallback:** if the agent fails, it opens an issue (not a PR) with the extraction and a gap analysis. That is still useful to a human author.

**Questions to resolve**
1. How big is the benchmark set, and how is it labeled? (Recommendation: 20–30 reports, labeled by the maintainer.)
2. Should the agent run for multiple models to compare results (a good blog post), or for a single model?

---

## 9. Observability and operations 📝
Seed: CI artifacts (test reports as JUnit XML, coverage layers), agent traces stored as JSONL artifacts, a rule health report (age, last validated, backtest hits).

## 10. Testing and evaluation strategy 📝
Seed: unit tests for the `forge` package; golden-file tests for coverage layers; contract tests for each backend conversion; a mutation testing harness; agent eval harness (§8); end-to-end test of the agent on a fixed report with a recorded model response, so it runs deterministically in CI.

## 11. Deployment and packaging 📝
Seed: `forge` published as a Python package; reusable GitHub Action for other repos; Docker Compose for the backend tier; lab with Vagrant or Terraform (decide by ADR).

## 12. Milestones and roadmap 🌱
| Milestone | Scope | Exit criteria |
|---|---|---|
| M0 | Design approved | Checklist passed |
| M1 | Repo skeleton + `forge lint/convert` + CI | Green CI on 5 seed rules |
| M2 | Test format + fast tier + 15 rules with fixtures | 100% of rules with TP+TN |
| M3 | Backend tier + coverage layers + PR comments | Nightly backend run green; layer published |
| M4 | Agent v0 + eval harness; **v0.1 release** | Eval report published |
| M5 | Lab automation + backtesting | ≥80% of test/stable rules validated |
| M6 | Mutation tests + Agent Firewall integration; **v0.2 release** | Robustness report |

## 13. Alternatives considered 📝
Expected ADRs: native vs. normalized fixture format; fast-tier engine; Elasticsearch vs. OpenSearch for the backend tier; agent framework (plain SDK tool loop vs. a framework); fixture storage.

## 14. Decision log and open questions
### 14.1 Decision log
| # | Decision | Rationale | ADR | Date |
|---|---|---|---|---|
| — | — | — | — | — |

### 14.2 Open questions (carried from IDEA.md)
- Q1 Native vs. normalized fixtures
- Q2 First backends
- Q3 Fast-tier engine
- Q4 LLM/agent framework

## 15. Spec backlog (draft)
| Spec | Title | Traces to | Milestone |
|---|---|---|---|
| 001 | Repo skeleton + rule conventions + `forge lint` | FR-001 | M1 |
| 002 | `forge convert` with 2 backends + pipelines | FR-002 | M1 |
| 003 | CI workflow (lint/convert) + PR comment | FR-007 | M1 |
| 004 | Test case format + fixture provenance | FR-003, FR-005 | M2 |
| 005 | Fast-tier evaluator | FR-003, NFR-001 | M2 |
| 006 | Seed rule set (15 rules) + fixtures | G1 | M2 |
| 007 | Backend tier (Docker) | FR-004 | M3 |
| 008 | Coverage generator + diff | FR-006 | M3 |
| 009 | Agent: report ingestion + TTP extraction | FR-008 | M4 |
| 010 | Agent: coverage planning + rule/fixture drafting loop | FR-009, FR-010, FR-012 | M4 |
| 011 | Agent: PR creation + trace storage | FR-011, NFR-005 | M4 |
| 012 | Agent eval harness + benchmark set | FR-016 | M4 |
| 013 | Lab automation (Atomic Red Team → fixtures) | FR-013 | M5 |
| 014 | Backtesting against benign baseline | FR-014 | M5 |
| 015 | Mutation testing | FR-015 | M6 |

## Appendix: References
- Sigma specification and pySigma: github.com/SigmaHQ (`VERIFY:` spec version)
- MITRE ATT&CK and ATT&CK Navigator: attack.mitre.org
- Atomic Red Team: github.com/redcanaryco/atomic-red-team
- OTRF Security-Datasets; Splunk attack_data (`VERIFY:` licenses)
- Elastic Security Labs, AI agent skills for detection engineering (2026)
- Expel, AI detection agent announcement (2026)
- arXiv 2603.25930, Autonomous Vibe Detection Authoring (FSE Companion '26)
