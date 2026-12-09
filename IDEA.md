# Detection Forge: Idea Brief

| Field | Value |
|---|---|
| Status | Ready for design |
| Theme | AI for Security |
| Working name | Detection Forge (placeholder; check for collisions before publishing) |
| Last updated | 2026-12-09 |

## Elevator pitch

Detection Forge runs **detection engineering like software engineering**. Detection rules are written in Sigma and kept in Git. CI **proves each rule fires on real attack telemetry** and stays quiet on benign activity. MITRE ATT&CK coverage is measured, not claimed, on every merge. An **AI agent turns threat-intelligence reports into tested, reviewable detection pull requests**, and nothing it writes merges without passing the same tests as a human-written rule plus a human review.

## Problem

- **Detections are written in SIEM UIs, untested and unversioned.** Rules break silently when log sources or field names change. Nobody knows until an incident is missed.
- **Coverage claims can't be verified.** "We cover 60% of ATT&CK" usually means "a rule is tagged with 60% of technique IDs", not "we proved those rules fire on those behaviors".
- **Turning threat intel into detections is slow and manual.** A new report on an actor's techniques can take days or weeks to become deployed detections.
- **AI-generated rules are risky without tests.** LLMs write syntactically valid but useless or noisy rules. Untested AI rules produce false confidence, which is worse than having no rule.

## Why now

- Major vendors are actively building AI-assisted detection authoring. Elastic open-sourced agent skills that generate ES|QL/EQL detection rules from threat reports and validate them against emulation data. Expel launched an AI detection agent that proposes rules for coverage gaps (2026).
- Academic work is formalizing the area (for example "Autonomous Vibe Detection Authoring", arXiv 2603.25930, FSE Companion '26).
- Detection and security engineering are among the top technical skill needs in ISC2's research. Hiring leaders say hands-on experience with AI agents is the hardest competency to find (Cisco, 2026).

## Target users

| Persona | Need | How they use it |
|---|---|---|
| **Detection engineer** (primary) | Write, test, and ship rules with confidence | Authors Sigma rules and fixtures; reviews agent PRs |
| **SOC manager** | Honest coverage reporting and rule quality metrics | Reads coverage heatmaps and rule health reports |
| **Threat intel analyst** | Turn reports into detections quickly | Submits reports to the agent; reviews extracted TTPs |
| **Red / purple team** | Validate that emulated attacks are detected | Runs lab emulations; contributes telemetry fixtures |

## Vision (12 months)

A reference implementation of "detection-as-code with AI in the loop" that others fork. It has a curated, fully tested rule set; an agent whose quality is measured with a public evaluation; and a lab anyone can stand up to regenerate telemetry.

## Goals

- **G1 Tested rules.** Every rule has true-positive and true-negative test cases. CI fails without them.
- **G2 Backend-agnostic.** Rules are converted to multiple SIEM query languages through pySigma, and conversion is checked in CI.
- **G3 Measured coverage.** An ATT&CK Navigator layer is generated on every merge, with separate levels for *tagged*, *tested*, and *validated against emulation*.
- **G4 AI authoring with proof.** The agent turns a threat report into a PR containing a rule, fixtures, rationale, and test evidence, and the PR passes CI. Agent quality is judged on held-out, non-synthetic telemetry the agent never sees, not on fixtures it wrote.
- **G5 Reproducible telemetry.** A lab defined as code runs attack emulations and captures logs as fixtures.
- **G6 Measured agent quality.** The agent's precision, pass rate, reviewer acceptance, and cost are tracked on a benchmark set.

## Non-goals

- **NG1** Not a SIEM, SOAR, or alert triage tool.
- **NG2** Not competing with SigmaHQ on rule volume. A small, high-quality, fully tested set in a focused scope is enough: about 15 rules in v0.1, growing to ~25–50 by v0.2.
- **NG3** No autonomous merging. A human approves every rule.
- **NG4** No novel malware or offensive tooling. Emulation uses public frameworks only (Atomic Red Team).

## Scope

### MVP (v0.1)
- Repo structure, a test fixture format, and a `forge` CLI (lint, convert, test, coverage)
- CI pipeline: lint → convert (≥2 backends) → run tests → coverage layer → PR comment summary
- **Two test tiers:** a fast in-process matcher for every PR, and a real backend (Elasticsearch/OpenSearch in Docker) nightly or on request
- **15 rules in one focused scope: Windows credential access (ATT&CK TA0006)** on Sysmon and the Windows Security log. See "MVP focus" below.
- Conversion checked for **2 backends** (Elasticsearch ES|QL and Splunk SPL); execution tier runs **Elasticsearch only**
- Fixtures from public datasets: Splunk attack_data (Apache-2.0) and OTRF Security-Datasets (license is ambiguous, so stored as pointers + fetch scripts; see design)
- **Agent v0:** report (text or URL; PDF later) → TTP extraction → coverage gap check → draft rule + synthetic fixtures → validation loop → PR. Agent-written fixtures are always labeled `synthetic` and can never be a rule's only evidence: promotion past `experimental` needs a non-synthetic TP fixture

### Later (v0.2+)
- **Linux persistence on auditd** (moved out of the MVP after the stress test)
- PDF report ingestion; OpenSearch as a second execution backend
- Export of test cases to SigmaHQ's regression-test `info.yml` format, so rules can be contributed upstream with their tests
- Lab automation: Atomic Red Team runs on Windows (Sysmon) and Linux (auditd), with captured logs exported as fixtures
- False-positive estimation by backtesting against a large benign baseline
- Mutation and evasion testing of rules (do small variants of the attack still trigger?)
- Log schema drift tests, query cost/performance checks
- Sigma correlation rules; rule health dashboard (age, noise, last validated)
- Agent runs behind **MCP Bulwark** (Project 1) because threat reports are untrusted input

## Key capabilities

1. **Rules as code.** Sigma YAML, consistent metadata, lifecycle states (`experimental` → `test` → `stable`).
2. **Tests as evidence.** Every rule ships with fixtures, and CI proves both hits and non-hits.
3. **Honest coverage.** Navigator layers show what's tagged versus what's proven.
4. **Agent with a test harness.** The agent iterates against lint, conversion, and test results until the rule passes, or explains why it can't.
5. **Purple-team lab.** Emulate → capture → fixture → rule → test, all reproducible.

## Prior art and differentiation

| Existing tool / approach | What it does well | Gap this project fills |
|---|---|---|
| SigmaHQ rule repo + pySigma | Huge community rule set, conversion ecosystem, validation, and **execution-based regression tests** ([`regression_data/`](https://github.com/SigmaHQ/sigma/blob/master/regression_data/README.md): real EVTX/JSON samples, expected match counts, run on every PR) | Its tests are positive-only on a stand-in engine (evtx-sigma-checker or a converted `golang_expr` query). No independent benign baseline, no execution of the converted query on the target SIEM, no tagged/tested/validated coverage, no AI authoring |
| pySigma SQLite / DuckDB backends | Local execution of Sigma rules against JSON logs | Building blocks, not a program. **This project uses the SQLite backend as its fast tier** |
| Elastic `detection-rules` repo | Detection-as-code for one backend, with unit tests | Single backend; not an AI authoring loop with test gating |
| Splunk `security_content` + attack_data | Rules tested against attack data | Single backend |
| Elastic agent skills / Expel AI detection agent | AI-drafted rules | Vendor-specific; this is open, backend-agnostic, and has a published agent evaluation |
| Academic (AVDA) | Formal framing of AI authoring | Not an open, runnable reference implementation (CC BY-NC-ND) |

## Success metrics

| Metric | Target (refine in design) | How measured |
|---|---|---|
| Rules with ≥1 TP and ≥1 TN test | 100% | CI gate |
| Rules validated against non-synthetic telemetry | ≥ 80% of `test`/`stable` rules | Fixture provenance metadata |
| Agent: TTP extraction precision / recall | ≥ 0.8 / ≥ 0.7 on the benchmark set | Labeled report set |
| Agent: drafted rules that hit held-out non-synthetic TP fixtures and stay quiet on the benign baseline | ≥ 60% | Benchmark runs with held-out fixtures |
| Agent: reviewer acceptance (merged with minor edits) | ≥ 50% | PR outcomes |
| Report-to-PR time | < 15 minutes per report | Agent telemetry |
| PR CI feedback time (fast tier) | < 3 minutes | CI timing |

## What this project demonstrates

| Area | Evidence in this project |
|---|---|
| Security depth | ATT&CK-mapped detections, purple-team emulation lab, telemetry knowledge (Sysmon, auditd), adversary thinking via evasion tests |
| AI/ML engineering | Tool-using agent with a validation loop, structured extraction, agent evaluation methodology, cost control |
| Software engineering | CI/CD pipeline design, test frameworks, multi-backend compilation, infrastructure-as-code lab |
| Engineering leadership | Quality gates, rule lifecycle governance, metrics-driven program design (how a detection team should run) |

## Risks and open questions

- **R1 Circular tests.** The agent writes a rule *and* the fixtures that make it pass. *Mitigation:* require non-synthetic true-positive fixtures for promotion; true negatives come from an independent benign baseline; mutation testing.
- **R2 Dataset licensing** for public telemetry. *Mitigation:* review each dataset's license; store pointers + fetch scripts instead of copies where needed.
- **R3 Prompt injection** through threat reports, which are untrusted web content. *Mitigation:* sandboxed agent tools, no write access to CI config, and later MCP Bulwark.
- **R4 Lab cost and complexity** (Windows VMs). *Mitigation:* start with public datasets; add the lab in v0.2.
- **Q1** Fixture format → proposed: native Windows event JSON (decided in the design PR, DESIGN.md §13)
- **Q2** First backends → proposed: Elasticsearch ES|QL + Splunk SPL for conversion; Elasticsearch for execution (decided in the design PR, DESIGN.md §13)
- **Q3** Fast tier → proposed: pySigma SQLite backend on in-memory SQLite (decided in the design PR, DESIGN.md §13)
- **Q4** LLM and agent framework → proposed: fixed pipeline on the plain Anthropic SDK behind a provider interface (decided in the design PR, DESIGN.md §13)

## MVP focus (decided 2026-12-09)

**Windows credential access (TA0006) end to end**, about 15 rules across techniques such as (IDs checked 2026-12-09 against ATT&CK Enterprise v20.1 from [attack-stix-data](https://github.com/mitre-attack/attack-stix-data)) OS Credential Dumping (T1003: LSASS memory, SAM, NTDS, DCSync), Steal or Forge Kerberos Tickets (T1558: Kerberoasting, AS-REP roasting), Credentials from Password Stores (T1555) and Unsecured Credentials (T1552).

Why this scope:
- It tells one coherent story an expert recognizes: "can we prove we detect credential theft?"
- It needs only two log sources (Sysmon and the Security log), so one pySigma pipeline family and one fixture format.
- Public telemetry for these techniques is plentiful, which makes the ≥80% "validated" target reachable without building a lab in v0.1.
- Linux persistence doubled the log sources, pipelines and fixture formats for little extra story, so it moved to v0.2.

## Stress test (2026-12-09)

Reviewed as a skeptical principal engineer and as a hiring manager for a senior security engineering role.

**Weakest assumptions**
1. *"Agent PRs pass CI ≥60% of the time" proves little* if the agent also writes the fixtures CI runs. **Change:** agent quality is scored only against held-out, non-synthetic TP fixtures and the shared benign baseline, which the agent can't see or edit.
2. *Extraction precision/recall labeled by the maintainer alone* is self-graded. **Change:** prefer benchmark reports whose techniques are already mapped publicly (ATT&CK references, SigmaHQ rules that cite the report), and record the labeling method.
3. *"Real backend" tests assume the pipeline field mapping is right.* A wrong mapping makes rule and test both pass in the fast tier and fail in production. **Change:** run the same cases through both tiers and treat any disagreement as a failure (differential testing).

**Scope too large for one person in about 3 months**
- Two platforms, two execution backends, PDF parsing and a full agent were too much. Cut to one platform (Windows), one execution backend (Elasticsearch), text/URL reports only. Conversion to Splunk SPL stays because it is cheap and proves backend-agnosticism.

**Prior art not accounted for**
- SigmaHQ already runs execution-based regression tests on real samples ([regression_data/README.md](https://github.com/SigmaHQ/sigma/blob/master/regression_data/README.md), checked 2026-12-09). The differentiation is now stated precisely: independent true negatives, execution on the target SIEM, differential testing, honest coverage levels, and a measured agent.
- pySigma ships SQLite (`pySigma-backend-sqlite` 2.3.0 on PyPI) and DuckDB (`pySigma-backend-duckdb`) backends meant for local validation, so there is no need to write a Sigma evaluator.

**What would make it stand out**
- A published agent evaluation with held-out telemetry and cost per accepted rule.
- A detection-sabotage check that flags any widened `filter`/`not` condition and re-runs every existing TP case.
- A coverage layer that shows the gap between "tagged" and "validated", which is the honest number most teams can't produce.

## Maintainer notes

<!-- Add your own experience here: detection programs you've run or seen, what made rules rot, how you'd measure a detection team's effectiveness. -->
