# Instructions for Claude: Detection Forge

This repository holds Detection Forge, a portfolio-grade security engineering project that graduated from the maintainer's idea hub. It goes through the stages in `docs/WORKFLOW.md`: **Idea → Design → Specs → Build → Graduate**.

## Hard rules

1. **No personal information, ever.** Do not add names, employers, email addresses, locations, certifications, or biographical details to any file, commit message, or PR. Refer to the owner as "the maintainer". Personal background belongs in a resume, not this repo.
2. **Respect stage gates.** Do not write implementation code for a project until its `DESIGN.md` has status `Approved` and the relevant spec in `specs/` has status `Ready`. Before that, the deliverables are documents.
3. **Use fictional sample data only.** Use `Example Corp` / `example.com`, documentation IP ranges (RFC 5737: `192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24`), and obviously fake credentials (`AKIAEXAMPLE…`). Never use real organizations, people, or customer data.
4. **Offensive content is lab-only.** Attack emulation uses public, well-known tooling (for example Atomic Red Team) in isolated labs. Do not write novel malware, weaponized exploits, or anything aimed at real third-party systems. Malicious test fixtures, such as poisoned MCP servers, must be clearly labeled, harmless in effect, and confined to `lab/` directories.
5. **Respect licensing.** Do not paste copyrighted standard text (for example ISO/IEC 42001 controls) into the repo. Cite clause and control IDs and write original paraphrases. NIST publications are public domain and may be quoted with citation.

## How to collaborate on design documents

- **Work one section at a time.** Before filling a section, read `IDEA.md`, the related sections, and any ADRs. Then ask the maintainer the questions under "Questions to resolve", up to about 5 at a time, before you write.
- **Make recommendations.** For each open choice, state the options briefly, recommend one, and explain why. Record each resolved choice in the Decision Log, and write a full ADR (`templates/ADR_TEMPLATE.md`) for significant decisions.
- **Write testable requirements.** Number them (`FR-001`, `NFR-001`) and make each one verifiable. Specs trace back to these IDs.
- **Cite standards precisely.** Give the name, version, and section or ID (for example "OWASP Top 10 for LLM Applications 2026, LLM01", "NIST SP 800-53 Rev. 5 AU-9").
- **Flag uncertainty.** Mark any fact you are not sure of with `VERIFY:` and say what to check. Never invent standard IDs, API names, library features, or statistics. Resolve `VERIFY:` items before a design is approved.
- **Keep it current.** Update the document control table (version, date, status) whenever you change a design doc.

## Style

- Write concise technical prose. Prefer tables and diagrams (Mermaid renders on GitHub) to long paragraphs.
- Every design choice needs a reason. "Alternatives considered" sections are required, not optional.
- These are portfolio projects, so show engineering judgment: explicit non-goals, honest prior-art comparisons, measurable success criteria, and threat models of the tools themselves.



## Current stage
**Stage 3: Build.** `DESIGN.md` is Approved (v1.19) and the ADRs in `docs/adr/` are Accepted. Implementation code is allowed only for specs in `specs/` whose status is `Ready` (or `In progress`, once a spec that was `Ready` has started building) (specs 001–008 are built; specs 009–013 and 017 are in progress: 009 needs the maintainer's T8 evidence run, 010 and 011 need cassettes recorded by the maintainer, 012 needs the agent's GitHub identity set up by the maintainer, 013 needs the maintainer's first eval run (deferred, D-35), and 017 needs the maintainer's release steps in `docs/RELEASE.md`), following `docs/WORKFLOW.md` Stage 3.

## Project context
Detection-as-code: Sigma rules in Git, TP/TN tests against real telemetry in CI, honest ATT&CK coverage layers, and an AI agent that turns threat reports into tested detection PRs.

## Domain guardrails
- **CI decides pass/fail, not the model.** Agent output is a proposal. It is never auto-merged, and agent rules always start as `experimental`.
- **Guard against circularity.** Treat any design where the agent writes both a rule and the only evidence that the rule works as a defect. Keep the fixture-provenance and promotion rules in DESIGN.md §5.6.
- **Watch for detection sabotage.** Any change that adds or widens a `filter` / `not` condition deserves explicit scrutiny in design and review tooling.
- **Never unblock the sabotage gate.** Never create, sign, or push a commit whose message starts with `sabotage-check: acknowledged`, through git or the GitHub API, and never approve a PR the gate flagged, even with access to the maintainer's account. Never add or change keys in `.github/forge-signers.txt`. Only the maintainer does these (DESIGN.md D-15, ADR-0007).
- **Never touch the agent's App key.** Never read, copy, print or use the file named by `FORGE_APP_KEY_FILE`, or any token minted from it, outside `forge agent` itself. Only the maintainer handles it (spec 012 AC-13, D-29).
- **Emulation is lab-only.** Use Atomic Red Team or similar public tests in isolated labs only. Don't write custom attack tooling.
- **Use accurate identifiers.** Validate ATT&CK technique IDs against ATT&CK data. Don't invent Sigma modifiers or pySigma backend names; mark unsure ones `VERIFY:`.
- **Use only clean telemetry.** Never commit logs from real environments. Fixtures come from public datasets (with licenses checked) or lab captures.
- **Use a project handle in the rule `author` field**, never a personal name.

## Useful references
Sigma spec + pySigma · MITRE ATT&CK / Navigator · Atomic Red Team · OTRF Security-Datasets · Splunk attack_data
