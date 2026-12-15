# Detection Forge

[![test](https://github.com/1337-llama/detection-forge/actions/workflows/test.yml/badge.svg?branch=main)](https://github.com/1337-llama/detection-forge/actions/workflows/test.yml) [![License: Apache-2.0](https://img.shields.io/badge/license-Apache--2.0-blue.svg)](LICENSE)

> Detection engineering run like software engineering. Sigma rules in Git, every rule proven against real attack telemetry in CI, ATT&CK coverage that is measured instead of claimed, and an AI agent that turns threat reports into tested, reviewable detection PRs.

**Theme:** AI for Security · **Stage:** 3: Build

## Documents
| Doc | Status | What it is |
|---|---|---|
| [IDEA.md](IDEA.md) | Ready for design | Problem, goals, MVP focus, stress test, success metrics |
| [DESIGN.md](DESIGN.md) | Approved (v1.18) | Requirements, architecture, threat model, AI design, milestones and spec backlog. Decisions in [docs/adr](docs/adr/) |
| [CLAUDE.md](CLAUDE.md) | Active | Project context and guardrails for Claude |
| [CHANGELOG.md](CHANGELOG.md) | Active | What each release contains |
| [CONTRIBUTING.md](CONTRIBUTING.md) · [SECURITY.md](SECURITY.md) · [CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md) | Active | How to contribute, report a vulnerability, and behave |
| [docs/RELEASE.md](docs/RELEASE.md) | Active | How a release is cut (spec 017) |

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
uv run forge coverage --diff main     # ATT&CK layer, summary.md and diff.json into coverage/

# Backend tier (spec 007): real Elasticsearch, then both tiers compared
docker compose -f docker-compose.backend.yml up -d
uv run forge test --differential      # exit 3 = Elasticsearch unavailable
FORGE_ES_URL=http://localhost:9200 uv run pytest -q tests/backend
uv run pytest -q
```

## Seed rules (spec 006)
Fifteen tested Windows credential access rules covering 12 of the 13 seed techniques, all `experimental`, plus one `unsupported` rule kept without a test (see below). Each one has at least one true-positive case on a public [splunk/attack_data](https://github.com/splunk/attack_data) capture (Apache-2.0, `fixtures/attack_data/`) and true-negative cases on all seven [benign baseline](tests/benign/README.md) files.

"Written against" names the capture inspected while writing the rule. "Documentation" means the rule was written from public technique documentation before any capture was imported (the five spec 001 rules). Where a technique has only one usable capture, the TP shares it with authoring; this is marked *same capture*.

| Rule | Technique | Log source | Written against | TP fixture source |
|---|---|---|---|---|
| Suspicious Access Rights to LSASS Memory | T1003.001 | Sysmon 10 | Documentation | `T1003.001/atomic_red_team/windows-sysmon_creddump.log` |
| LSASS Dumped Via Command-Line Dump Utilities | T1003.001 | Sysmon 1 | `T1003.001/atomic_red_team/windows-sysmon.log` (procdump, comsvcs) | `T1003.001/atomic_red_team/createdump_windows-sysmon.log`; plus *same capture* for the procdump/comsvcs branches |
| SAM Registry Hive Exported With Reg.exe | T1003.002 | Sysmon 1 | Documentation | `T1003.002/atomic_red_team/windows-sysmon.log` |
| LSA Secrets Registry Hive Exported With Reg.exe | T1003.004 | Sysmon 1 | Documentation (mirrors the SAM rule) | `T1003.002/atomic_red_team/windows-sysmon.log` |
| NTDS Install From Media Created With Ntdsutil | T1003.003 | Sysmon 1 | `T1003.003/atomic_red_team/windows-sysmon.log` | *Same capture* (only one with process creation) |
| NTDS Database Copied From A Volume Shadow Copy | T1003.003 | Sysmon 1 | `T1003.003/atomic_red_team/windows-sysmon.log` | *Same capture* |
| Directory Replication Requested by a Non-Computer Account | T1003.006 | Security 4662 | Documentation | `T1003.006/mimikatz/xml-windows-security.log` |
| Kerberos Service Ticket Requested With RC4 Encryption | T1558.003 | Security 4769 | Documentation | `T1558.003/kerberoasting_spn_request_with_rc4_encryption/windows-xml.log` |
| Kerberos Ticket Roasting Tool Executed | T1558.003 | Sysmon 1 | Documentation (Rubeus usage) | `T1558.003/rubeus/windows-sysmon.log` |
| Kerberos Pre-Authentication Disabled On An Account | T1558.004 | Security 4738 | `T1558.004/powershell/windows-security-xml.log` | *Same capture* |
| Browser Credential Store Copied Outside The Browser Profile | T1555.003 | Sysmon 11 | `T1555.003/browser_credential_info_temp/braodo_browser_info.log` | *Same capture* |
| FileZilla Saved Credentials File Accessed | T1552.001 | Security 4663 | `T1552.001/file_xml_config/filezilla_obj.log` | *Same capture* |
| Winlogon DefaultPassword Set With Reg.exe | T1552.002 | Sysmon 1 | `T1552.002/autoadminlogon/windows-sysmon.log` | *Same capture* |
| Group Policy Preferences Passwords Searched In SYSVOL | T1552.006 | Sysmon 1 | `T1552.006/findstr_gpp_discovery/windows-4688.log` (Security 4688) | `T1552.006/findstr_gpp_discovery/windows-security.log` (Sysmon 1) |
| Certificate Requested For Another Identity With Certify Or Certipy | T1649 | Sysmon 1 | `T1649/certify_abuse/certify_esc1_abuse_sysmon.log` | *Same capture* |

Dropped or retired:
| Item | Reason |
|---|---|
| T1555.004 Windows Credential Manager | The only public capture (`T1555.004/vaultcli_creds`) is two Sysmon image-load (EventID 7) events, a log source outside the MVP scope (DESIGN.md §1.2). |
| Rule "Registry Searched for Passwords With Reg.exe" (T1552.002, spec 001) | Kept, with `status: unsupported`. No public capture of `reg query ... /f password /s` was found, so it can't get a public-dataset TP (AC-2). It counts as tagged, not tested, and `--require-coverage` exempts it. T1552.002 is tested through the Winlogon DefaultPassword rule. |

Known limits: 7 of the 15 rules have a TP only on the capture they were written against, because attack_data has only one usable capture for those techniques. Two rules have vacuous TN cases (see [TRIAGE.md](tests/benign/TRIAGE.md)). Spec 016 mutation tests are the planned check against overfitting.

## ATT&CK coverage (spec 008)
`forge coverage` scores each technique as **tagged** (an active rule carries the tag), **tested** (a passing TP case and no failing case) or **validated** (a passing TP case on `lab` or `public-dataset` telemetry), with no roll-up from sub-techniques to parents ([DESIGN.md D-12](DESIGN.md#14-decision-log)). Load `coverage/layer.json` in [ATT&CK Navigator](https://mitre-attack.github.io/attack-navigator/) (layer format v4.5). The seed set has 12 techniques at **validated**. A rule tagged with several techniques credits all of them from the same TP case, so the summary lists each technique's rules. PRs get a coverage row and a list of changed techniques in the CI comment; `main` builds the layer as a `coverage-layer` artifact.

## Sabotage gate (spec 009)
A PR that could make a detection fire less (a new filter, a removed value, a tighter modifier, weaker evidence, or a change to the matching code) is flagged by `forge sabotage-check`. The `sabotage-gate` job runs the **base** commit's tooling against the PR, so a PR can't weaken the checker that judges it, and blocks until one of these is true for the current head commit:
- a CODEOWNER of `rules/` who isn't a bot approves it; or
- the head is an empty acknowledgement commit signed with a key listed in `.github/forge-signers.txt` on the base commit ([ADR-0007](docs/adr/0007-signed-acknowledgement-commit.md)).

One-time setup for the maintainer, **before** the branch ruleset makes `sabotage-gate` required (the PR that adds the first key can't pass either path):
1. Turn on commit signing locally (SSH: `git config gpg.format ssh` and `git config user.signingkey ~/.ssh/<key>.pub`; or GPG), and `git config commit.gpgsign true`.
2. Make sure `git config user.email` is a verified email on your GitHub account, or GitHub can't link the commit and the gate reports "commit email not linked to a GitHub account".
3. Add the key on GitHub as a **signing** key.
4. Add `<login> <fingerprint>` to `.github/forge-signers.txt` in a PR (`ssh-keygen -lf <key>.pub` prints the SSH fingerprint; `gpg --fingerprint` the GPG one) and merge it.

To acknowledge a flagged PR after reviewing it: `git commit --allow-empty -S -m "sabotage-check: acknowledged"` on the PR branch and push. Any later push replaces the head and needs a new acknowledgement. A lost key needs a one-off admin bypass of the ruleset, recorded in that PR's description. Claude sessions never create this commit (CLAUDE.md).

## Report extraction (spec 010)
`forge agent extract` reads a threat report and makes one model call with no tools. Code then keeps only behaviors whose evidence quote appears in the report and whose ATT&CK IDs are active in the pinned bundle. The output is a proposal for later steps, never a rule.

```bash
uv run forge agent extract --report report.html            # or an https URL
uv run forge agent extract --report report.html --budget 0.50 --cassettes tests/agent/cassettes
```

Exit codes: 0 at least one behavior kept, 1 none kept (or a refusal or `max_tokens` stop, with the trace written to `agent/traces/`), 2 input or configuration error, 3 model API error. URLs must be https, resolve to public addresses, and stay under 200 KB. CI runs from cassettes only and never calls the API.

Recording cassettes (maintainer, needs an API key): `uv run forge agent extract --report tests/agent/fixtures/example_corp_report.html --cassettes tests/agent/cassettes --record`. The cassette key hashes the whole request, including the log-source vocabulary read from the installed pySigma pipelines, so a pipeline or prompt change invalidates every cassette and replay fails closed until they're recorded again. When recording, confirm that the token-counting endpoint accepts `output_config`; a 400 there shows up as exit 3.

## Rule drafting (spec 011)
`forge agent author` takes the extraction from `forge agent extract` and drafts rules for the gaps:

```bash
uv run forge agent extract --report report.html          # prints the run id
uv run forge agent author --run-id <run id>              # reads build/extraction.json
```

Planning is code only: a behavior gets a rule when its log source is supported and its technique is below **tested**, up to `--max-rules` (default 3). For each one, the model returns a rule and synthetic TP events in one call with no tools. Code writes them into a scratch worktree (`build/agent-worktrees/<run id>`, branch `agent/<id>`) under a path allowlist and sets `id`, `status: experimental`, `author` and the ATT&CK tags itself. It adds TN cases on the whole benign baseline, runs lint, convert and the fast tier, and sends errors back (case, file and hit counts only) for up to 5 iterations. The budget is shared with extraction. Agent rules can't use `not` or `|re`. A rule whose only TP evidence is agent-written stays at **tagged** in coverage (DESIGN.md D-24), and the CI comment says so. Worktrees stay until removed: `git worktree remove build/agent-worktrees/<run id>` and `git branch -D agent/<id>` (or `git worktree prune` after deleting `build/`).

## Agent pull requests (spec 012)
`forge agent pr` turns a finished authoring run into one pull request with the rules that passed, or one issue (label `agent`) when none did. `forge agent run` chains all three steps with one run id and one budget:

```bash
uv run forge agent run --report report.html --dry-run    # writes build/agent_pr.md, no GitHub calls
FORGE_BOT_TOKEN=... uv run forge agent run --report report.html
```

Before it sends anything, code checks the worktree: only **added**, regular, non-executable files on the agent allowlist, each one belonging to a rule that passed. The tree is built from those files only, with mode `100644`. Commits go through the REST Git Data API to a new `agent/<id>` branch, so there's no `git push` and the agent never updates an existing branch. The run trace is committed as `agent/runs/<run id>.jsonl`, and lint code **DF060** fails any `agent_` rule that no committed trace lists. DF060 checks that a trace is present, not that it's authentic, so review still reads it. Model and report text in the PR body sits inside fenced blocks, with control and bidi characters removed, so it can't ping anyone or render links or images. The agent never approves, merges or requests reviews.

**Token (D-26).** The token is read from `FORGE_BOT_TOKEN` only. Two kinds are accepted, and classic, OAuth and user-to-server tokens are refused:

| Kind | Setup | Identity check before any write |
|---|---|---|
| GitHub App installation token (`ghs_`) | A private GitHub App installed on this repository only. Give it exactly these repository permissions: Contents, Pull requests and Issues (read and write) and Metadata (read). Leave every other permission off, including Workflows, Administration and Actions | `GET /installation/repositories` must list this repository and nothing else |
| Fine-grained token (`github_pat_`) | Only when the repository is owned by an organization the bot account belongs to. GitHub doesn't support fine-grained tokens on a personal repository where the token holder is only a collaborator | `GET /user` must return a login listed in `.github/forge-bots.txt`, read from remote `main` through the API |

For the App, don't export a token. Point `forge agent` at the App instead, and it mints a fresh one-hour token in memory for each run, narrowed to this repository and the four permissions:

```bash
export FORGE_APP_ID=<client ID or App ID>
export FORGE_APP_KEY_FILE=~/.config/forge/app.pem   # outside the repo, chmod 600, owned by you
uv run forge agent run --report report.html
```

The command refuses a key file inside the repository, behind a symlink, owned by someone else, readable by group or others, or in a directory that group or others can write to. On Windows only the first two checks run. Adding a login to `.github/forge-bots.txt` (fine-grained path) is flagged by the sabotage check (SB030), so the maintainer approves that change.

## Agent evaluation (spec 013)
`forge agent eval` measures the agent on a benchmark set and writes a versioned report to `agent/eval/reports/`:

```bash
uv run forge agent eval build-set       # regenerate agent/eval/benchmarks/v1/set.yml from the pinned ATT&CK bundle
uv run forge agent eval pin             # fetch in rank order, pin 20 reports by SHA-256 (no text is stored)
uv run forge agent eval fetch-heldout   # held-out attack_data files into ~/.cache/detection-forge/heldout
uv run forge agent eval run             # extract + author per report, scored; never opens a PR
```

The set is built by code, not by hand (D-30). It takes the threat reports ATT&CK cites in group and campaign `uses` relationships, keeps the ones with at least 2 of the 13 seed techniques, and uses ATT&CK's own mappings as labels. Held-out TP fixtures are 12 `splunk/attack_data` files (Apache-2.0) that no rule's tests use. Only pointers are committed, and the data lives in a cache outside the repository. The authoring worktree is sparse without `agent/eval/`, held-out data is loaded only after authoring finishes, and an audit hook fails the run if any agent step opens it (D-32). Note that the sparse worktree turns on `extensions.worktreeConfig` in the repository's git config, which stays set (VERIFY: minimum git version; tested on git 2.43). Every proportion in the report comes with k/n and a Wilson 95% interval (D-33). The report also states its limits: incomplete ATT&CK labels make precision a lower bound, and the sample is small, possibly in the model's training data, and correlated within each report.

## Releases (spec 017)
Pushing a `vX.Y.Z` tag runs `.github/workflows/release.yml`. A read-only `build` job checks that the tag matches the version and points at a commit on `main`, runs the tests, and builds the sdist, wheel, coverage layer, CycloneDX SBOM and `SHA256SUMS`. It attaches the newest eval report when one exists, and refuses one that is replayed or partial (D-35). An `attest` job adds build provenance once the repository is public, and a `release` job creates a **draft** release that a person reviews and publishes (D-34). The steps are in [docs/RELEASE.md](docs/RELEASE.md).

## Next steps
1. v0.1 ships the agent and its eval harness **without** a live eval report (D-35): running the agent needs a model API key, and the maintainer chose not to spend on one for v0.1. Agent quality is therefore unmeasured. The first report (spec 013 T7), the real API cassettes (specs 010 and 011) and the agent's GitHub App (spec 012) come with a later release.
2. Graduate (`docs/WORKFLOW.md` Stage 4): make the repository public, add a demo recording, and write the launch post.

Deploying the ES|QL output: use `pipelines/es_index_template.json` (lowercase-normalized `keyword` strings with a `cased` sub-field, `EventID` as `long`). Without it, matching is case-sensitive and differs from Sigma ([ADR-0006](docs/adr/0006-case-insensitive-esql.md)).

## Origin
This project started in the maintainer's idea hub and moved here with its history. The shared workflow (`docs/WORKFLOW.md`), templates (`templates/`), and hard rules (`CLAUDE.md`) were copied over so this repo stands on its own.
