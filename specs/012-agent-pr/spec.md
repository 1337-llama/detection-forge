# Spec 012: Agent PR and issue creation, traces

| Field | Value |
|---|---|
| Status | Ready |
| Traces to | FR-011, FR-012, NFR-003, NFR-005, T-01, T-03, T-07, T-11, ADR-0004, DESIGN.md §5.7, §6.4, §8.5, §11, D-26, D-27, D-28 |
| Milestone | M4 |
| Depends on | Specs 009 (gate, `forge-bots.txt`), 010 (extraction, traces), 011 (authoring worktree, `authoring.json`) |

## Summary
`forge agent pr --authoring build/authoring.json` turns a finished authoring run into **one pull request** with the passed rules, or into **one issue** when nothing passed (§8.5). It uses a dedicated bot account's fine-grained token (D-26). Commits are created through the GitHub REST Git Data API, so the agent holds no git credentials (D-27). The run's trace is committed to the PR branch under `agent/runs/` (D-28), and lint checks that every agent rule has one. `forge agent run --report <file|url>` chains extract, author and pr. The agent never merges, approves or labels its way past the gate; CI and the maintainer decide.

```mermaid
flowchart LR
  A[authoring.json + worktree] --> G{any rule passed?}
  G -->|yes| C[path guard] --> T[commit via Git Data API, bot token] --> P[open PR: template + trace]
  G -->|no| I[open issue: extraction + gaps]
  P --> CI[CI, sabotage gate, review]
```

## User stories
- As a threat intel analyst, I want `forge agent run --report <url>` to end in a PR I can review, or an issue that says why not (UC-03).
- As the maintainer, I want every agent PR to show where each rule came from, what it cost and how it was tested, and to be unable to touch anything outside the agent's paths (NFR-003, NFR-005, T-07).

## Acceptance criteria (EARS)

### Credentials (D-26)
- AC-1: THE command SHALL read the token only from `FORGE_BOT_TOKEN`, never from arguments or files, and SHALL never write it to output, traces or errors. Before any write it SHALL call `GET /user` and refuse (exit 2) unless the login is listed in the base `.github/forge-bots.txt`, so that a maintainer token can't be used by mistake and the agent's account can never count as a reviewer or signer for the gate (spec 009).
- AC-2: The documented token scope (README) SHALL be a fine-grained token on this repository only, with Contents and Pull requests read and write, Issues read and write, and Metadata read; no Workflows, Administration or Actions. VERIFY in T1: that fine-grained tokens without the Workflows permission can't create or update files under `.github/workflows/`. VERIFY in T1: whether a bot user can get a fine-grained token for a repository owned by another personal account (fine-grained tokens may reach only repositories owned by their resource owner). IF it can't, THEN the fallback is a GitHub App installed on this repository only, with the same permissions and its installation token in `FORGE_BOT_TOKEN`; a classic repo-scoped token is not an option (its `repo` scope reaches every repository the account can).

### Path guard (NFR-003)
- AC-3: Before creating anything, code SHALL check that `run_id` is lowercase hex, list the worktree's changes against the base commit, and refuse (exit 2) unless every change is an **added** regular file matching the spec 011 allowlist or `agent/runs/<run_id>.jsonl`, every added rule file is named in a `passed` result of `authoring.json`, and every added case and fixture file belongs to one of those passed rules (no orphans). Files of failed behaviors SHALL already be gone (spec 011); IF any remain, THEN the run aborts. Symlinks, executables, submodules and directories that aren't plain are refused.
- AC-3a: The tree SHALL be built only from that vetted list: code reads each file's bytes itself (no following links) and creates every tree entry with mode `100644`. Nothing else in the worktree reaches the API.
- AC-4: The base commit SHALL still be the tip of `main` (`GET /repos/{repo}/git/ref/heads/main`); IF `main` moved, THEN code SHALL rebuild the tree on the new tip only if none of the added paths exist there, and otherwise exit 2.

### Commit and PR (D-27, FR-011)
- AC-5: Code SHALL create blobs, one tree based on the base tree, and one commit through the Git Data API, then the branch `agent/<run_id[:12]>`, then the PR against `main`. It SHALL NOT use `git push`, force-update a ref, or touch any existing branch. The commit message SHALL be `agent: <n> rule(s) for <techniques>` with the run id.
- AC-6: THE PR body SHALL follow `agent/templates/pr.md`: summary; per rule its title, file, ATT&CK IDs, log source, the model's rationale and false-positive notes, iterations and cost; fixture provenance (`synthetic`, `origin: agent`), with the statement that the rule stays at `tagged` until a human adds non-synthetic TP evidence (D-24); the evidence quote; the plan's skipped behaviors and reasons; model, prompt versions, total cost and budget; the trace path. Every piece of model- or report-derived text SHALL have bidi and other control characters (Unicode category Cc and Cf, except newline and tab) removed and SHALL be placed in a fenced code block whose fence is longer than any backtick run in it, so it can't render links, images or `@` mentions or hide text (T-01). The rule's `references` field is set by code to the report URL (or file hash) from extraction, not taken from the model; the body lists it as such. The body SHALL be capped at 60,000 characters.
- AC-7: THE PR SHALL be opened as a normal PR with the label `agent` (created if missing), never as auto-merge, and the command SHALL NOT request reviewers by API beyond what CODEOWNERS does, approve, comment as a review, or add any other label.

### Issue on failure (§8.5)
- AC-8: WHEN no behavior passed (including when nothing was planned), THE command SHALL open one issue labeled `agent` with the extraction summary (behaviors, ATT&CK IDs, quotes in fenced blocks), the plan's skip reasons, each failed behavior's last errors (as produced by spec 011, so no fixture content), cost and the run id. No branch is created.

### Trace (D-28, NFR-005)
- AC-9: THE PR commit SHALL include `agent/runs/<run_id>.jsonl`: every trace record for the run id (extract, plan, author, author-result, and one `step: "pr"` record with the PR number), as written by specs 010 and 011, which hold hashes and counts but no report text, prompts' report content, or secrets. Code SHALL refuse to commit a trace that contains the token value or any line over 64 KB.
- AC-10: `forge lint` SHALL report a new code `DF060` for any rule whose file name starts with `agent_` when no `agent/runs/*.jsonl` record of step `author-result` lists that file. This is the CI half of NFR-005: an agent rule can't arrive without its trace, whoever opens the PR. DF060 checks that a trace is present, not that it is authentic: anyone can write a JSONL file, so review still reads it.

### End to end
- AC-11: `forge agent run --report <file|url>` SHALL run extract, author and pr with one run id and one budget, stopping with the first non-zero exit code of a step except that "nothing kept" and "nothing passed" still go to the issue path. `--dry-run` SHALL write the PR or issue body to `build/agent_pr.md` and make no GitHub calls.
- AC-12: Tests SHALL use a fake GitHub API (recorded request and response pairs; no network) to cover: a PR with two rules; the issue path; a non-bot token (refused); a worktree with a modified existing file, an extra file outside the allowlist, a leftover failed file, a symlink, an executable file, an orphan case or fixture, or a non-hex run id (all refused); tree entries all mode `100644`; `main` moved with and without a path clash; hostile rationale text containing backticks, `@` mentions, image and link markdown, and bidi controls (all inert or stripped in the body); the token never appearing in output or the committed trace; `DF060` with and without a trace; `--dry-run` making no calls.

## Known limitations
- **Commits are probably unsigned.** VERIFY in T1: whether commits created through the Git Data API with a user or App token are signed by GitHub. The design does not rely on it; branch rules should not require signed commits on `agent/*` branches.
- **Review is still the control.** The PR shows rationale and evidence, but whether a rule is any good is the reviewer's call; CI only proves it fires on its own synthetic events and stays quiet on the benign baseline.
- **One account per bot.** A dedicated machine account is the simplest identity for v0.1. VERIFY in T1: GitHub's terms on machine accounts (one free machine account per person). A GitHub App is the v0.2 alternative.

## Out of scope
- Running the agent as a GitHub Action (v0.2; DESIGN §2.3 keeps it a local CLI because an Action needs an API key in CI).
- Updating an existing agent PR; each run opens a new one.
- The agent container (D-25 still holds: no model-written code runs).

## Open questions
None. Choices are recorded as D-26 to D-28 with recommendations; the maintainer can override any of them on the spec PR.
