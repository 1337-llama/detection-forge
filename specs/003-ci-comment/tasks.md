# Tasks 003: CI workflow and PR comment

- [ ] T1: `summary.schema.json` and `forge summarize`; tests (AC-2)
- [ ] T2: `forge report` with size cap, schema check, Markdown/HTML escaping, mention neutralizing, length cap; tests (AC-5, AC-6)
- [ ] T3: `ci.yml` with read-only permissions and SHA-pinned actions (AC-1, AC-2, AC-8)
- [ ] T4: `forge comment-target` helper that resolves the PR (head repo, branch, SHA) and checks `summary.commit`; tests with fork payloads (AC-4, AC-4a)
- [ ] T4b: `comment.yml` on `workflow_run`, updating only a marker comment authored by `github-actions[bot]` (AC-3, AC-4b)
- [ ] T5: Workflow tests that parse permissions, pins and triggers (AC-1, AC-4, AC-8)
- [ ] T6: Record CI timing and AC evidence in the PR (AC-7)
