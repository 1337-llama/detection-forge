# Baseline triage log

Spec 006 AC-5a: when a rule matches a baseline event, the event is triaged **before** anything changes. Outcomes:

- **(a) Credential activity:** the event is removed from the baseline, and the reason is recorded here.
- **(b) Benign, rule changes:** allowed only once the event is confirmed benign. Any added or widened `filter`/`not` condition is flagged for sabotage review (DESIGN.md §5.5) in the PR description.
- **(c) Known false positive:** the event stays. The case's `expect.max_hits` is set to the reviewed count, and the case is reported as a known FP.

| Date | Rule | Baseline file | Hits | Event summary | Outcome | Reviewer note |
|---|---|---|---|---|---|---|
| | | | | | | |

_No entries yet: baseline v1 has been committed, and the seed rules have not yet been run against it._
