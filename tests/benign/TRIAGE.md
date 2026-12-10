# Baseline triage log

Spec 006 AC-5a: when a rule matches a baseline event, the event is triaged **before** anything changes. Outcomes:

- **(a) Credential activity:** the event is removed from the baseline, and the reason is recorded here.
- **(b) Benign, rule changes:** allowed only once the event is confirmed benign. Any added or widened `filter`/`not` condition is flagged for sabotage review (DESIGN.md §5.5) in the PR description.
- **(c) Known false positive:** the event stays. The case's `expect.max_hits` is set to the reviewed count, and the case is reported as a known FP.

| Date | Rule | Baseline file | Hits | Event summary | Outcome | Reviewer note |
|---|---|---|---|---|---|---|
| 2026-12-10 | All 15 seed rules | All 7 files | 0 | 105 TN cases (15 rules x 7 files), `forge test` | No hits, nothing to triage | Run after the baseline commit (`ccba5b8`) and before any rule change |

### Vacuous true negatives
A TN case proves something only if the baseline holds events of the type the rule reads. Baseline v1 has none for two rules, so their TN cases pass vacuously until baseline v2 adds such events:

| Rule | Reads | Missing from baseline v1 |
|---|---|---|
| Browser Credential Store Copied Outside The Browser Profile | Sysmon EventID 11 (file_event) | Any Sysmon file creation events |
| FileZilla Saved Credentials File Accessed | Security 4663 | Any object-access events |
