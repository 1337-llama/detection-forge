# Plan 006: Seed rule set, fixtures and benign baseline

## Approach
For each technique, read the public dataset metadata (splunk/attack_data YAML next to each dataset), import a trimmed excerpt with spec 004's importer, write or adapt the rule, add TP and TN cases, and run `forge test`. Build the benign baseline first, before writing the new rules, so its selection can't be shaped by them.

## Candidate sources (splunk/attack_data, Apache-2.0)
| Technique | Dataset directory |
|---|---|
| T1003.001 | `T1003.001/atomic_red_team` |
| T1003.002 | `T1003.002/atomic_red_team`, `serioussam` |
| T1003.003 | `T1003.003/atomic_red_team` |
| T1003.004 | `T1003.004/NoLMHash` |
| T1003.006 | `T1003.006/mimikatz`, `impacket` |
| T1558.003 | `T1558.003/kerberoasting_spn_request_with_rc4_encryption`, `rubeus` |
| T1558.004 | `T1558.004/getaduser`, `powerview` |
| T1555.003 | `T1555.003/browser_credential_info_temp` |
| T1555.004 | `T1555.004/vaultcli_creds` |
| T1552.001 | `T1552.001/file_xml_config` |
| T1552.002 | `T1552.002/autoadminlogon` |
| T1552.006 | `T1552.006/findstr_gpp_discovery` |
| T1649 | `T1649/certify_abuse` |
Benign background: captures for techniques outside TA0006 (chosen in the PR, with the list recorded in `tests/benign/README.md`).

## Test approach
| Acceptance criterion | Test type |
|---|---|
| AC-1 | `forge lint`; a test counting rules and techniques |
| AC-2, AC-3 | `forge test --require-coverage` in CI |
| AC-4 | test counting baseline events by channel and EventID |
| AC-5 | review of `tests/benign/README.md`; baseline committed in a separate commit before the new rules |
| AC-6 | `forge cases check`; size test |
| AC-7 | README review |

## Risks and mitigations
| Risk | Mitigation |
|---|---|
| A dataset lacks the event type a rule needs | Pick another listed dataset, or change the rule's technique choice within AC-1 |
| Rules overfit to one capture | Spec 016 mutation tests (M6); keep rules behavior-based, not hash- or path-specific |
