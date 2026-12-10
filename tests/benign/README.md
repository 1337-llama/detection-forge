# Benign baseline v1

Shared true-negative fixtures (DESIGN.md §5.6, spec 006). Every rule needs at least one `true_negative` case on a file here (FR-005). The authoring agent can't write to this directory (NFR-003).

## Selection method (rule-independent, spec 006 AC-5)
The baseline was built **before** any new seed rule was written, in its own commit, and its selection doesn't look at any rule:

1. **Source:** captures in [splunk/attack_data](https://github.com/splunk/attack_data) (Apache-2.0) of techniques **outside TA0006 Credential Access**. All captures come from Splunk Attack Range lab domains (`attackrange.local`). The user and host names in them are lab-generated.
2. **Filter by event type only:** `EventID=1` / `EventID=10` for Sysmon, `Channel=Security` for Security.
3. **Exclude the attack's own processes** as named in the dataset metadata (Sysmon only; the Security captures have no process-level attack metadata).
4. **Fixed-stride sampling** (`--every N`) where needed to keep each file under 1 MB (ADR-0005).
5. Non-XML lines that some files mix in are skipped and the count is recorded in the sidecar `filters`.

`scripts/build_benign_baseline.sh <download-dir>` rebuilds every file byte for byte. Each sidecar records the exact filters, the source file's SHA-256 (`trimmed_from`) and why the events are benign (`benign_reason`).

"Benign" here means *not credential access*. Some files are attack events of other tactics (discovery, account manipulation), which makes them useful hard negatives. A rule that fires on them is triaged under [TRIAGE.md](TRIAGE.md), never silently fixed.

## Files
| File | Source (splunk/attack_data) | Technique (tactic) | Selection | Events |
|---|---|---|---|---|
| `sysmon_process_creation_t1018.jsonl` | `T1018/atomic_red_team/windows-sysmon.log` | T1018 (Discovery) | EventID 1, attack processes excluded, every 3rd | 455 |
| `sysmon_process_access_t1018.jsonl` | `T1018/atomic_red_team/windows-sysmon.log` | T1018 (Discovery) | EventID 10, attack processes excluded, every 40th | 648 |
| `security_t1078_special_logon.jsonl` | `T1078/special_logon_on_mulitple_hosts/windows-security.log` | T1078 (Defense Evasion, Persistence, Privilege Escalation, Initial Access) | Security channel, every 2nd | 474 |
| `security_t1098_account_manipulation.jsonl` | `T1098/account_manipulation/xml-windows-security.log` | T1098 (Persistence, Privilege Escalation) | Security channel | 430 |
| `security_t1135_computer_service_tickets.jsonl` | `T1135/large_number_computer_service_tickets/windows-security.log` | T1135 (Discovery) | Security channel | 51 |
| `security_t1589002_kerberos_user_enum.jsonl` | `T1589.002/kerberos_user_enumeration/windows-xml.log` | T1589.002 (Reconnaissance) | Security channel | 21 |
| `security_t1087002_ad_enum_4662.jsonl` | `T1087.002/4662_ad_enum/4662_priv_events.log` | T1087.002 (Discovery) | Security channel | 125 |

## Totals (checked by `tests/unit/test_benign_baseline.py`)
| Log | Events | Required (§5.6) |
|---|---|---|
| Sysmon (1 process creation, 10 process access) | 1,103 (455 + 648) | ≥ 1,000 |
| Security | 1,101, including 4624 (45), 4662 (125), 4768 (21), 4769 (62) | ≥ 500 with 4624, 4662, 4768, 4769 |

## Known limits
- One Sysmon capture (T1018) supplies all Sysmon events, so host diversity is low. Baseline v2 should add captures from more hosts.
- `T1589.002` is Kerberos user enumeration, which sits close to credential activity (failed AS requests). It is kept as a hard negative for the Kerberos rules. Any rule hit on it is triaged in TRIAGE.md.
