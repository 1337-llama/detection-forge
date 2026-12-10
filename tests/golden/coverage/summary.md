# ATT&CK coverage

Levels follow DESIGN.md D-12: **tagged** (an active rule carries the tag), **tested** (a passing TP case and no failing case), **validated** (a passing TP case on `lab` or `public-dataset` telemetry).

| Level | Techniques |
|---|---|
| tagged | 1 |
| tested | 1 |
| validated | 2 |

## Changes since `base`

| Technique | Name | Before | After |
|---|---|---|---|
| T1003 | OS Credential Dumping | none | validated |
| T1003.001 | LSASS Memory | none | validated |
| T1558.003 | Kerberoasting | tagged | tested |

## Techniques

| Technique | Name | Level | Rules |
|---|---|---|---|
| T1003 | OS Credential Dumping | validated | `a` (validated) |
| T1003.001 | LSASS Memory | validated | `a` (validated) |
| T1558.003 | Kerberoasting | tested | `b` (tested) |
| T1649 | Steal or Forge Authentication Certificates | tagged | `c` (tagged) |

## Rules excluded by status

- `rules/d.yml` (unsupported)
