#!/usr/bin/env bash
# Rebuild the spec 006 true-positive fixtures in fixtures/attack_data/ from
# splunk/attack_data captures (Apache-2.0).
# Usage: scripts/import_seed_fixtures.sh <download-dir>
# <download-dir>/<technique>__<dir>_<file> holds each source file, downloaded from
# https://media.githubusercontent.com/media/splunk/attack_data/master/datasets/attack_techniques/<technique>/<dir>/<file>
set -euo pipefail
A=${1:?download dir}
cd "$(dirname "$0")/.."
OUT=fixtures/attack_data
U=https://github.com/splunk/attack_data/tree/master/datasets/attack_techniques
imp() {  # <out-name> <technique> <dir> <file> [import args]
  local name=$1 t=$2 d=$3 f=$4; shift 4
  uv run forge fixtures import --source attack-data-xml --license Apache-2.0 "$A/${t}__${d}_${f}" \
    --out "$OUT/$name.jsonl" --origin "splunk/attack_data $t/$d/$f" --url "$U/$t/$d" "$@"
}
imp t1003.001_creddump_process_access     T1003.001 atomic_red_team windows-sysmon_creddump.log --where EventID=10
imp t1003.001_createdump_process_creation T1003.001 atomic_red_team createdump_windows-sysmon.log --where EventID=1
imp t1003.001_art_dump_commands           T1003.001 atomic_red_team windows-sysmon.log --where EventID=1 --where CommandLine~lsass
imp t1003.002_art_reg_commands            T1003.002 atomic_red_team windows-sysmon.log --where EventID=1 --where 'Image~\reg.exe'
imp t1003.003_art_ntds_commands           T1003.003 atomic_red_team windows-sysmon.log --where EventID=1 --where CommandLine~ntds
imp t1003.006_mimikatz_dcsync             T1003.006 mimikatz xml-windows-security.log --where Channel=Security
imp t1558.003_spn_request_rc4             T1558.003 kerberoasting_spn_request_with_rc4_encryption windows-xml.log --where Channel=Security
imp t1558.003_rubeus_process_creation     T1558.003 rubeus windows-sysmon.log --where EventID=1
imp t1558.004_preauth_disabled            T1558.004 powershell windows-security-xml.log --where Channel=Security
imp t1555.003_braodo_file_events          T1555.003 browser_credential_info_temp braodo_browser_info.log --where EventID=11
imp t1552.001_filezilla_object_access     T1552.001 file_xml_config filezilla_obj.log --where Channel=Security
imp t1552.002_autoadminlogon_reg          T1552.002 autoadminlogon windows-sysmon.log --where EventID=1 --where 'Image~\reg.exe'
imp t1552.006_findstr_gpp                 T1552.006 findstr_gpp_discovery windows-security.log --where EventID=1
imp t1649_certify_certipy                 T1649 certify_abuse certify_esc1_abuse_sysmon.log --where EventID=1
