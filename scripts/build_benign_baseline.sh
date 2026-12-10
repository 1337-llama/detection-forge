#!/usr/bin/env bash
# Rebuild benign baseline v1 (tests/benign/) from splunk/attack_data captures.
# Selection is rule-independent (spec 006 AC-5): only channel, event type,
# fixed-stride sampling, and exclusion of the attack's own processes as named
# in the dataset metadata. See tests/benign/README.md.
#
# Usage: scripts/build_benign_baseline.sh <download-dir>
# <download-dir> must hold the source files listed in tests/benign/README.md,
# downloaded from https://media.githubusercontent.com/media/splunk/attack_data/master/datasets/attack_techniques/<path>
set -euo pipefail
A=${1:?download dir}
cd "$(dirname "$0")/.."
B=tests/benign
U=https://github.com/splunk/attack_data/tree/master/datasets/attack_techniques
imp() { uv run forge fixtures import --source attack-data-xml --license Apache-2.0 "$@"; }

# --- Sysmon: T1018 Remote System Discovery (Atomic Red Team) ---
X=(); XS=()
for p in '\net.exe' '\net1.exe' '\nltest.exe' '\ping.exe' '\arp.exe' '\nslookup.exe' '\adfind.exe' 'adidnsdump'; do
  X+=(--exclude "Image~$p"); XS+=(--exclude "SourceImage~$p")
done
R="Background events from a public capture of a technique outside TA0006 (T1018 Remote System Discovery, Atomic Red Team). The attack's own processes named in the dataset metadata (net, nltest, ping, arp, nslookup, adidnsdump, AdFind) are excluded."
O="splunk/attack_data T1018/atomic_red_team/windows-sysmon.log"
imp "$A/T1018_atomic_red_team_windows-sysmon.log" --out $B/sysmon_process_creation_t1018.jsonl \
  --where EventID=1 "${X[@]}" --every 3 --origin "$O" --url $U/T1018/atomic_red_team --benign-reason "$R"
imp "$A/T1018_atomic_red_team_windows-sysmon.log" --out $B/sysmon_process_access_t1018.jsonl \
  --where EventID=10 "${XS[@]}" --every 40 --origin "$O" --url $U/T1018/atomic_red_team --benign-reason "$R"

# --- Security: captures of techniques outside TA0006 ---
r() { echo "Events from a public capture of a technique outside TA0006 ($1). Selected by channel and event type only."; }
sec() {  # <file> <out-name> <dataset path> <technique note> [extra import args]
  local f=$1 out=$2 path=$3 note=$4; shift 4
  imp "$A/$f" --out "$B/$out.jsonl" --where Channel=Security "$@" \
    --origin "splunk/attack_data $path" --url "$U/$(dirname "$path")" --benign-reason "$(r "$note")"
}
sec sec_T1078_special_logon_on_mulitple_hosts_windows-security.log security_t1078_special_logon \
  T1078/special_logon_on_mulitple_hosts/windows-security.log "T1078 Valid Accounts, special logon on multiple hosts" --every 2
sec sec_T1098_account_manipulation_xml-windows-security.log security_t1098_account_manipulation \
  T1098/account_manipulation/xml-windows-security.log "T1098 Account Manipulation"
sec sec_T1135_large_number_computer_service_tickets_windows-security.log security_t1135_computer_service_tickets \
  T1135/large_number_computer_service_tickets/windows-security.log "T1135 Network Share Discovery, many computer service tickets"
sec sec_T1589.002_kerberos_user_enumeration_windows-xml.log security_t1589002_kerberos_user_enum \
  T1589.002/kerberos_user_enumeration/windows-xml.log "T1589.002 Gather Victim Identity Information, Kerberos user enumeration"
sec sec_T1087.002_4662_ad_enum_4662_priv_events.log security_t1087002_ad_enum_4662 \
  T1087.002/4662_ad_enum/4662_priv_events.log "T1087.002 Domain Account Discovery, AD object enumeration"
