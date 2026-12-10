"""Spike for ADR-0006 (not product code; lives only on the spike branch)."""
import json, sys, urllib.request

ES = sys.argv[1]


def call(method, path, body=None, ctype="application/json"):
    data = None if body is None else (body if isinstance(body, bytes) else json.dumps(body).encode())
    req = urllib.request.Request(ES + path, data=data, method=method, headers={"Content-Type": ctype})
    try:
        with urllib.request.urlopen(req) as r:
            return r.status, json.loads(r.read() or b"{}")
    except urllib.error.HTTPError as e:
        return e.code, json.loads(e.read() or b"{}")


tmpl = {"index_patterns": ["forge-*"], "template": {
    "settings": {"number_of_replicas": 0, "analysis": {"normalizer": {"lc": {"type": "custom", "filter": ["lowercase"]}}}},
    "mappings": {"properties": {"EventNum": {"type": "long"}}, "dynamic_templates": [{"strings": {"match_mapping_type": "string", "mapping": {
        "type": "keyword", "normalizer": "lc", "ignore_above": 32766,
        "fields": {"cased": {"type": "keyword", "ignore_above": 32766}}}}}]}}}
print("template", call("PUT", "/_index_template/forge", tmpl))
print("index", call("PUT", "/forge-spike"))
doc = {"Image": "C:\\Windows\\System32\\LSASS.EXE", "GrantedAccess": "0X1410", "EventID": "10",
       "CommandLine": "Tool.exe SEKURLSA::LogonPasswords", "EventNum": 10, "Uni": "STRAßE.EXE",
       "LongCmd": "A" * 300 + " tail-marker"}
print("doc", call("POST", "/forge-spike/_doc?refresh=true", doc))
print("other", call("PUT", "/other-index/_doc/1?refresh=true", {"Image": "x"}))

checks = {
    "eq_lower_literal": 'Image == "c:\\\\windows\\\\system32\\\\lsass.exe"',
    "eq_mixed_literal": 'Image == "C:\\\\Windows\\\\System32\\\\LSASS.EXE"',
    "ends_with_lower": 'ends_with(Image, "\\\\lsass.exe")',
    "starts_with_lower": 'starts_with(Image, "c:\\\\windows")',
    "like_lower": 'Image like "*\\\\\\\\system32\\\\\\\\*"',
    "like_contains_lower": 'CommandLine like "*sekurlsa::*"',
    "eq_hex_lower": 'GrantedAccess == "0x1410"',
    "rlike_cased_upper": 'Image.cased rlike ".*LSASS\\\\.EXE"',
    "rlike_cased_lower": 'Image.cased rlike ".*lsass\\\\.exe"',
    "rlike_cased_ci_flag": 'Image.cased rlike "(?i).*lsass\\\\.exe"',
    "eq_cased_exact": 'Image.cased == "C:\\\\Windows\\\\System32\\\\LSASS.EXE"',
    "eq_eventid_text": 'EventID == "10"',
    "eq_eventid_int_on_keyword": 'EventID == 10',
    "long_eventid_int": 'EventNum == 10',
    "long_eventid_text": 'EventNum == "10"',
    "unicode_lower": 'Uni == "straße.exe"',
    "unicode_upper_literal_eq": 'Uni == "STRASSE.EXE"',
    "long_cmdline_eq": 'LongCmd like "*tail-marker*"',
}
for name, cond in checks.items():
    q = f"from forge-* | where {cond}"
    code, res = call("POST", "/_query?format=json", {"query": q})
    print(f"CHECK {name}: http={code} rows={len(res.get('values', [])) if code == 200 else res}")
    if name == "eq_lower_literal" and code == 200:
        print("  returned value:", res["values"][0] if res.get("values") else None, res.get("columns", [])[:3])
code, res = call("POST", "/_query?format=json", {"query": "from * | stats c = count(*) by _index"})
print("FROM_STAR", code, json.dumps(res.get("values", res))[:500])
code, res = call("POST", "/_query?format=json", {"query": "from * metadata _index | stats c = count(*) by _index"})
print("FROM_STAR_META", code, json.dumps(res.get("values", res))[:500])
