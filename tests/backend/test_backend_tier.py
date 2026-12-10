"""Spec 007 AC-2 on a real Elasticsearch. Runs only when FORGE_ES_URL is set
(backend.yml or a local `docker compose -f docker-compose.backend.yml up`)."""
import os
from pathlib import Path

import pytest
from sigma.collection import SigmaCollection

from forge.backend_es import ESClient, load_template
from forge.esql import ForgeESQLBackend
from forge.testing import run_query

REPO = Path(__file__).resolve().parents[2]
URL = os.environ.get("FORGE_ES_URL")
pytestmark = pytest.mark.skipif(not URL, reason="FORGE_ES_URL not set")

RULE = """
title: t
id: 0b5f2f8e-1c2d-4e3f-8a9b-0c1d2e3f4a5b
status: experimental
logsource: {{product: windows, category: process_access}}
detection:
    sel:
        {field}: {value}
    condition: sel
"""
EVENT = {"EventID": 10, "Channel": "Microsoft-Windows-Sysmon/Operational",
         "Image": "C:\\Windows\\System32\\LSASS.EXE", "GrantedAccess": "0X1410",
         "CommandLine": "Tool.exe SEKURLSA::LogonPasswords " + "A" * 300 + " tail-marker"}


@pytest.fixture(scope="module")
def client():
    c = ESClient(URL)
    c.wait_healthy(120)
    c.check_dedicated()
    c.cleanup_own()
    c.put_template(load_template(REPO))
    yield c
    c.delete_template()


def esql(field, value):
    from sigma.plugins import InstalledSigmaPlugins

    p = InstalledSigmaPlugins.autodiscover().pipelines
    pipe = p["sysmon"]() + p["windows-logsources"]()
    return ForgeESQLBackend(processing_pipeline=pipe).convert(
        SigmaCollection.from_yaml(RULE.format(field=field, value=value)))[0]


@pytest.mark.parametrize("field,value,hits", [
    ("Image", "'c:\\windows\\system32\\lsass.exe'", 1),
    ("Image", "'C:\\WINDOWS\\SYSTEM32\\lsass.exe'", 1),
    ("Image|endswith", "'\\Lsass.Exe'", 1),
    ("Image|startswith", "'c:\\WINDOWS'", 1),
    ("CommandLine|contains", "'sekurlsa::logonPASSWORDS'", 1),
    ("CommandLine|contains", "'tail-MARKER'", 1),          # value longer than 256 chars
    ("Image", "'C:\\WIN*\\lsass.EXE'", 1),                 # inner wildcard -> like
    ("GrantedAccess", "'0x1410'", 1),
    ("Image|cased|endswith", "'\\LSASS.EXE'", 1),
    ("Image|cased|endswith", "'\\lsass.exe'", 0),
    ("CommandLine|re", "'SEKURLSA::[A-Z]'", 1),
    ("CommandLine|re", "'sekurlsa::[a-z]'", 0),
    ("Image", "'C:\\Windows\\System32\\notepad.exe'", 0),
])
def test_operator_semantics(client, field, value, hits):  # AC-2
    q = esql(field, value)
    if "WIN*" in value:
        assert " like " in q, q  # an unescaped inner * must become a LIKE pattern
    assert "EventID==10" in q  # numeric EventID mapped long (ADR-0006)
    assert client.count_hits(q, [EVENT]) == hits, q


def test_non_ascii_difference_is_known(client):  # AC-2: documented difference, not in the differential corpus
    ev = dict(EVENT, Image="C:\\Temp\\É.EXE")
    assert client.count_hits(esql("Image|endswith", "'\\é.exe'"), [ev]) == 1
    sql = "SELECT * FROM logs WHERE Image LIKE '%\\é.exe' ESCAPE '!'"
    assert run_query(sql, [ev]) == 0  # SQLite NOCASE folds ASCII only


def test_missing_field_is_no_match_and_negation_matches(client):  # same semantics as fast tier (spec 005 AC-2a)
    pos = esql("Nonexistent", "'x'")
    assert client.count_hits(pos, [EVENT]) == 0
    rule = RULE.replace("condition: sel", "flt:\n        Nonexistent: 'x'\n    condition: sel and not flt")
    from sigma.plugins import InstalledSigmaPlugins
    p = InstalledSigmaPlugins.autodiscover().pipelines
    q = ForgeESQLBackend(processing_pipeline=p["sysmon"]() + p["windows-logsources"]()).convert(
        SigmaCollection.from_yaml(rule.format(field="Image|endswith", value="'\\lsass.exe'")))[0]
    assert client.count_hits(q, [EVENT]) == 1, q
