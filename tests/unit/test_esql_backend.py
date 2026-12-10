"""Spec 007 AC-2, AC-2a: ForgeESQLBackend query shape per operator (ADR-0006)."""
import pytest
from sigma.collection import SigmaCollection
from sigma.exceptions import SigmaError

from forge.esql import ForgeESQLBackend

RULE = """
title: t
id: 0b5f2f8e-1c2d-4e3f-8a9b-0c1d2e3f4a5b
status: experimental
logsource: {{product: windows, category: process_creation}}
detection:
    sel:
        {field}: {value}
    condition: sel
"""


def where(field, value):
    q = ForgeESQLBackend().convert(SigmaCollection.from_yaml(RULE.format(field=field, value=value)))[0]
    return q.split("| where ", 1)[1]


@pytest.mark.parametrize("field,value,expected", [
    ("Image", "'C:\\Windows\\LSASS.EXE'", 'Image=="c:\\\\windows\\\\lsass.exe"'),
    ("Image|endswith", "'\\LSASS.EXE'", 'ends_with(Image, "\\\\lsass.exe")'),
    ("Image|startswith", "'C:\\Windows'", 'starts_with(Image, "c:\\\\windows")'),
    ("CommandLine|contains", "'SEKURLSA::'", 'CommandLine like "*sekurlsa::*"'),
    ("CommandLine", "'A*B?C'", 'CommandLine like "a*b?c"'),
    ("GrantedAccess", "'0X1410'", 'GrantedAccess=="0x1410"'),
])
def test_plain_values_lowercased(field, value, expected):
    assert where(field, value) == expected


def test_list_values_not_grouped_into_in():
    w = where("Image", "['A.EXE', 'B.EXE']")
    assert w == 'Image=="a.exe" or Image=="b.exe"'


def test_cased_uses_subfield_and_keeps_case():
    assert where("Image|cased", "'C:\\Windows\\LSASS.EXE'") == 'Image.cased=="C:\\\\Windows\\\\LSASS.EXE"'
    assert where("Image|cased|endswith", "'\\LSASS.EXE'") == 'ends_with(Image.cased, "\\\\LSASS.EXE")'


def test_re_uses_cased_subfield():
    assert where("CommandLine|re", "'SEKURLSA::[A-Z]+'") == 'CommandLine.cased rlike ".*(SEKURLSA::[A-Z]+).*"'


def test_re_i_is_an_error_naming_the_adr():
    with pytest.raises(SigmaError, match="ADR-0006"):
        where("CommandLine|re|i", "'sekurlsa'")


def test_numeric_eventid_stays_integer():
    rule = RULE.replace("logsource: {{product: windows, category: process_creation}}",
                        "logsource: {{product: windows, service: security}}")
    q = ForgeESQLBackend().convert(SigmaCollection.from_yaml(rule.format(field="EventID", value="4769")))[0]
    assert "EventID==4769" in q


def test_not_wrapped_in_coalesce_for_missing_fields():
    rule = RULE.replace("condition: sel", "flt:\n        User: 'x'\n    condition: sel and not flt")
    q = ForgeESQLBackend().convert(SigmaCollection.from_yaml(rule.format(field="Image", value="'a'")))[0]
    assert 'not coalesce(User=="x", false)' in q
