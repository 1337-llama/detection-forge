import json
from pathlib import Path

import pytest
import yaml
from click.testing import CliRunner

from forge.cli import main
from forge.fixtures import FixtureError, Where, fetch_pointers, flatten_xml_event, sha256_file

SAMPLE = Path(__file__).parent / "samples" / "attack_data_sample.log"


def imp(tmp_path, *args):
    out = tmp_path / "fixtures" / "x.jsonl"
    r = CliRunner().invoke(main, ["fixtures", "import", "--source", "attack-data-xml", str(SAMPLE),
                                  "--out", str(out), "--origin", "sample", "--license", "Apache-2.0", *args])
    return r, out


def test_flatten_native_fields():  # AC-2
    ev = flatten_xml_event(SAMPLE.read_text().splitlines()[0])
    assert ev["EventID"] == 10 and isinstance(ev["EventID"], int)
    assert ev["Channel"] == "Microsoft-Windows-Sysmon/Operational"
    assert ev["Provider_Name"] == "Microsoft-Windows-Sysmon"
    assert ev["Computer"] == "ws01.example.com" and ev["TimeCreated"].startswith("2026")
    assert ev["TargetImage"] == "C:\\Windows\\system32\\lsass.exe"


def test_doctype_rejected():
    with pytest.raises(FixtureError):
        flatten_xml_event('<!DOCTYPE x [<!ENTITY a "b">]><Event/>')


def test_import_filters_and_sidecar(tmp_path):  # AC-3
    r, out = imp(tmp_path, "--where", "EventID=10", "--where", "TargetImage~LSASS")
    assert r.exit_code == 0, r.output
    events = [json.loads(l) for l in out.read_text().splitlines()]
    assert len(events) == 1 and events[0]["SourceImage"].endswith("dumper.exe")
    side = yaml.safe_load(out.with_name("x.provenance.yml").read_text())
    assert side["source"] == "public-dataset" and side["license"] == "Apache-2.0"
    assert side["sha256"] == sha256_file(out) and side["trimmed_from"] == sha256_file(SAMPLE)
    assert side["filters"] == ["EventID=10", "TargetImage~LSASS"]


def test_where_field_names_case_sensitive_values_not():
    ev = {"TargetImage": "C:\\X\\LSASS.EXE"}
    assert Where.parse("TargetImage~lsass").matches(ev)
    assert not Where.parse("Missing=x").matches(ev)


def test_limit(tmp_path):
    r, out = imp(tmp_path, "--limit", "2")
    assert r.exit_code == 0 and len(out.read_text().splitlines()) == 2


def test_size_cap(tmp_path, monkeypatch):  # AC-4
    monkeypatch.setattr("forge.fixtures.MAX_FIXTURE_BYTES", 100)
    r, out = imp(tmp_path)
    assert r.exit_code == 1 and "max 100" in r.output and not out.exists()


def _pointer(root, url, sha):
    p = root / "fixtures" / "pointers" / "p.yml"
    p.parent.mkdir(parents=True)
    p.write_text(yaml.safe_dump({"url": url, "sha256": sha, "license": "unclear", "format": "jsonl"}))
    return p


class _Resp:
    def __init__(self, data): self.data = data
    def read(self, n=-1): return self.data
    def __enter__(self): return self
    def __exit__(self, *a): return False


def _serve(monkeypatch, data):
    monkeypatch.setattr("forge.fixtures.urllib.request.urlopen", lambda url, timeout: _Resp(data))


def test_fetch_ok_and_cached(tmp_path, monkeypatch):  # AC-5
    data = b'{"EventID": 1}\n'
    _serve(monkeypatch, data)
    import hashlib
    _pointer(tmp_path, "https://example.com/p.jsonl", hashlib.sha256(data).hexdigest())
    assert fetch_pointers(tmp_path) == []
    assert (tmp_path / ".cache/fixtures/p.jsonl").read_bytes() == data


def test_fetch_rejects_non_https_pointer(tmp_path, monkeypatch):
    _serve(monkeypatch, b"x")
    _pointer(tmp_path, "file:///etc/passwd", "0" * 64)
    errs = fetch_pointers(tmp_path)
    assert len(errs) == 1 and "invalid pointer" in errs[0]


def test_bad_event_id():
    with pytest.raises(FixtureError, match="EventID"):
        flatten_xml_event("<Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'><System><EventID>x</EventID></System></Event>")


def test_license_required(tmp_path):
    out = tmp_path / "x.jsonl"
    r = CliRunner().invoke(main, ["fixtures", "import", "--source", "attack-data-xml", str(SAMPLE),
                                  "--out", str(out), "--origin", "s"])
    assert r.exit_code == 2 and "license" in r.output.lower()


def test_fetch_hash_mismatch(tmp_path, monkeypatch):  # AC-5
    _serve(monkeypatch, b"x\n")
    _pointer(tmp_path, "https://example.com/p.jsonl", "0" * 64)
    errs = fetch_pointers(tmp_path)
    assert len(errs) == 1 and "hash mismatch" in errs[0]
    r = CliRunner().invoke(main, ["fixtures", "fetch", "--root", str(tmp_path)])
    assert r.exit_code == 1
