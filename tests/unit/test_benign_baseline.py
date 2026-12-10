"""Spec 006 AC-4 and AC-6: benign baseline v1 size and composition."""
import json
from collections import Counter
from pathlib import Path

import yaml

REPO = Path(__file__).resolve().parents[2]
BENIGN = REPO / "tests" / "benign"


def events():
    for f in sorted(BENIGN.glob("*.jsonl")):
        for line in f.read_text(encoding="utf-8").splitlines():
            yield json.loads(line)


def test_baseline_meets_design_minimums():  # AC-4
    c = Counter((e["Channel"], e["EventID"]) for e in events())
    sysmon = c[("Microsoft-Windows-Sysmon/Operational", 1)] + c[("Microsoft-Windows-Sysmon/Operational", 10)]
    assert sysmon >= 1000
    assert c[("Microsoft-Windows-Sysmon/Operational", 1)] and c[("Microsoft-Windows-Sysmon/Operational", 10)]
    security = sum(n for (ch, _), n in c.items() if ch == "Security")
    assert security >= 500
    for eid in (4624, 4662, 4768, 4769):
        assert c[("Security", eid)] > 0, eid


def test_every_baseline_file_labeled_benign():  # §5.6
    for f in BENIGN.glob("*.jsonl"):
        side = yaml.safe_load(f.with_name(f.name[:-6] + ".provenance.yml").read_text())
        assert side["source"] == "public-dataset" and side.get("benign_reason"), f.name


def test_committed_fixtures_under_10_mb():  # AC-6
    files = [*BENIGN.rglob("*.jsonl"), *(REPO / "fixtures").rglob("*.jsonl")]
    assert sum(f.stat().st_size for f in files) < 10_000_000
    assert all(f.stat().st_size <= 1_000_000 for f in files)
