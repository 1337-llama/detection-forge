import hashlib
import json
import shutil
from pathlib import Path

import pytest

from forge.lint import LintContext
from forge.lint.checks import load_yaml

REPO = Path(__file__).resolve().parent.parent
SAMPLES = REPO / "tests" / "unit" / "samples"
SCHEMA = json.loads((REPO / "forge" / "data" / "sigma-detection-rule-schema.json").read_text())

VALID_RULE = """\
title: Test Rule
id: 0b5f2f8e-1c2d-4e3f-8a9b-0c1d2e3f4a5b
status: experimental
description: A valid test rule.
references:
    - https://example.com/report
author: detection-forge
date: 2026-12-09
tags:
    - attack.credential-access
    - attack.t1003.001
logsource:
    category: process_access
    product: windows
detection:
    selection:
        TargetImage|endswith: '\\\\lsass.exe'
    condition: selection
falsepositives:
    - Unknown
level: high
"""


@pytest.fixture
def mini_attack(tmp_path):
    """A tiny ATT&CK bundle plus a matching lock file, for offline tests."""
    bundle = tmp_path / "attack-mini.json"
    shutil.copy(SAMPLES / "attack-mini.json", bundle)
    lock = tmp_path / "attack.lock"
    lock.write_text(json.dumps({
        "version": "test", "url": "https://example.com/attack-mini.json",
        "sha256": hashlib.sha256(bundle.read_bytes()).hexdigest(), "path": str(bundle),
    }))
    return lock


@pytest.fixture
def ctx(tmp_path):
    return LintContext(root=tmp_path, schema=SCHEMA,
                       techniques=frozenset({"T1003", "T1003.001"}))


def write_rule(root: Path, rel: str, text: str) -> Path:
    p = root / rel
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(text)
    return p


def mutate(text: str, **changes) -> str:
    """Return VALID_RULE-like YAML with top-level keys replaced (None deletes)."""
    import yaml
    data = load_yaml(text)
    for k, v in changes.items():
        if v is None:
            data.pop(k, None)
        else:
            data[k] = v
    return yaml.safe_dump(data, sort_keys=False)
