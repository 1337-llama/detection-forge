import json

import pytest

from forge.attack import AttackDataError, AttackLock, load_techniques


def test_loads_active_techniques_only(mini_attack, tmp_path):
    ids = load_techniques(AttackLock.load(mini_attack), tmp_path)
    assert ids == {"T1003", "T1003.001"}


def test_hash_mismatch_names_both_hashes(mini_attack, tmp_path):  # AC-10
    lock = json.loads(mini_attack.read_text())
    with open(lock["path"], "a") as f:
        f.write(" ")
    with pytest.raises(AttackDataError) as e:
        load_techniques(AttackLock.load(mini_attack), tmp_path)
    assert lock["sha256"] in str(e.value) and "got" in str(e.value)


def test_missing_bundle(mini_attack, tmp_path):
    lock = json.loads(mini_attack.read_text())
    lock["path"] = str(tmp_path / "nope.json")
    mini_attack.write_text(json.dumps(lock))
    with pytest.raises(AttackDataError, match="fetch_attack"):
        load_techniques(AttackLock.load(mini_attack), tmp_path)
