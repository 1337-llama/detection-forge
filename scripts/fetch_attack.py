"""Download the pinned ATT&CK bundle into the cache and verify its SHA-256.

Usage: python scripts/fetch_attack.py [--root .]
Exits non-zero if the download or the hash check fails (spec 001 AC-15).
"""

from __future__ import annotations

import argparse
import hashlib
import json
import sys
import urllib.request
from pathlib import Path

LOCK = Path(__file__).resolve().parent.parent / "forge" / "data" / "attack.lock"


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--root", type=Path, default=Path("."))
    ap.add_argument("--lock", type=Path, default=LOCK)
    args = ap.parse_args()
    lock = json.loads(args.lock.read_text(encoding="utf-8"))
    dest = args.root / lock["path"]
    if dest.is_file() and hashlib.sha256(dest.read_bytes()).hexdigest() == lock["sha256"]:
        print(f"ok (cached): {dest}")
        return 0
    dest.parent.mkdir(parents=True, exist_ok=True)
    tmp = dest.with_suffix(".part")
    with urllib.request.urlopen(lock["url"], timeout=120) as resp, open(tmp, "wb") as f:
        while chunk := resp.read(1 << 20):
            f.write(chunk)
    actual = hashlib.sha256(tmp.read_bytes()).hexdigest()
    if actual != lock["sha256"]:
        tmp.unlink()
        print(f"error: hash mismatch: expected {lock['sha256']}, got {actual}", file=sys.stderr)
        return 1
    tmp.replace(dest)
    print(f"ok: {dest}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
