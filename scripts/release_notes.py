"""Print the CHANGELOG.md section for a version (spec 017 AC-7).

Usage: python scripts/release_notes.py 0.1.0 [CHANGELOG.md]
Exit 0 with the section body on stdout, or 1 if the section is missing or empty.
"""
from __future__ import annotations

import re
import sys
from pathlib import Path

HEADING = re.compile(r"^## \[(?P<v>[^\]]+)\]")


def section(text: str, version: str) -> str | None:
    out: list[str] = []
    inside = False
    for line in text.splitlines():
        m = HEADING.match(line)
        if m:
            if inside:
                break
            inside = m.group("v") == version
            continue
        if inside:
            if re.match(r"^\[[^\]]+\]: ", line):  # link reference definitions at the bottom
                break
            out.append(line)
    if not inside and not out:
        return None
    return "\n".join(out).strip()


def main(argv: list[str]) -> int:
    if not 2 <= len(argv) <= 3:
        print(__doc__.strip(), file=sys.stderr)
        return 2
    path = Path(argv[2]) if len(argv) == 3 else Path("CHANGELOG.md")
    body = section(path.read_text(encoding="utf-8"), argv[1])
    if not body:
        print(f"release_notes: no non-empty section for [{argv[1]}] in {path}", file=sys.stderr)
        return 1
    print(body)
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
