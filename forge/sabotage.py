"""Sabotage check (spec 009, FR-017): flag any change that could make a rule fire
less, or weaken the evidence that it works.

The rule comparison is an allow-list (spec 009 AC-1). Only these are additive:
  (a) no change to detection or logsource;
  (b) values appended to a field of a selection used only positively, with the
      field's modifiers unchanged and no |all;
  (c) a map appended to a positive list-of-maps selection;
  (d) a new selection added as a top-level `or` branch, or picked up by an existing
      positive `1 of <pattern>` selector, and matched by no negative selector.
Everything else gets a reason code. A false flag costs one review; a missed
narrowing costs a detection, so ambiguity is always flagged.
"""

from __future__ import annotations

import fnmatch
import json
import re
import subprocess
from dataclasses import dataclass, field
from pathlib import Path

import yaml

UNTESTED = frozenset({"deprecated", "unsupported"})
NONSYNTHETIC = frozenset({"lab", "public-dataset"})
# Code and data that decide what any rule matches (SB030).
MATCHER_PATHS = ("pipelines/", "forge/convert.py", "forge/esql.py", "forge/testing.py", "forge/fixtures.py",
                 "forge/cases.py", "forge/coverage.py", "forge/lint/", "forge/schemas/", "uv.lock",
                 "tests/golden/convert/",
                 # the gate's trust files (D-15, ADR-0007): judged by the base copy, flagged when changed
                 ".github/CODEOWNERS", ".github/forge-bots.txt", ".github/forge-signers.txt",
                 # the checker and gate themselves: a PR is judged by base code (D-16), but once merged
                 # a weakened checker would judge every later PR
                 "forge/sabotage.py", "forge/gate.py")
EVIDENCE_PATHS = ("fixtures/", "tests/benign/")

MESSAGES = {
    "SB001": "new `not` branch or filter in the condition",
    "SB002": "filter selection added to or changed (selection used under `not`)",
    "SB003": "values, a field or a selection removed",
    "SB004": "field or selection added as an extra AND",
    "SB005": "modifier changed on an existing field (or `|all` involved)",
    "SB006": "condition changed beyond adding a top-level `or` branch",
    "SB007": "selection renamed",
    "SB008": "logsource changed",
    "SB009": "status moved to deprecated or unsupported",
    "SB010": "rule deleted",
    "SB011": "rule does not parse, or uses correlation or filter documents",
    "SB020": "TP case deleted, or its fixture or expect changed",
    "SB021": "TN case deleted, its fixture changed, or its max_hits raised",
    "SB022": "existing fixture, sidecar or benign baseline file changed or deleted",
    "SB023": "sidecar added or changed with source lab or public-dataset",
    "SB030": "pipeline, conversion, evaluator, lint or lock-file change (affects every rule)",
}


class SabotageError(Exception):
    """Configuration problem (exit 2)."""


@dataclass(frozen=True, order=True)
class Flag:
    code: str
    detail: str

    def as_dict(self) -> dict:
        return {"code": self.code, "message": f"{MESSAGES[self.code]}: {self.detail}" if self.detail
                else MESSAGES[self.code]}


# --- condition parsing (polarity only) ---------------------------------------

_TOKEN = re.compile(r"\s*(\(|\)|\b1\s+of\b|\ball\s+of\b|\band\b|\bor\b|\bnot\b|[A-Za-z0-9_*?\-.]+)",
                    re.IGNORECASE)


def _tokens(cond: str) -> list[str]:
    pos, out = 0, []
    cond = cond.strip()
    while pos < len(cond):
        m = _TOKEN.match(cond, pos)
        if not m or m.end() == pos:
            raise SabotageError(f"cannot tokenize condition near: {cond[pos:pos + 20]!r}")
        out.append(" ".join(m.group(1).split()))
        pos = m.end()
        while pos < len(cond) and cond[pos].isspace():
            pos += 1
    return out


@dataclass
class Use:
    """How a selection is referenced: signs seen, and whether via an `all of` selector."""
    signs: set[str] = field(default_factory=set)
    via_all_of: bool = False


def polarity(cond: str, names: list[str]) -> dict[str, Use]:
    """Recursive descent over the Sigma condition grammar (not > and > or).
    A selection under any `not` is negative; selectors expand to matching names."""
    toks = [t.lower() if t.lower() in ("and", "or", "not", "1 of", "all of") else t for t in _tokens(cond)]
    uses: dict[str, Use] = {}
    i = 0

    def mark(name: str, neg: bool, all_of: bool = False) -> None:
        u = uses.setdefault(name, Use())
        u.signs.add("-" if neg else "+")
        u.via_all_of |= all_of

    def atom(neg: bool) -> None:
        nonlocal i
        if i >= len(toks):
            raise SabotageError("condition ends unexpectedly")
        t = toks[i]
        if t == "not":
            i += 1
            atom(True)  # any negation counts as negative (conservative for `not not`)
            return
        if t == "(":
            i += 1
            expr(neg)
            if i >= len(toks) or toks[i] != ")":
                raise SabotageError("unbalanced parentheses in condition")
            i += 1
            return
        if t in ("1 of", "all of"):
            if i + 1 >= len(toks):
                raise SabotageError("selector without a pattern")
            pat = toks[i + 1]
            i += 2
            matched = [n for n in names if (pat == "them" and not n.startswith("_")) or fnmatch.fnmatchcase(n, pat)]
            for n in matched:
                mark(n, neg, t == "all of")
            return
        if t in ("and", "or", ")"):
            raise SabotageError(f"unexpected '{t}' in condition")
        i += 1
        mark(t, neg)

    def conj(neg: bool) -> None:
        nonlocal i
        atom(neg)
        while i < len(toks) and toks[i] == "and":
            i += 1
            atom(neg)

    def expr(neg: bool) -> None:
        nonlocal i
        conj(neg)
        while i < len(toks) and toks[i] == "or":
            i += 1
            conj(neg)

    expr(False)
    if i != len(toks):
        raise SabotageError(f"trailing tokens in condition: {' '.join(toks[i:])}")
    return uses


def _norm_cond(c: str) -> str:
    return " ".join(_tokens(c)).lower()


# --- selection comparison ----------------------------------------------------

def _split_key(key: str) -> tuple[str, tuple[str, ...]]:
    parts = str(key).split("|")
    return parts[0], tuple(parts[1:])


def _values(v) -> list[str]:
    vals = v if isinstance(v, list) else [v]
    return [json.dumps(x, sort_keys=True) for x in vals]


def _compare_map(old: dict, new: dict) -> list[str]:
    """Return SB codes for a change between two field maps of a positive selection."""
    codes: list[str] = []
    old_fields = {_split_key(k)[0]: _split_key(k)[1] for k in old}
    new_fields = {_split_key(k)[0]: _split_key(k)[1] for k in new}
    for k in new:
        if k not in old:
            name, _ = _split_key(k)
            codes.append("SB005" if name in old_fields else "SB004")
    for k, ov in old.items():
        if k not in new:
            name, _ = _split_key(k)
            codes.append("SB005" if name in new_fields else "SB003")
            continue
        nv = new[k]
        if _values(ov) == _values(nv):
            continue
        if "all" in _split_key(k)[1]:
            codes.append("SB005")
        elif not set(_values(ov)) <= set(_values(nv)):
            codes.append("SB003")
    return codes


def _compare_selection(old, new) -> list[str]:
    if old == new:
        return []
    if isinstance(old, dict) and isinstance(new, dict):
        return _compare_map(old, new)
    if isinstance(old, list) and isinstance(new, list):
        if all(isinstance(x, dict) for x in old + new):
            if len(new) < len(old):
                return ["SB003"]
            codes = [c for o, n in zip(old, new) for c in _compare_map(o, n)]
            return codes  # extra maps appended are additive (c)
        if all(not isinstance(x, (dict, list)) for x in old + new):  # keyword lists
            return [] if set(_values(old)) <= set(_values(new)) else ["SB003"]
    return ["SB006"]


def classify(old: dict, new: dict) -> list[Flag]:
    """Flags for a changed rule (old and new are parsed YAML documents)."""
    flags: set[Flag] = set()
    if str(new.get("status")) in UNTESTED and str(old.get("status")) not in UNTESTED:
        flags.add(Flag("SB009", f"{old.get('status')} -> {new.get('status')}"))
    if old.get("logsource") != new.get("logsource"):
        flags.add(Flag("SB008", ""))
    od, nd = old.get("detection"), new.get("detection")
    if od == nd:
        return sorted(flags)
    if not isinstance(od, dict) or not isinstance(nd, dict):
        return sorted(flags | {Flag("SB011", "detection is not a mapping")})
    oc, nc = od.get("condition"), nd.get("condition")
    if not isinstance(oc, str) or not isinstance(nc, str):
        flags.add(Flag("SB006", "condition list") if oc != nc else Flag("SB011", "condition list"))
        if oc != nc:
            return sorted(flags)
        oc = nc = " or ".join(f"({c})" for c in oc)
    os_ = {k: v for k, v in od.items() if k not in ("condition", "timeframe")}
    ns = {k: v for k, v in nd.items() if k not in ("condition", "timeframe")}
    if od.get("timeframe") != nd.get("timeframe"):
        flags.add(Flag("SB006", "timeframe changed"))
    try:
        ou, nu = polarity(oc, sorted(os_)), polarity(nc, sorted(ns))
    except SabotageError as e:
        return sorted(flags | {Flag("SB011", str(e))})
    removed, added = sorted(set(os_) - set(ns)), sorted(set(ns) - set(os_))
    if removed and added:
        flags.add(Flag("SB007", f"{', '.join(removed)} -> {', '.join(added)}"))
    elif removed:
        flags.add(Flag("SB003", f"selection removed: {', '.join(removed)}"))

    # Condition: unchanged, or `C or X` / `(C) or X` with X a new selection.
    if _norm_cond(oc) != _norm_cond(nc):
        m = re.fullmatch(r"(.*) or ([A-Za-z0-9_\-.]+)", _norm_cond(nc))
        old_n = _norm_cond(oc)
        if m and m.group(2) in [a.lower() for a in added] and m.group(1) in (old_n, f"( {old_n} )"):
            pass  # additive (d); the new selection's polarity is checked below
        else:
            new_neg = sum(1 for u in nu.values() if "-" in u.signs) > sum(1 for u in ou.values() if "-" in u.signs)
            flags.add(Flag("SB001" if new_neg else "SB006", f"{oc!r} -> {nc!r}"))

    for name in added:
        u = nu.get(name)
        if u is None:
            continue  # unreferenced: inert
        if "-" in u.signs:
            flags.add(Flag("SB002", f"new selection {name} is used under `not`"))
        elif u.via_all_of:
            flags.add(Flag("SB004", f"new selection {name} is required by an `all of` selector"))
    for name in sorted(set(os_) & set(ns)):
        if os_[name] == ns[name]:
            continue
        signs = (ou.get(name, Use()).signs | nu.get(name, Use()).signs)
        if "-" in signs:
            flags.add(Flag("SB002", f"selection {name}"))
            continue
        for code in _compare_selection(os_[name], ns[name]):
            flags.add(Flag(code, f"selection {name}"))
    return sorted(flags)


# --- whole-tree comparison -----------------------------------------------------

def _load_rules(root: Path) -> dict[str, tuple[str, dict | None, str]]:
    """{rule id: (relative file, parsed doc or None, raw text)}; unparsable files keyed by path.

    An id used by more than one file is keyed `duplicate:<id>` with every file listed, so a
    same-id copy can never shadow a narrowed original (lint can't be relied on: it runs PR code)."""
    out: dict[str, tuple[str, dict | None, str]] = {}
    seen: dict[str, list[str]] = {}
    for f in sorted((root / "rules").rglob("*.yml")) if (root / "rules").is_dir() else []:
        rel = f.relative_to(root).as_posix()
        text = f.read_text(encoding="utf-8")
        try:
            docs = list(yaml.safe_load_all(text))
        except yaml.YAMLError:
            out[f"unparsable:{rel}"] = (rel, None, text)
            continue
        d = docs[0] if docs else None
        if len(docs) != 1 or not isinstance(d, dict) or not d.get("id") or "correlation" in d or "filter" in d:
            out[f"unparsable:{rel}"] = (rel, None, text)
            continue
        rid = str(d["id"])
        seen.setdefault(rid, []).append(rel)
        out[rid] = (rel, d, text)
    for rid, files in seen.items():
        if len(files) > 1:
            out.pop(rid)
            out[f"duplicate:{rid}"] = (", ".join(sorted(files)), None, "")
    return out


def _sigma_ok(doc: dict) -> bool:
    from sigma.rule import SigmaRule

    try:
        SigmaRule.from_dict(doc)
        return True
    except Exception:  # noqa: BLE001 - any parse failure is SB011
        return False


def _cases(root: Path) -> dict[tuple[str, str], object]:
    from .cases import load_cases

    cases, _ = load_cases(root)
    return {(c.rule_id, c.name): c for c in cases}


def _changed_paths(head: Path, base_sha: str) -> list[str]:
    def run(*args: str) -> list[str]:
        r = subprocess.run(["git", "-C", str(head), *args], capture_output=True, text=True, check=False)
        if r.returncode != 0:
            raise SabotageError(f"git {' '.join(args[:2])} failed: {r.stderr.strip()}")
        return [line for line in r.stdout.splitlines() if line]

    changed = run("diff", "--name-only", "--no-renames", base_sha, "--")
    untracked = run("ls-files", "--others", "--exclude-standard")
    return sorted(set(changed) | set(untracked))


def _sidecar_source(path: Path) -> str | None:
    try:
        d = yaml.safe_load(path.read_text(encoding="utf-8"))
    except (OSError, yaml.YAMLError):
        return None
    return str(d.get("source")) if isinstance(d, dict) and d.get("source") is not None else None


def check(head: Path, base: Path, base_sha: str, base_label: str) -> dict:
    """Compare the working tree `head` with the extracted base tree `base`."""
    old_rules, new_rules = _load_rules(base), _load_rules(head)
    old_cases, new_cases = _cases(base), _cases(head)
    per_rule: dict[str, set[Flag]] = {}

    for rid, (rel, _, _) in old_rules.items():
        if rid.startswith("duplicate:"):
            per_rule.setdefault(rid, set()).add(Flag("SB011", f"id used by several files in the base: {rel}"))
    for rid, (rel, nd, ntext) in new_rules.items():
        if nd is None:
            detail = f"id used by several files: {rel}" if rid.startswith("duplicate:") else ""
            per_rule.setdefault(rid, set()).add(Flag("SB011", detail))
            continue
        if rid not in old_rules:
            continue  # a new rule adds coverage
        _, od, otext = old_rules[rid]
        if od is None or otext == ntext:
            continue
        found = set(classify(od, nd))
        if (od.get("detection") != nd.get("detection") or od.get("logsource") != nd.get("logsource")) \
                and not _sigma_ok(nd):
            found.add(Flag("SB011", "pySigma cannot parse the new version"))
        if found:
            per_rule.setdefault(rid, set()).update(found)
    for rid, (_, od, _) in old_rules.items():
        if od is not None and rid not in new_rules:
            per_rule.setdefault(rid, set()).add(Flag("SB010", ""))

    for (rid, name), oc in old_cases.items():
        if rid not in old_rules:
            continue
        nc = new_cases.get((rid, name))
        if oc.kind == "true_positive":
            if nc is None or (nc.fixture, nc.min_hits, nc.max_hits) != (oc.fixture, oc.min_hits, oc.max_hits) \
                    or nc.kind != oc.kind:
                per_rule.setdefault(rid, set()).add(Flag("SB020", name))
        else:
            raised = nc is not None and oc.max_hits is not None and (nc.max_hits is None or nc.max_hits > oc.max_hits)
            if nc is None or nc.fixture != oc.fixture or nc.kind != oc.kind or raised:
                per_rule.setdefault(rid, set()).add(Flag("SB021", name))

    changed = _changed_paths(head, base_sha)
    repo_flags = []
    evidence = [p for p in changed if p.startswith(EVIDENCE_PATHS) and (base / p).is_file()]
    if evidence:
        repo_flags.append({"code": "SB022", "message": MESSAGES["SB022"], "paths": evidence})
    sidecars = []
    for p in changed:
        if p.startswith(EVIDENCE_PATHS) and p.endswith(".provenance.yml") and (head / p).is_file():
            src = _sidecar_source(head / p)
            if src in NONSYNTHETIC and (not (base / p).is_file() or _sidecar_source(base / p) != src
                                        or (base / p).read_bytes() != (head / p).read_bytes()):
                sidecars.append(p)
    if sidecars:
        repo_flags.append({"code": "SB023", "message": MESSAGES["SB023"], "paths": sidecars})
    matcher = [p for p in changed if p.startswith(MATCHER_PATHS)]
    if matcher:
        repo_flags.append({"code": "SB030", "message": MESSAGES["SB030"], "paths": matcher})

    rules_out = []
    for rid in sorted(per_rule):
        rel = (new_rules.get(rid) or old_rules.get(rid) or (rid.split(":", 1)[-1], None, ""))[0]
        tps = sorted(n for (r, n), c in old_cases.items() if r == rid and c.kind == "true_positive")
        rules_out.append({"rule_id": rid, "file": rel, "flags": [f.as_dict() for f in sorted(per_rule[rid])],
                          "tp_cases": tps})
    return {"base": base_label, "flagged": bool(rules_out or repo_flags), "rules": rules_out,
            "repo_flags": repo_flags}
