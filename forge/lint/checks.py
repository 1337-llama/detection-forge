"""Individual lint checks. Each per-file check returns a list of findings."""

from __future__ import annotations

import re
import uuid
from collections import defaultdict

import jsonschema
import yaml

from . import Finding, LintContext, RuleFile

TECHNIQUE_TAG = re.compile(r"^attack\.(t\d{4}(?:\.\d{3})?)$", re.IGNORECASE)


class _StringDateLoader(yaml.SafeLoader):
    """SafeLoader that keeps dates as strings, as the Sigma schema expects."""


_StringDateLoader.yaml_implicit_resolvers = {
    k: [(tag, rx) for tag, rx in v if tag != "tag:yaml.org,2002:timestamp"]
    for k, v in yaml.SafeLoader.yaml_implicit_resolvers.items()
}


def load_yaml(text: str):
    return yaml.load(text, Loader=_StringDateLoader)


def _f(rf: RuleFile, code: str, path: str, message: str) -> Finding:
    return Finding(rf.rel, code, path, message)


def yaml_parse(rf: RuleFile, ctx: LintContext) -> list[Finding]:
    try:
        data = load_yaml(rf.text)
    except yaml.YAMLError as e:
        mark = getattr(e, "problem_mark", None)
        where = f"line {mark.line + 1}" if mark else ""
        return [_f(rf, "DF001", where, str(getattr(e, "problem", e)))]
    if not isinstance(data, dict):
        return [_f(rf, "DF001", "", "top level must be a mapping")]
    rf.data = data
    return []


def sigma_schema(rf: RuleFile, ctx: LintContext) -> list[Finding]:
    validator = jsonschema.Draft202012Validator(ctx.schema)
    out = []
    for err in validator.iter_errors(rf.data):
        path = "/".join(str(p) for p in err.absolute_path)
        out.append(_f(rf, "DF002", path, err.message))
    return out


def pysigma_parse(rf: RuleFile, ctx: LintContext) -> list[Finding]:
    from sigma.rule import SigmaRule

    try:
        rule = SigmaRule.from_dict(rf.data, collect_errors=True)
    except Exception as e:  # pySigma raises many exception types
        return [_f(rf, "DF003", "", str(e))]
    errors = [str(e) for e in rule.errors]
    if not errors and rule.detection is not None:
        try:  # conditions are parsed lazily; force it so bad references surface
            for cond in rule.detection.parsed_condition:
                cond.parsed
        except Exception as e:
            errors.append(str(e))
    return [_f(rf, "DF003", "", e) for e in errors]


def conventions(rf: RuleFile, ctx: LintContext) -> list[Finding]:
    d = rf.data
    out = [
        _f(rf, "DF010", name, f"required field '{name}' is missing")
        for name in ctx.required_fields
        if d.get(name) in (None, "", [], {})
    ]
    author = d.get("author")
    if author not in (None, "") and author != ctx.author:
        out.append(_f(rf, "DF011", "author", f"author must be '{ctx.author}'"))
    rid = d.get("id")
    if rid not in (None, ""):
        try:
            ok = uuid.UUID(str(rid)).version == 4 and str(uuid.UUID(str(rid))) == str(rid).lower()
        except ValueError:
            ok = False
        if not ok:
            out.append(_f(rf, "DF012", "id", f"'{rid}' is not a UUID v4"))
    return out


def _tags(rf: RuleFile) -> list[str]:
    tags = rf.data.get("tags") or []
    return [str(t) for t in tags] if isinstance(tags, list) else []


def attack_tags(rf: RuleFile, ctx: LintContext) -> list[Finding]:
    out = []
    found = False
    for i, tag in enumerate(_tags(rf)):
        m = TECHNIQUE_TAG.match(tag)
        if not m:
            continue
        found = True
        tid = m.group(1).upper()
        if tid not in ctx.techniques:
            out.append(_f(rf, "DF021", f"tags/{i}", f"'{tag}' is not an active ATT&CK technique"))
    if not found:
        out.append(_f(rf, "DF020", "tags", "no attack.tNNNN technique tag"))
    return out


def tactic_tag(rf: RuleFile, ctx: LintContext) -> list[Finding]:
    tags = {t.lower() for t in _tags(rf)}
    out = []
    for prefix, tactic in ctx.tactic_dirs.items():
        if rf.rel.startswith(prefix.rstrip("/") + "/") and tactic not in tags:
            out.append(_f(rf, "DF022", "tags", f"rules under {prefix}/ need the '{tactic}' tag"))
    return out


# Regex safety (heuristic; query timeouts are the backstop, DESIGN.md T-04).
_QUANT = r"(?:[+*]|\{\d+,\d*\})"
_NESTED = re.compile(r"\((?:\?:)?[^()]*" + _QUANT + r"[^()]*\)" + _QUANT)
_ALT_GROUP = re.compile(r"\((?:\?:)?([^()]*\|[^()]*)\)" + _QUANT)


def _overlapping(alternatives: list[str]) -> bool:
    for i, a in enumerate(alternatives):
        for j, b in enumerate(alternatives):
            if i != j and b.startswith(a):
                return True
    return False


def unsafe_regex_reason(pattern: str, max_len: int) -> str | None:
    if len(pattern) > max_len:
        return f"pattern is longer than {max_len} characters"
    if _NESTED.search(pattern):
        return "nested quantifier"
    for m in _ALT_GROUP.finditer(pattern):
        if _overlapping(m.group(1).split("|")):
            return "quantified group with overlapping alternatives"
    return None


def _walk_regex_values(node, path):
    if isinstance(node, dict):
        for key, value in node.items():
            key_s = str(key)
            sub = f"{path}/{key_s}"
            if "re" in key_s.split("|")[1:]:
                values = value if isinstance(value, list) else [value]
                for k, v in enumerate(values):
                    yield (f"{sub}/{k}" if isinstance(value, list) else sub), str(v)
                continue
            yield from _walk_regex_values(value, sub)
    elif isinstance(node, list):
        for k, item in enumerate(node):
            yield from _walk_regex_values(item, f"{path}/{k}")


def regex_safety(rf: RuleFile, ctx: LintContext) -> list[Finding]:
    det = rf.data.get("detection")
    out = []
    for path, pattern in _walk_regex_values(det, "detection"):
        reason = unsafe_regex_reason(pattern, ctx.max_regex_length)
        if reason:
            out.append(_f(rf, "DF030", path, f"unsafe regex ({reason})"))
    return out


def duplicate_ids(rule_files: list[RuleFile], ctx: LintContext) -> list[Finding]:
    by_id: dict[str, list[str]] = defaultdict(list)
    for rf in rule_files:
        if isinstance(rf.data, dict) and rf.data.get("id"):
            by_id[str(rf.data["id"]).lower()].append(rf.rel)
    out = []
    for rid, files in by_id.items():
        if len(files) > 1:
            for f in files:
                others = ", ".join(x for x in files if x != f)
                out.append(Finding(f, "DF040", "id", f"id {rid} is also used by {others}"))
    return out


def _needs_data(check):
    def wrapper(rf, ctx):
        return check(rf, ctx) if isinstance(rf.data, dict) else []
    wrapper.__name__ = check.__name__
    return wrapper


PER_FILE_CHECKS = [yaml_parse] + [
    _needs_data(c) for c in (sigma_schema, pysigma_parse, conventions, attack_tags, tactic_tag, regex_safety)
]
def traced_agent_files(root) -> set[str]:
    """Files listed by passed `author-result` records in committed traces (agent/runs/*.jsonl)."""
    import json

    found: set[str] = set()
    runs = root / "agent" / "runs"
    for p in sorted(runs.glob("*.jsonl")) if runs.is_dir() else []:
        for line in p.read_text(encoding="utf-8", errors="replace").splitlines():
            try:
                rec = json.loads(line)
            except ValueError:
                continue
            out = rec.get("outputs") if isinstance(rec, dict) else None
            if rec.get("step") == "author-result" and isinstance(out, dict) and out.get("passed") is True:
                found.update(f for f in out.get("files") or [] if isinstance(f, str))
    return found


def agent_trace(rule_files: list[RuleFile], ctx: LintContext) -> list[Finding]:
    """DF060 (spec 012 AC-10, D-28): an `agent_` rule needs a committed trace record that lists it.

    Presence only: anyone can write a JSONL file, so review still reads the trace.
    """
    agent = [rf for rf in rule_files if rf.rel.startswith("rules/") and rf.rel.rsplit("/", 1)[-1].startswith("agent_")]
    if not agent:
        return []
    traced = traced_agent_files(ctx.root)
    return [_f(rf, "DF060", "", "no agent/runs/*.jsonl author-result record lists this file")
            for rf in agent if rf.rel not in traced]


CROSS_FILE_CHECKS = [duplicate_ids, agent_trace]
