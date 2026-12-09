"""`forge convert`: convert rules with every configured backend (spec 002)."""

from __future__ import annotations

import hashlib
import json
from dataclasses import asdict, dataclass
from importlib import metadata
from pathlib import Path

import yaml

CONFIG_PATH = Path("pipelines/forge.yml")
OUT_DIR = Path("build/queries")
CACHE_DIR = Path(".cache/convert")
_VERSIONED = (
    "pysigma", "pysigma-backend-elasticsearch", "pysigma-backend-splunk",
    "pysigma-backend-sqlite", "pysigma-pipeline-windows",
)


class ConfigError(Exception):
    pass


@dataclass(frozen=True)
class Target:
    name: str
    backend: str
    pipelines: tuple[str, ...]

    def key(self) -> str:
        return json.dumps({"backend": self.backend, "pipelines": list(self.pipelines)}, sort_keys=True)


@dataclass(frozen=True, order=True)
class Conversion:
    rule_id: str
    file: str
    target: str
    query: str | None
    error: str | None
    cached: bool = False


def load_config(path: Path) -> list[Target]:
    try:
        data = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
        targets = [
            Target(name, str(t["backend"]), tuple(str(p) for p in t.get("pipelines", [])))
            for name, t in sorted((data.get("targets") or {}).items())
        ]
    except (OSError, yaml.YAMLError, KeyError, TypeError, AttributeError) as e:
        raise ConfigError(f"invalid conversion config {path}: {e}") from e
    if not targets:
        raise ConfigError(f"no targets in {path}")
    from sigma.plugins import InstalledSigmaPlugins

    plugins = InstalledSigmaPlugins.autodiscover()
    for t in targets:
        if t.backend not in plugins.backends:
            raise ConfigError(f"target {t.name}: unknown backend '{t.backend}'")
        for p in t.pipelines:
            if p not in plugins.pipelines:
                raise ConfigError(f"target {t.name}: unknown pipeline '{p}'")
    return targets


def _versions() -> str:
    out = []
    for name in _VERSIONED:
        try:
            out.append(f"{name}={metadata.version(name)}")
        except metadata.PackageNotFoundError:
            out.append(f"{name}=missing")
    return ";".join(out)


def _build_backend(t: Target):
    from sigma.plugins import InstalledSigmaPlugins

    plugins = InstalledSigmaPlugins.autodiscover()
    pipeline = None
    for name in t.pipelines:
        p = plugins.pipelines[name]()
        pipeline = p if pipeline is None else pipeline + p
    return plugins.backends[t.backend](processing_pipeline=pipeline)


def _rule_files(paths: list[Path]) -> list[Path]:
    files: list[Path] = []
    for p in paths:
        files.extend(sorted(p.rglob("*.yml")) if p.is_dir() else [p])
    return sorted(set(files))


def convert_all(paths: list[Path], targets: list[Target], root: Path,
                only_target: str | None = None, only_rule: str | None = None,
                use_cache: bool = True) -> list[Conversion]:
    from sigma.collection import SigmaCollection
    from sigma.rule import SigmaRule

    versions = _versions()
    cache_dir = root / CACHE_DIR
    results: list[Conversion] = []
    selected = [t for t in targets if only_target in (None, t.name)]
    backends = {}
    for f in _rule_files(paths):
        text = f.read_text(encoding="utf-8")
        rel = f.resolve().relative_to(root.resolve()).as_posix() if f.resolve().is_relative_to(root.resolve()) else f.as_posix()
        try:
            rule = SigmaRule.from_yaml(text)
            rule_id = str(rule.id)
        except Exception as e:
            for t in selected:
                results.append(Conversion("", rel, t.name, None, f"cannot parse rule: {e}"))
            continue
        if only_rule not in (None, rule_id):
            continue
        for t in selected:
            key = hashlib.sha256(f"{text}\n{t.key()}\n{versions}".encode()).hexdigest()
            cached = cache_dir / f"{key}.txt"
            if use_cache and cached.is_file():
                results.append(Conversion(rule_id, rel, t.name, cached.read_text(encoding="utf-8"), None, True))
                continue
            try:
                if t.name not in backends:
                    backends[t.name] = _build_backend(t)
                # A fresh collection per conversion: pipelines mutate rules.
                r = SigmaCollection.from_yaml(text).rules[0]
                out = backends[t.name].convert_rule(r)
                query = "\n".join(str(q) for q in out) + "\n"
            except Exception as e:
                results.append(Conversion(rule_id, rel, t.name, None, f"{type(e).__name__}: {e}"))
                continue
            cached.parent.mkdir(parents=True, exist_ok=True)
            cached.write_text(query, encoding="utf-8")
            results.append(Conversion(rule_id, rel, t.name, query, None))
    return sorted(results)


def write_outputs(results: list[Conversion], root: Path) -> Path:
    out_dir = root / OUT_DIR
    manifest = []
    for c in results:
        entry = {"rule_id": c.rule_id, "file": c.file, "target": c.target, "ok": c.error is None}
        if c.query is not None:
            p = out_dir / c.target / f"{c.rule_id}.txt"
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_text(c.query, encoding="utf-8")
            entry["query_sha256"] = hashlib.sha256(c.query.encode()).hexdigest()
        else:
            entry["error"] = c.error
        manifest.append(entry)
    manifest.sort(key=lambda e: (e["file"], e["target"]))
    out_dir.mkdir(parents=True, exist_ok=True)
    m = out_dir / "manifest.json"
    m.write_text(json.dumps(manifest, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    return m


def as_dicts(results: list[Conversion]) -> list[dict]:
    return [asdict(c) for c in results]
