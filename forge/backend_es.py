"""Minimal Elasticsearch client for the backend tier (spec 007, ADR-0003, ADR-0006).

Standard library only. Failures of the cluster itself raise BackendUnavailable
(the CLI exits 3, distinct from test failures); a cluster that holds other data
raises NotDedicated (exit 2), because the generated ES|QL reads `from *`.
"""

from __future__ import annotations

import json
import re
import time
import urllib.error
import urllib.request
from pathlib import Path

INDEX_PREFIX = "forge-fixture-"
TEMPLATE_NAME = "forge-fixture"
TEMPLATE_PATH = Path("pipelines/es_index_template.json")


class BackendUnavailable(Exception):
    """Elasticsearch is unreachable, unhealthy or failing (exit 3)."""


class NotDedicated(Exception):
    """The cluster holds data the `from *` queries would also read (exit 2)."""


class BackendError(Exception):
    """A request was rejected (4xx), e.g. a query the engine can't parse."""


_ESQL_WORDS = {"and", "or", "not", "like", "rlike", "in", "is", "null", "true", "false", "coalesce",
               "ends_with", "starts_with", "cidr_match", "to_lower", "to_upper"}
_STRING = re.compile(r'"(?:[^"\\]|\\.)*"')
_IDENT = re.compile(r"`((?:[^`]|``)+)`|([A-Za-z_@][A-Za-z0-9_.@]*)")


def esql_fields(query: str) -> set[str]:
    """Field names referenced in the WHERE part of a generated ES|QL query.

    ES|QL rejects a query that names a column no index maps, so the runner maps
    these fields up front: a field missing from the fixture is then null and
    evaluates as no match, as Sigma requires (the fast tier does the same with
    NULL columns).
    """
    where = query.split("| where ", 1)[1] if "| where " in query else ""
    fields = set()
    for m in _IDENT.finditer(_STRING.sub('""', where)):
        name = m.group(1).replace("``", "`") if m.group(1) else m.group(2)
        if m.group(2) and name.lower() in _ESQL_WORDS:
            continue
        fields.add(name[: -len(".cased")] if name.endswith(".cased") else name)
    return fields


def field_mappings(fields: set[str], template: dict) -> dict:
    """Explicit mappings for referenced fields the template doesn't already define."""
    props = template["template"]["mappings"].get("properties", {})
    string = next(d["strings"]["mapping"] for d in template["template"]["mappings"]["dynamic_templates"]
                  if "strings" in d)
    return {f: string for f in sorted(fields) if f not in props and "." not in f}


class ESClient:
    def __init__(self, url: str, timeout: float = 30.0):
        self.url = url.rstrip("/")
        self.timeout = timeout
        self._n = 0
        self.template: dict | None = None

    def _req(self, method: str, path: str, body=None, ndjson: bool = False):
        data = None
        headers = {}
        if body is not None:
            data = body.encode() if isinstance(body, str) else json.dumps(body).encode()
            headers["Content-Type"] = "application/x-ndjson" if ndjson else "application/json"
        req = urllib.request.Request(self.url + path, data=data, method=method, headers=headers)
        try:
            with urllib.request.urlopen(req, timeout=self.timeout) as r:
                raw = r.read()
        except urllib.error.HTTPError as e:
            detail = e.read()[:2000].decode("utf-8", "replace")
            if e.code >= 500:
                raise BackendUnavailable(f"{method} {path}: HTTP {e.code}: {detail}") from None
            raise BackendError(f"{method} {path}: HTTP {e.code}: {detail}") from None
        except (urllib.error.URLError, OSError) as e:
            raise BackendUnavailable(f"{method} {path}: {e}") from None
        try:
            return json.loads(raw) if raw else {}
        except ValueError:
            raise BackendUnavailable(f"{method} {path}: response is not JSON") from None

    # ---- cluster checks ----
    def wait_healthy(self, timeout: float = 120.0, poll: float = 2.0) -> None:
        deadline = time.monotonic() + timeout
        last = "no response"
        while time.monotonic() < deadline:
            try:
                h = self._req("GET", "/_cluster/health")
                if h.get("status") in ("green", "yellow"):
                    return
                last = f"status {h.get('status')}"
            except (BackendUnavailable, BackendError) as e:
                last = str(e)
            time.sleep(poll)
        raise BackendUnavailable(f"cluster not healthy after {timeout:.0f}s ({last})")

    def check_dedicated(self) -> None:
        """Refuse a cluster with other non-hidden indices, data streams or aliases."""
        others = []
        for ix in self._req("GET", "/_cat/indices?format=json&h=index&expand_wildcards=open"):
            name = ix.get("index", "")
            if not name.startswith(".") and not name.startswith(INDEX_PREFIX):
                others.append(f"index {name}")
        for ds in self._req("GET", "/_data_stream?expand_wildcards=open").get("data_streams", []):
            if not ds.get("name", "").startswith("."):
                others.append(f"data stream {ds['name']}")
        for al in self._req("GET", "/_cat/aliases?format=json&h=alias"):
            name = al.get("alias", "")
            if not name.startswith("."):
                others.append(f"alias {name}")
        if others:
            raise NotDedicated("cluster is not dedicated to forge tests (generated queries read `from *`): "
                               + ", ".join(sorted(others)[:10]))

    def cleanup_own(self) -> None:
        """Delete forge-fixture-* indices left by an interrupted run (one by one:
        wildcard deletes are refused by default)."""
        for ix in self._req("GET", f"/_cat/indices/{INDEX_PREFIX}*?format=json&h=index"):
            self._req("DELETE", f"/{ix['index']}")

    # ---- per-case work ----
    def put_template(self, template: dict) -> None:
        self._req("PUT", f"/_index_template/{TEMPLATE_NAME}", template)
        self.template = template

    def count_hits(self, esql: str, events: list[dict]) -> int:
        """Load events into a fresh index, run the query, delete the index."""
        self._n += 1
        index = f"{INDEX_PREFIX}{self._n}"
        body = None
        if self.template is not None:
            props = field_mappings(esql_fields(esql), self.template)
            if props:
                body = {"mappings": {"properties": props}}
        self._req("PUT", f"/{index}", body)
        try:
            if events:
                lines = []
                for e in events:
                    lines.append(json.dumps({"index": {"_index": index}}))
                    lines.append(json.dumps(e, sort_keys=True))
                res = self._req("POST", "/_bulk?refresh=true", "\n".join(lines) + "\n", ndjson=True)
                if res.get("errors"):
                    first = next((i for i in res.get("items", []) if "error" in next(iter(i.values()))), {})
                    raise BackendError(f"bulk load failed: {json.dumps(first)[:500]}")
            # Count in the engine: ES|QL returns at most 1,000 rows by default.
            res = self._req("POST", "/_query?format=json", {"query": esql + " | stats hits = count(*)"})
            return int(res["values"][0][0]) if res.get("values") else 0
        finally:
            try:
                self._req("DELETE", f"/{index}")
            except BackendError:
                pass

    def delete_template(self) -> None:
        try:
            self._req("DELETE", f"/_index_template/{TEMPLATE_NAME}")
        except BackendError:
            pass


def load_template(root: Path) -> dict:
    return json.loads((root / TEMPLATE_PATH).read_text(encoding="utf-8"))
