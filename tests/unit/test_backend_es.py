"""Spec 007 AC-1, AC-2a, AC-3, AC-4, AC-5 against a fake Elasticsearch."""
import json
import shutil
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path

import pytest
from click.testing import CliRunner

from forge.backend_es import BackendUnavailable, ESClient, NotDedicated
from forge.cli import main
from forge.testing import CaseResult, differential, run_query

REPO = Path(__file__).resolve().parents[2]


class Fake:
    def __init__(self):
        self.health = "green"
        self.indices, self.data_streams, self.aliases = [], [], []
        self.hits = 1
        self.fail_query = None
        self.calls = []
        self.docs = {}
        self.fail_template = None
        self.raw_health = None
        self.last_query = None


def serve(fake):
    class H(BaseHTTPRequestHandler):
        def log_message(self, *a):
            pass

        def _send(self, code, obj):
            body = json.dumps(obj).encode()
            self.send_response(code)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def _body(self):
            n = int(self.headers.get("Content-Length") or 0)
            return self.rfile.read(n).decode() if n else ""

        def do_GET(self):
            fake.calls.append(("GET", self.path))
            if self.path.startswith("/_cluster/health"):
                if fake.raw_health is not None:
                    body = fake.raw_health.encode()
                    self.send_response(200)
                    self.send_header("Content-Length", str(len(body)))
                    self.end_headers()
                    return self.wfile.write(body)
                return self._send(200, {"status": fake.health})
            if self.path.startswith("/_cat/indices/forge-fixture-"):
                return self._send(200, [{"index": i} for i in fake.indices if i.startswith("forge-fixture-")])
            if self.path.startswith("/_cat/indices"):
                return self._send(200, [{"index": i} for i in fake.indices])
            if self.path.startswith("/_data_stream"):
                return self._send(200, {"data_streams": [{"name": d} for d in fake.data_streams]})
            if self.path.startswith("/_cat/aliases"):
                return self._send(200, [{"alias": a} for a in fake.aliases])
            return self._send(404, {})

        def do_PUT(self):
            fake.calls.append(("PUT", self.path))
            self._body()
            if self.path.startswith("/_index_template") and fake.fail_template:
                return self._send(fake.fail_template, {"error": "bad template"})
            if not self.path.startswith("/_index_template"):
                fake.indices.append(self.path.strip("/"))
            return self._send(200, {"acknowledged": True})

        def do_POST(self):
            body = self._body()
            fake.calls.append(("POST", self.path))
            if self.path.startswith("/_bulk"):
                fake.docs[len(fake.calls)] = body.count('"index"')
                return self._send(200, {"errors": False, "items": []})
            if self.path.startswith("/_query"):
                if fake.fail_query:
                    return self._send(fake.fail_query, {"error": "boom"})
                fake.last_query = json.loads(body)["query"]
                return self._send(200, {"columns": [{"name": "hits"}], "values": [[fake.hits]]})
            return self._send(404, {})

        def do_DELETE(self):
            fake.calls.append(("DELETE", self.path))
            name = self.path.strip("/")
            if name in fake.indices:
                fake.indices.remove(name)
            return self._send(200, {"acknowledged": True})

    srv = HTTPServer(("127.0.0.1", 0), H)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return srv, f"http://127.0.0.1:{srv.server_address[1]}"


@pytest.fixture
def es():
    fake = Fake()
    srv, url = serve(fake)
    yield fake, url
    srv.shutdown()


def test_count_hits_creates_loads_queries_and_deletes(es):  # AC-1
    fake, url = es
    fake.hits = 3
    c = ESClient(url)
    assert c.count_hits("from * | where x", [{"a": 1}, {"a": 2}]) == 3
    assert fake.last_query.endswith("| stats hits = count(*)")  # counted in the engine (1,000-row default limit)
    methods = [m for m, p in fake.calls]
    assert methods == ["PUT", "POST", "POST", "DELETE"] and fake.indices == []


def test_health_wait_times_out_as_unavailable(es):  # AC-4, AC-5
    fake, url = es
    fake.health = "red"
    with pytest.raises(BackendUnavailable, match="not healthy"):
        ESClient(url).wait_healthy(timeout=0.3, poll=0.1)


def test_unreachable_and_5xx_are_unavailable(es):  # AC-4
    with pytest.raises(BackendUnavailable):
        ESClient("http://127.0.0.1:9", timeout=1).wait_healthy(timeout=0.2, poll=0.1)
    fake, url = es
    fake.fail_query = 503
    with pytest.raises(BackendUnavailable):
        ESClient(url).count_hits("q", [])


@pytest.mark.parametrize("attr,name", [("indices", "logs-prod"), ("data_streams", "logs-x"), ("aliases", "a1")])
def test_not_dedicated(es, attr, name):  # AC-2a
    fake, url = es
    getattr(fake, attr).append(name)
    with pytest.raises(NotDedicated, match=name):
        ESClient(url).check_dedicated()


def test_hidden_and_own_indices_allowed(es):  # AC-2a
    fake, url = es
    fake.indices += [".security-7", "forge-fixture-3"]
    fake.aliases.append(".kibana")
    ESClient(url).check_dedicated()
    ESClient(url).cleanup_own()
    assert fake.indices == [".security-7"]


def r(case, hits, tier):
    return CaseResult("rid", case, "true_positive", "pass", hits, "", False, 0.0, tier)


def test_differential_fails_on_any_disagreement():  # AC-3
    fast = [r("a", 1, "sqlite"), r("b", 2, "sqlite"), r("c", 0, "sqlite")]
    back = [r("a", 1, "elastic"), r("b", 1, "elastic")]
    out = {x.case: x for x in differential(fast, back)}
    assert out["a"].status == "pass" and out["a"].tier == "differential"
    assert out["b"].status == "fail" and "sqlite 2 hit(s), elastic 1 hit(s)" in out["b"].message
    assert out["c"].status == "error"


def repo(tmp_path):
    for d in ("pipelines", "rules", "tests/cases", "tests/benign", "fixtures"):
        src = REPO / d
        shutil.copytree(src, tmp_path / d)
    return tmp_path


def test_cli_exit_codes(es, tmp_path):  # AC-4, AC-2a
    fake, url = es
    root = repo(tmp_path)
    base = ["test", "--root", str(root), "--backend", "elastic", "--es-url", url, "--rule",
            "56db707b-4b69-40be-84f8-599379dc4579"]
    fake.indices.append("customer-data")
    assert CliRunner().invoke(main, base).exit_code == 2
    fake.indices.clear()
    fake.health = "red"
    assert CliRunner().invoke(main, base + ["--es-timeout", "0.3"]).exit_code == 3
    fake.health = "green"
    fake.hits = 1
    res = CliRunner().invoke(main, base)
    # the fake returns 1 hit for every case, so TN cases fail: proves results flow through
    assert res.exit_code == 1 and "[elastic]" in res.output


def test_sqlite_nocase_is_ascii_only():  # AC-2: documented tier difference, outside the differential corpus
    q = "SELECT * FROM logs WHERE Image = 'é.exe'"
    assert run_query(q, [{"Image": "É.EXE"}]) == 0
    assert run_query("SELECT * FROM logs WHERE Image = 'e.exe'", [{"Image": "E.EXE"}]) == 1


def test_esql_fields_and_mappings():  # missing fields are mapped so ES|QL doesn't reject the query
    from forge.backend_es import esql_fields, field_mappings, load_template
    q = ('from * metadata _id | where Channel=="security" and EventID==4663 and '
         'ends_with(ObjectName, "\\\\x and y") and not coalesce((ProcessName=="a"), false) '
         'and Image.cased rlike ".*(A).*"')
    assert esql_fields(q) == {"Channel", "EventID", "ObjectName", "ProcessName", "Image"}
    m = field_mappings(esql_fields(q), load_template(REPO))
    assert "EventID" not in m and m["ObjectName"]["normalizer"] == "forge_lowercase"


def test_non_json_response_is_unavailable(es):  # review: exit 3, not 2
    fake, url = es
    fake.raw_health = "<html>proxy error</html>"
    with pytest.raises(BackendUnavailable, match="not JSON"):
        ESClient(url)._req("GET", "/_cluster/health")


def test_cli_dedicated_check_before_cleanup_and_backend_error_exit_2(es, tmp_path):  # review
    fake, url = es
    root = repo(tmp_path)
    base = ["test", "--root", str(root), "--backend", "elastic", "--es-url", url, "--rule",
            "56db707b-4b69-40be-84f8-599379dc4579"]
    fake.indices += ["forge-fixture-9", "shared-data"]
    assert CliRunner().invoke(main, base).exit_code == 2
    assert "forge-fixture-9" in fake.indices  # nothing deleted on a shared cluster
    fake.indices.remove("shared-data")
    fake.fail_template = 400
    res = CliRunner().invoke(main, base)
    assert res.exit_code == 2 and "bad template" in res.output
