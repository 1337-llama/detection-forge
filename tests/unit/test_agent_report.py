"""Spec 010 AC-1 to AC-3 and the ingestion rows of AC-14."""

import http.client
from pathlib import Path

import pytest

from forge.agent import report as rp

FX = Path(__file__).resolve().parents[1] / "agent/fixtures/example_corp_report.html"


def test_html_is_stripped_and_normalized():  # AC-2, AC-3
    r = rp.from_file(FX)
    assert r.title == "Example Corp incident note: credential theft on WS01"
    assert "alert(" not in r.text and "color: red" not in r.text
    assert "rundll32.exe C:\\Windows\\System32\\comsvcs.dll, MiniDump" in r.text
    assert '- the "staging" host' in r.text  # entity decoding, dash and quote mapping
    assert "  " not in r.text and "\n" not in r.text
    assert len(r.sha256) == 64 and r.url is None


def test_normalize_rules():  # D-20
    assert rp.normalize("a\u00a0\u00a0b\n\tc") == "a b c"
    assert rp.normalize("\u201cx\u201d \u2014 \u2018y\u2019") == "\"x\" - 'y'"
    assert rp.normalize("\uff21BC") == "ABC"  # NFKC
    assert rp.normalize("CaSe") == "CaSe"


def test_oversize_file_refused(tmp_path):  # AC-1, T-10
    p = tmp_path / "big.txt"
    p.write_bytes(b"a" * (rp.MAX_BYTES + 1))
    with pytest.raises(rp.ReportError, match="over"):
        rp.from_file(p)


@pytest.mark.parametrize("ip", ["127.0.0.1", "10.0.0.1", "169.254.169.254", "::1", "192.168.1.5", "100.64.0.1",
                                "0.0.0.0", "::ffff:127.0.0.1", "fe80::1", "224.0.0.1"])
def test_non_public_addresses_refused(ip):  # AC-1 SSRF
    with pytest.raises(rp.ReportError, match="non-public"):
        rp._check_address(ip)


def test_public_address_allowed():
    rp._check_address("8.8.8.8")


class FakeResp:
    def __init__(self, status=200, headers=None, body=b""):
        self.status, self._h, self._b, self.read_sizes = status, headers or {}, body, []

    def getheader(self, k, default=None):
        return self._h.get(k, default)

    def read(self, n):
        self.read_sizes.append(n)
        chunk, self._b = self._b[:n], self._b[n:]
        return chunk

    def close(self):
        pass


def test_fetch_checks_every_hop_and_never_connects_to_internal():  # AC-1
    opened = []

    def resolver(host, port):
        ip = {"good.example.com": "93.184.216.34", "internal.example.com": "10.1.2.3"}[host]
        rp._check_address(ip)
        return ip

    def opener(url, ip):
        opened.append((url, ip))
        return FakeResp(302, {"Location": "https://internal.example.com/x"})

    with pytest.raises(rp.ReportError, match="non-public"):
        rp.fetch("https://good.example.com/r", resolver=resolver, opener=opener)
    assert opened == [("https://good.example.com/r", "93.184.216.34")]


@pytest.mark.parametrize("url", ["http://good.example.com/r", "file:///etc/passwd", "ftp://x.example.com/a"])
def test_non_https_refused(url):  # AC-1
    with pytest.raises(rp.ReportError, match="only https"):
        rp.fetch(url, resolver=lambda h, p: "93.184.216.34", opener=lambda u, i: FakeResp())


def test_redirect_to_http_refused():
    with pytest.raises(rp.ReportError, match="only https"):
        rp.fetch("https://good.example.com/r", resolver=lambda h, p: "93.184.216.34",
                 opener=lambda u, i: FakeResp(301, {"Location": "http://good.example.com/plain"}))


def test_pdf_refused_before_body_read():  # AC-1
    resp = FakeResp(200, {"Content-Type": "application/pdf"}, b"%PDF")
    with pytest.raises(rp.ReportError, match="content type"):
        rp.fetch("https://good.example.com/r.pdf", resolver=lambda h, p: "93.184.216.34", opener=lambda u, i: resp)
    assert resp.read_sizes == []


def test_streamed_cap():  # AC-1
    resp = FakeResp(200, {"Content-Type": "text/plain"}, b"a" * (rp.MAX_BYTES + 50))
    with pytest.raises(rp.ReportError, match="over"):
        rp.fetch("https://good.example.com/r", resolver=lambda h, p: "93.184.216.34", opener=lambda u, i: resp)
    assert sum(resp.read_sizes) <= rp.MAX_BYTES + 1  # never asks for more than the cap plus one byte


def test_too_many_redirects():
    with pytest.raises(rp.ReportError, match="redirects"):
        rp.fetch("https://good.example.com/r", resolver=lambda h, p: "93.184.216.34",
                 opener=lambda u, i: FakeResp(302, {"Location": "/again"}))


def test_fetch_ok_html():
    body = b"<html><title>T</title><p>Hello\xe2\x80\x94world</p></html>"
    r = rp.fetch("https://good.example.com/r", resolver=lambda h, p: "93.184.216.34",
                 opener=lambda u, i: FakeResp(200, {"Content-Type": "text/html; charset=utf-8"}, body))
    assert r.title == "T" and r.text == "Hello-world" and r.url == "https://good.example.com/r"


GOOD = {"resolver": lambda h, p: "93.184.216.34"}


def test_bogus_charset_is_report_error():  # review should-fix 3
    resp = FakeResp(200, {"Content-Type": "text/plain; charset=x-not-a-codec"}, b"hello")
    with pytest.raises(rp.ReportError, match="charset"):
        rp.fetch("https://good.example.com/r", opener=lambda u, i: resp, **GOOD)


@pytest.mark.parametrize("exc", [http.client.IncompleteRead(b"x"), http.client.BadStatusLine("junk"),
                                 http.client.LineTooLong("header line")])
def test_http_exceptions_are_report_errors(exc):  # review should-fix 3
    def opener(u, i):
        raise exc
    with pytest.raises(rp.ReportError, match="fetch failed"):
        rp.fetch("https://good.example.com/r", opener=opener, **GOOD)


def test_overall_deadline():
    class Drip(FakeResp):
        def read(self, n):
            self.read_sizes.append(n)
            return b"a"
    t = iter(range(0, 1000, 20))
    with pytest.raises(rp.ReportError, match="longer than"):
        rp.fetch("https://good.example.com/r", opener=lambda u, i: Drip(200, {"Content-Type": "text/plain"}),
                 clock=lambda: next(t), **GOOD)


@pytest.mark.parametrize("addr", ["2002:7f00:1::1", "2002:c0a8:101::1", "2001:0:4136:e378:8000:63bf:80ff:fffe"])
def test_ipv6_transition_addresses_refused(addr):
    # 6to4 embedding 127.0.0.1 and 192.168.1.1; Teredo whose client is 127.0.0.1. Python 3.13 already
    # treats 2002::/16 and 2001::/32 as not global; the embedded check pins the behavior regardless.
    with pytest.raises(rp.ReportError, match="non-public"):
        rp._check_address(addr)
