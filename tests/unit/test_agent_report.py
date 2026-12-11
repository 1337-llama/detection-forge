"""Spec 010 AC-1 to AC-3 and the ingestion rows of AC-14."""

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
        return self._b[:n]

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
    assert resp.read_sizes == [rp.MAX_BYTES + 1]


def test_too_many_redirects():
    with pytest.raises(rp.ReportError, match="redirects"):
        rp.fetch("https://good.example.com/r", resolver=lambda h, p: "93.184.216.34",
                 opener=lambda u, i: FakeResp(302, {"Location": "/again"}))


def test_fetch_ok_html():
    body = b"<html><title>T</title><p>Hello\xe2\x80\x94world</p></html>"
    r = rp.fetch("https://good.example.com/r", resolver=lambda h, p: "93.184.216.34",
                 opener=lambda u, i: FakeResp(200, {"Content-Type": "text/html; charset=utf-8"}, body))
    assert r.title == "T" and r.text == "Hello-world" and r.url == "https://good.example.com/r"
