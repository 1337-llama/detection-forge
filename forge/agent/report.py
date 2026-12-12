"""Report ingestion for the extraction step (spec 010 AC-1 to AC-3, D-18, D-20).

The report is attacker-controlled. It is fetched and stripped by code, never by
the model, and only text comes out of here.
"""

from __future__ import annotations

import hashlib
import http.client
import ipaddress
import re
import socket
import ssl
import time
import unicodedata
from dataclasses import dataclass
from datetime import UTC, datetime
from html.parser import HTMLParser
from pathlib import Path
from urllib.parse import urljoin, urlsplit

MAX_BYTES = 200 * 1024
MAX_REDIRECTS = 5
TIMEOUT = 30.0
FETCH_DEADLINE = 60.0  # whole fetch, all hops; one socket wait can overrun it by up to TIMEOUT
ALLOWED_TYPES = ("text/html", "text/plain")
_SKIP = {"script", "style", "noscript", "template", "iframe", "object"}
_BLOCK = {"p", "br", "div", "li", "tr", "h1", "h2", "h3", "h4", "h5", "h6", "pre", "blockquote", "section",
          "article", "table", "ul", "ol"}
_QUOTES = {"‘": "'", "’": "'", "‚": "'", "‛": "'", "′": "'",
           "“": '"', "”": '"', "„": '"', "‟": '"', "″": '"'}
_DASHES = dict.fromkeys(["‐", "‑", "‒", "–", "—", "―", "−"], "-")


class ReportError(Exception):
    """Refused input (exit 2): bad scheme, address, type or size."""


@dataclass(frozen=True)
class Report:
    title: str
    url: str | None
    retrieved_at: str
    text: str  # normalized (D-20)

    @property
    def sha256(self) -> str:
        return hashlib.sha256(self.text.encode("utf-8")).hexdigest()

    def meta(self) -> dict:
        return {"title": self.title, "url": self.url, "retrieved_at": self.retrieved_at, "sha256": self.sha256}


def normalize(text: str) -> str:
    """D-20: NFKC, ASCII quotes and dashes, whitespace runs collapsed; case kept."""
    t = unicodedata.normalize("NFKC", text)
    t = t.translate(str.maketrans({**_QUOTES, **_DASHES}))
    return " ".join(t.split())


class _TextExtractor(HTMLParser):
    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.parts: list[str] = []
        self.title: list[str] = []
        self._skip = 0
        self._in_title = False

    def handle_starttag(self, tag, attrs):
        if tag in _SKIP:
            self._skip += 1
        elif tag == "title":
            self._in_title = True
        elif tag in _BLOCK:
            self.parts.append("\n")

    def handle_endtag(self, tag):
        if tag in _SKIP and self._skip:
            self._skip -= 1
        elif tag == "title":
            self._in_title = False
        elif tag in _BLOCK:
            self.parts.append("\n")

    def handle_data(self, data):
        if self._skip:
            return
        if self._in_title:
            self.title.append(data)
        else:
            self.parts.append(data)


def html_to_text(html: str) -> tuple[str, str]:
    """Return (title, text). Script-like content is dropped; nothing is executed."""
    p = _TextExtractor()
    p.feed(html)
    p.close()
    return " ".join("".join(p.title).split()), "".join(p.parts)


def _now() -> str:
    return datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")


def from_text(raw: str, title: str, url: str | None, is_html: bool) -> Report:
    if len(raw.encode("utf-8")) > MAX_BYTES:
        raise ReportError(f"report is over {MAX_BYTES} bytes")
    if is_html:
        t, raw = html_to_text(raw)
        title = t or title
    return Report(title=title, url=url, retrieved_at=_now(), text=normalize(raw))


def from_file(path: Path) -> Report:
    data = path.read_bytes()
    if len(data) > MAX_BYTES:
        raise ReportError(f"report is over {MAX_BYTES} bytes")
    raw = data.decode("utf-8")
    is_html = path.suffix.lower() in (".html", ".htm") or raw.lstrip()[:15].lower().startswith(("<!doctype", "<html"))
    return from_text(raw, path.name, None, is_html)


# --- https fetch with SSRF protection --------------------------------------------

def _check_address(ip: str) -> None:
    a = ipaddress.ip_address(ip)
    if isinstance(a, ipaddress.IPv6Address):
        embedded = [a.ipv4_mapped, a.sixtofour, *(a.teredo or ())]
        for v4 in (e for e in embedded if e is not None):
            _check_address(str(v4))
        if a.ipv4_mapped:
            a = a.ipv4_mapped
    bad = (a.is_private or a.is_loopback or a.is_link_local or a.is_multicast or a.is_reserved
           or a.is_unspecified or not a.is_global)
    if bad:
        raise ReportError(f"refusing non-public address {a}")


def resolve(host: str, port: int) -> str:
    """Resolve and check every address; return the first one to connect to."""
    try:
        infos = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
    except socket.gaierror as e:
        raise ReportError(f"cannot resolve {host}: {e}") from e
    addrs = sorted({i[4][0] for i in infos})
    if not addrs:
        raise ReportError(f"no address for {host}")
    for a in addrs:
        _check_address(a)
    return addrs[0]


class _PinnedHTTPSConnection(http.client.HTTPSConnection):
    """Connects to a pre-checked IP while verifying TLS for the host name."""

    def __init__(self, host: str, ip: str, port: int, timeout: float):
        super().__init__(host, port, timeout=timeout, context=ssl.create_default_context())
        self._ip = ip

    def connect(self):
        sock = socket.create_connection((self._ip, self.port), self.timeout)
        self.sock = self._context.wrap_socket(sock, server_hostname=self.host)


def _open(url: str, ip: str):
    parts = urlsplit(url)
    conn = _PinnedHTTPSConnection(parts.hostname, ip, parts.port or 443, TIMEOUT)
    path = parts.path or "/"
    if parts.query:
        path += "?" + parts.query
    conn.request("GET", path, headers={"User-Agent": "detection-forge-report-fetch", "Accept": "text/html, text/plain"})
    return conn.getresponse()


def _read_capped(resp, deadline: float, clock) -> bytes:
    chunks, size = [], 0
    reader = getattr(resp, "read1", resp.read)
    while size <= MAX_BYTES:
        if clock() > deadline:
            raise ReportError(f"fetch took longer than {FETCH_DEADLINE:.0f} s")
        chunk = reader(min(65536, MAX_BYTES + 1 - size))
        if not chunk:
            break
        chunks.append(chunk)
        size += len(chunk)
    return b"".join(chunks)


def fetch(url: str, resolver=resolve, opener=_open, clock=time.monotonic) -> Report:
    """AC-1: https only, address checked on every hop, type before body, streamed cap, overall deadline."""
    try:
        return _fetch(url, resolver, opener, clock)
    except (http.client.HTTPException, OSError, LookupError) as e:
        raise ReportError(f"fetch failed: {type(e).__name__}: {e}") from e


def _fetch(url: str, resolver, opener, clock) -> Report:
    deadline = clock() + FETCH_DEADLINE
    current = url
    for _ in range(MAX_REDIRECTS + 1):
        if clock() > deadline:
            raise ReportError(f"fetch took longer than {FETCH_DEADLINE:.0f} s")
        parts = urlsplit(current)
        if parts.scheme != "https" or not parts.hostname:
            raise ReportError(f"only https URLs are allowed: {current}")
        ip = resolver(parts.hostname, parts.port or 443)
        resp = opener(current, ip)
        if resp.status in (301, 302, 303, 307, 308):
            loc = resp.getheader("Location")
            resp.close()
            if not loc:
                raise ReportError("redirect without Location")
            current = urljoin(current, loc)
            continue
        if resp.status != 200:
            raise ReportError(f"HTTP {resp.status} from {current}")
        ctype = (resp.getheader("Content-Type") or "").split(";")[0].strip().lower()
        if ctype not in ALLOWED_TYPES:
            resp.close()
            raise ReportError(f"content type {ctype or 'missing'} is not allowed (text/html or text/plain)")
        try:
            body = _read_capped(resp, deadline, clock)
        finally:
            resp.close()
        if len(body) > MAX_BYTES:
            raise ReportError(f"report is over {MAX_BYTES} bytes")
        charset = re.search(r"charset=([\w-]+)", resp.getheader("Content-Type") or "", re.IGNORECASE)
        try:
            raw = body.decode(charset.group(1) if charset else "utf-8", errors="replace")
        except LookupError as e:
            raise ReportError(f"unknown charset {charset.group(1)}") from e
        return from_text(raw, parts.hostname, url, ctype == "text/html")
    raise ReportError(f"more than {MAX_REDIRECTS} redirects")


def load(spec: str) -> Report:
    if "://" in spec:
        return fetch(spec)
    return from_file(Path(spec))
