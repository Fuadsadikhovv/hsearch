"""Minimal stdlib HTTP client used for lightweight web checks.

Used for robots.txt/sitemap fetching, HTML comment extraction and vhost
baseline probes, so these checks work even when no external web tools exist.
Redirects are *not* followed: we want to see them.
"""

from __future__ import annotations

import http.client
import socket
import ssl
from dataclasses import dataclass, field
from typing import Dict, Optional
from urllib.parse import urlsplit

USER_AGENT = "Mozilla/5.0 (X11; Linux x86_64) hsearch/0.1"
MAX_BODY = 2 * 1024 * 1024


@dataclass
class HttpResponse:
    """A fetched HTTP response (or a failure with ``status == 0``)."""

    url: str
    status: int
    headers: Dict[str, str] = field(default_factory=dict)
    body: str = ""
    error: str = ""

    @property
    def size(self) -> int:
        return len(self.body.encode("utf-8", "replace"))

    @property
    def words(self) -> int:
        return len(self.body.split())

    @property
    def lines(self) -> int:
        return self.body.count("\n") + (1 if self.body else 0)

    def header(self, name: str) -> str:
        return self.headers.get(name.lower(), "")


def http_get(url: str, host_header: Optional[str] = None, timeout: float = 10.0,
             method: str = "GET") -> HttpResponse:
    """Fetch ``url`` without following redirects and without TLS verification."""
    parts = urlsplit(url)
    scheme = parts.scheme or "http"
    host = parts.hostname or ""
    port = parts.port or (443 if scheme == "https" else 80)
    path = parts.path or "/"
    if parts.query:
        path += "?" + parts.query

    try:
        if scheme == "https":
            ctx = ssl.create_default_context()
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
            conn: http.client.HTTPConnection = http.client.HTTPSConnection(
                host, port, timeout=timeout, context=ctx)
        else:
            conn = http.client.HTTPConnection(host, port, timeout=timeout)
        headers = {"User-Agent": USER_AGENT, "Accept": "*/*", "Connection": "close"}
        if host_header:
            headers["Host"] = host_header
        conn.request(method, path, headers=headers)
        resp = conn.getresponse()
        raw = resp.read(MAX_BODY) if method != "HEAD" else b""
        hdrs = {k.lower(): v for k, v in resp.getheaders()}
        conn.close()
        charset = "utf-8"
        ctype = hdrs.get("content-type", "")
        if "charset=" in ctype:
            charset = ctype.split("charset=")[-1].split(";")[0].strip() or "utf-8"
        try:
            body = raw.decode(charset, "replace")
        except LookupError:
            body = raw.decode("utf-8", "replace")
        return HttpResponse(url=url, status=resp.status, headers=hdrs, body=body)
    except (OSError, http.client.HTTPException, ssl.SSLError, socket.timeout, ValueError) as exc:
        return HttpResponse(url=url, status=0, error=str(exc) or exc.__class__.__name__)


def port_open(host: str, port: int, timeout: float = 3.0) -> bool:
    """TCP connect check."""
    try:
        with socket.create_connection((host, port), timeout=timeout):
            return True
    except OSError:
        return False
