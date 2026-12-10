"""Target normalisation and input validation."""

from __future__ import annotations

import ipaddress
import re
import socket
from dataclasses import dataclass
from typing import Optional
from urllib.parse import urlparse

_HOSTNAME_RE = re.compile(
    r"^(?=.{1,253}$)(?!-)[A-Za-z0-9-]{1,63}(?<!-)(\.(?!-)[A-Za-z0-9-]{1,63}(?<!-))*\.?$"
)


class TargetError(ValueError):
    """Raised when a target or domain argument is invalid."""


def is_ip(value: str) -> bool:
    try:
        ipaddress.ip_address(value)
        return True
    except ValueError:
        return False


def is_valid_hostname(value: str) -> bool:
    return bool(_HOSTNAME_RE.match(value))


def validate_domain(value: str) -> str:
    """Validate a domain name for use in command arguments."""
    value = value.strip().rstrip(".").lower()
    if not value or not is_valid_hostname(value) or is_ip(value):
        raise TargetError(f"invalid domain: {value!r}")
    return value


@dataclass
class Target:
    """A normalised scan target."""

    raw: str
    host: str  # hostname or IP as given
    ip: Optional[str]
    scheme: Optional[str] = None
    port: Optional[int] = None
    path: str = "/"

    @property
    def is_ip(self) -> bool:
        return is_ip(self.host)

    @property
    def domain(self) -> Optional[str]:
        """The hostname, if the target was a name rather than an IP."""
        return None if self.is_ip else self.host.lower()

    @property
    def scan_address(self) -> str:
        """What to hand to network tools."""
        return self.ip or self.host

    @property
    def slug(self) -> str:
        """Filesystem-safe identifier for workspace names."""
        return re.sub(r"[^A-Za-z0-9._-]", "_", self.host)


def parse_target(raw: str, resolve: bool = True) -> Target:
    """Parse an IP, hostname or URL into a :class:`Target`.

    Raises:
        TargetError: if the value is not a valid IP/hostname/URL.
    """
    raw = raw.strip()
    if not raw:
        raise TargetError("empty target")

    scheme = port = None
    path = "/"
    host = raw
    if "://" in raw:
        parsed = urlparse(raw)
        if parsed.scheme not in ("http", "https"):
            raise TargetError(f"unsupported URL scheme: {parsed.scheme!r}")
        if not parsed.hostname:
            raise TargetError(f"URL has no host: {raw!r}")
        scheme = parsed.scheme
        host = parsed.hostname
        try:
            port = parsed.port or (443 if scheme == "https" else 80)
        except ValueError as exc:
            raise TargetError(str(exc)) from exc
        path = parsed.path or "/"
    elif raw.count(":") == 1 and not is_ip(raw):
        h, _, p = raw.partition(":")
        if p.isdigit():
            host, port = h, int(p)

    host = host.strip("[]")
    if is_ip(host):
        ip: Optional[str] = host
    elif is_valid_hostname(host):
        host = host.rstrip(".").lower()
        ip = None
        if resolve:
            try:
                ip = socket.gethostbyname(host)
            except OSError:
                ip = None
    else:
        raise TargetError(f"invalid target: {raw!r}")

    if port is not None and not (0 < port < 65536):
        raise TargetError(f"invalid port: {port}")
    return Target(raw=raw, host=host, ip=ip, scheme=scheme, port=port, path=path)
