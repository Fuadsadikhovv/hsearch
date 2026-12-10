"""Parse Nmap XML (``-oX``) output into typed objects."""

from __future__ import annotations

import re
import xml.etree.ElementTree as ET
from dataclasses import dataclass, field
from pathlib import Path
from typing import Dict, List, Optional, Union

_HTTP_SCRIPT_HINTS = ("http-title", "http-server-header", "http-methods")
_SSL_PORT_HINTS = {443, 8443, 9443, 4443, 10443}


@dataclass
class Service:
    """One port entry from an Nmap scan."""

    port: int
    protocol: str = "tcp"
    state: str = "open"
    name: str = ""
    product: str = ""
    version: str = ""
    extrainfo: str = ""
    tunnel: str = ""
    ostype: str = ""
    hostname: str = ""
    cpes: List[str] = field(default_factory=list)
    scripts: Dict[str, str] = field(default_factory=dict)

    @property
    def is_open(self) -> bool:
        return self.state == "open"

    @property
    def is_ssl(self) -> bool:
        return (
            self.tunnel == "ssl"
            or self.name in ("https", "ssl", "https-alt")
            or self.name.startswith("ssl/")
            or "ssl-cert" in self.scripts
        )

    @property
    def is_http(self) -> bool:
        """Heuristic: does this port speak HTTP(S)?"""
        name = self.name.lower()
        if "http" in name and "rpc" not in name:
            return True
        if any(s in self.scripts for s in _HTTP_SCRIPT_HINTS):
            return True
        if self.tunnel == "ssl" and self.port in _SSL_PORT_HINTS:
            return True
        return False

    @property
    def scheme(self) -> str:
        return "https" if self.is_ssl else "http"

    @property
    def banner(self) -> str:
        """Product, version and extra info joined for display."""
        parts = [self.product, self.version]
        text = " ".join(p for p in parts if p)
        if self.extrainfo:
            text = f"{text} ({self.extrainfo})" if text else self.extrainfo
        return text

    @property
    def display_name(self) -> str:
        return f"ssl/{self.name}" if self.tunnel == "ssl" and not self.name.startswith("ssl") else self.name


@dataclass
class Host:
    """A scanned host and its ports."""

    address: str
    status: str = "up"
    hostnames: List[str] = field(default_factory=list)
    os_matches: List[str] = field(default_factory=list)
    services: List[Service] = field(default_factory=list)

    @property
    def open_services(self) -> List[Service]:
        return [s for s in self.services if s.is_open]

    @property
    def open_ports(self) -> List[int]:
        return sorted({s.port for s in self.open_services})


def _parse_root(root: ET.Element) -> List[Host]:
    hosts: List[Host] = []
    for h in root.findall("host"):
        status_el = h.find("status")
        status = status_el.get("state", "unknown") if status_el is not None else "unknown"
        addr = ""
        for a in h.findall("address"):
            if a.get("addrtype") in ("ipv4", "ipv6"):
                addr = a.get("addr", "")
                break
        host = Host(address=addr, status=status)
        for hn in h.findall("hostnames/hostname"):
            name = hn.get("name")
            if name and name not in host.hostnames:
                host.hostnames.append(name)
        for om in h.findall("os/osmatch"):
            host.os_matches.append(f"{om.get('name', '')} ({om.get('accuracy', '?')}%)")
        for p in h.findall("ports/port"):
            state_el = p.find("state")
            svc_el = p.find("service")
            svc = Service(
                port=int(p.get("portid", "0")),
                protocol=p.get("protocol", "tcp"),
                state=state_el.get("state", "") if state_el is not None else "",
            )
            if svc_el is not None:
                svc.name = svc_el.get("name", "")
                svc.product = svc_el.get("product", "")
                svc.version = svc_el.get("version", "")
                svc.extrainfo = svc_el.get("extrainfo", "")
                svc.tunnel = svc_el.get("tunnel", "")
                svc.ostype = svc_el.get("ostype", "")
                svc.hostname = svc_el.get("hostname", "")
                svc.cpes = [c.text for c in svc_el.findall("cpe") if c.text]
            for sc in p.findall("script"):
                sid = sc.get("id")
                if sid:
                    svc.scripts[sid] = sc.get("output", "")
            host.services.append(svc)
        hosts.append(host)
    return hosts


def parse_nmap_xml(source: Union[str, Path]) -> List[Host]:
    """Parse an Nmap XML file path or XML string. Returns ``[]`` on bad input."""
    try:
        if isinstance(source, Path) or (isinstance(source, str) and not source.lstrip().startswith("<")):
            path = Path(source)
            if not path.is_file() or path.stat().st_size == 0:
                return []
            root = ET.parse(path).getroot()
        else:
            root = ET.fromstring(source)
    except (ET.ParseError, OSError):
        return []
    return _parse_root(root)


_PORT_LINE = re.compile(r"^(\d+)/(tcp|udp)\s+open\b", re.M)


def parse_open_ports_from_xml(source: Union[str, Path]) -> List[int]:
    """Collect open port numbers from an Nmap XML result."""
    ports = set()
    for host in parse_nmap_xml(source):
        ports.update(host.open_ports)
    return sorted(ports)


def parse_open_ports_from_text(text: str) -> List[int]:
    """Fallback: collect open ports from Nmap normal output."""
    return sorted({int(m.group(1)) for m in _PORT_LINE.finditer(text)})


_SAN_DNS = re.compile(r"DNS:([A-Za-z0-9*._-]+)")
_CN = re.compile(r"commonName=([A-Za-z0-9*._-]+)")


def hostnames_from_ssl_cert(output: str) -> List[str]:
    """Extract CN and DNS SAN names from an ``ssl-cert`` script/openssl output."""
    names: List[str] = []
    for regex in (_CN, _SAN_DNS):
        for m in regex.finditer(output):
            n = m.group(1).lstrip("*.").lower()
            if n and n not in names and not re.fullmatch(r"[\d.]+", n):
                names.append(n)
    return names


def first_host(hosts: List[Host]) -> Optional[Host]:
    """Return the first host that is up, if any."""
    for h in hosts:
        if h.status == "up" or h.services:
            return h
    return hosts[0] if hosts else None


_REDIRECT = re.compile(r"(?:Did not follow redirect to|redirect to)\s+https?://([A-Za-z0-9.-]+)", re.I)
_AD_DOMAIN = re.compile(r"Domain:\s*([A-Za-z0-9.-]+?)0?\.?,")
_DNS_DOMAIN = re.compile(r"(?:DNS_Domain_Name|DNS_Tree_Name|Domain name|FQDN|DNS_Computer_Name):\s*([A-Za-z0-9.-]+)",
                         re.I)


def base_domain(name: str) -> str:
    """Reduce a FQDN to its last two labels (``dc01.corp.htb`` -> ``corp.htb``)."""
    labels = [p for p in name.lower().strip(".").split(".") if p]
    return ".".join(labels[-2:]) if len(labels) >= 2 else name.lower()


def _is_name(value: str) -> bool:
    return "." in value and not re.fullmatch(r"[\d.]+", value) and not value.endswith(".")


def harvest_names(hosts: List[Host]) -> Dict[str, List[str]]:
    """Mine Nmap service/script output for domains and hostnames.

    Looks at HTTP redirect hints, TLS certificates, AD LDAP banners,
    SMB/RDP NTLM info and service hostnames.

    Returns:
        ``{"domains": [...], "hostnames": [...]}`` (deduplicated, lower-case).
    """
    domains: List[str] = []
    hostnames: List[str] = []

    def add(lst: List[str], value: str) -> None:
        value = value.strip().strip(".").lower()
        if _is_name(value) and value not in lst:
            lst.append(value)

    for host in hosts:
        for hn in host.hostnames:
            add(hostnames, hn)
        for svc in host.services:
            if not svc.is_open:
                continue
            if svc.hostname:
                add(hostnames, svc.hostname)
            for m in _AD_DOMAIN.finditer(svc.extrainfo):
                add(domains, m.group(1))
            for sid, out in svc.scripts.items():
                if sid.startswith("http"):
                    for m in _REDIRECT.finditer(out):
                        add(hostnames, m.group(1))
                        add(domains, base_domain(m.group(1)))
                elif sid == "ssl-cert":
                    for n in hostnames_from_ssl_cert(out):
                        add(hostnames, n)
                elif sid in ("smb-os-discovery", "rdp-ntlm-info", "ms-sql-ntlm-info", "ldap-rootdse",
                             "smtp-ntlm-info", "http-ntlm-info"):
                    for m in _DNS_DOMAIN.finditer(out):
                        add(hostnames, m.group(1))
                        add(domains, base_domain(m.group(1)))
    for h in hostnames:
        if h.endswith((".htb", ".local", ".thm", ".lab", ".corp")):
            add(domains, base_domain(h))
    return {"domains": domains, "hostnames": hostnames}
