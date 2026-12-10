"""Two-phase Nmap scanning (full TCP discovery, then targeted service scan)."""

from __future__ import annotations

import os
from typing import List, Optional

from hsearch.core.nmap_parser import (
    Host,
    Service,
    parse_nmap_xml,
    parse_open_ports_from_text,
    parse_open_ports_from_xml,
)
from hsearch.modules.base import ModuleContext


def is_root() -> bool:
    """Whether we can use raw-socket scans (SYN, UDP, OS detection)."""
    try:
        return os.geteuid() == 0
    except AttributeError:  # pragma: no cover - non-POSIX
        return False


def _ports_arg(ports: List[int]) -> str:
    return ",".join(str(p) for p in sorted(set(ports)))


def full_tcp_scan(ctx: ModuleContext) -> List[int]:
    """Phase 1: fast discovery of every open TCP port."""
    prof = ctx.config.profile
    base = str(ctx.workspace.root / "nmap" / "full_tcp")
    cmd = ["nmap", "-p-", "--min-rate", str(prof.min_rate), prof.nmap_timing, "-Pn", "-n", "--open",
           "--max-retries", "2" if prof.name != "fast" else "1", "-oA", base, ctx.ip]
    if is_root():
        cmd.insert(1, "-sS")
    with ctx.ui.status(f"Phase 1: full TCP port discovery on {ctx.ip} (min-rate {prof.min_rate})"):
        res = ctx.runner.run(cmd, timeout=prof.full_port_timeout)
    if res.not_found:
        ctx.ui.error("nmap is not installed - cannot scan ports")
        ctx.findings.error("nmap not installed")
        return []
    if res.timed_out:
        ctx.ui.warn("Full port scan timed out; using whatever was found so far")
    ports = parse_open_ports_from_xml(base + ".xml") or parse_open_ports_from_text(res.stdout)
    if ports:
        ctx.ui.good(f"Open TCP ports: {', '.join(map(str, ports))}")
    else:
        ctx.ui.warn("No open TCP ports found (host down, filtered, or VPN not connected?)")
    return ports


def service_scan(ctx: ModuleContext, ports: List[int]) -> Optional[Host]:
    """Phase 2: ``-sC -sV`` (and ``-O`` as root) restricted to the discovered ports."""
    if not ports:
        return None
    prof = ctx.config.profile
    base = str(ctx.workspace.root / "nmap" / "services")
    cmd = ["nmap", "-sC", "-sV", "-Pn", "-p", _ports_arg(ports), "-oA", base, ctx.ip]
    if is_root():
        cmd.insert(1, "-O")
    with ctx.ui.status(f"Phase 2: service/version/script scan on {len(ports)} port(s)"):
        res = ctx.runner.run(cmd, timeout=prof.service_scan_timeout)
    if res.timed_out:
        ctx.ui.warn("Service scan timed out; results may be partial")
    hosts = parse_nmap_xml(base + ".xml")
    host = hosts[0] if hosts else None
    if host is None or not host.services:
        # Fall back to bare port entries so modules can still trigger by port number.
        ctx.ui.warn("Could not parse service scan XML; falling back to port numbers only")
        host = Host(address=ctx.ip, services=[Service(port=p, name=guess_service(p)) for p in ports])
    return host


def udp_scan(ctx: ModuleContext) -> List[Service]:
    """Optional top-N UDP scan followed by a version scan of open UDP ports."""
    if not is_root():
        msg = "UDP scan: skipped (requires root - re-run with sudo)"
        ctx.findings.skip(msg)
        ctx.ui.warn(msg)
        return []
    prof = ctx.config.profile
    base = str(ctx.workspace.root / "nmap" / "udp_top")
    cmd = ["nmap", "-sU", "--top-ports", str(prof.udp_top_ports), "--min-rate", "1000", "-Pn", "-n",
           "--open", "-oA", base, ctx.ip]
    with ctx.ui.status(f"UDP scan: top {prof.udp_top_ports} ports"):
        ctx.runner.run(cmd, timeout=prof.full_port_timeout)
    open_udp = [s.port for h in parse_nmap_xml(base + ".xml") for s in h.services if s.state == "open"]
    if not open_udp:
        ctx.ui.info("No confirmed-open UDP ports")
        return []
    ctx.ui.good(f"Open UDP ports: {', '.join(map(str, open_udp))}")
    base2 = str(ctx.workspace.root / "nmap" / "udp_services")
    ctx.runner.run(["nmap", "-sU", "-sC", "-sV", "-Pn", "-p", _ports_arg(open_udp), "-oA", base2, ctx.ip],
                   timeout=prof.service_scan_timeout)
    hosts = parse_nmap_xml(base2 + ".xml")
    services = [s for h in hosts for s in h.services if s.state == "open"]
    return services or [Service(port=p, protocol="udp", name=guess_service(p, "udp")) for p in open_udp]


COMMON_PORTS = {
    21: "ftp", 22: "ssh", 23: "telnet", 25: "smtp", 53: "domain", 80: "http", 88: "kerberos-sec",
    110: "pop3", 111: "rpcbind", 135: "msrpc", 139: "netbios-ssn", 143: "imap", 161: "snmp",
    389: "ldap", 443: "https", 445: "microsoft-ds", 464: "kpasswd5", 593: "http-rpc-epmap",
    636: "ldapssl", 873: "rsync", 1433: "ms-sql-s", 2049: "nfs", 3000: "http", 3268: "globalcatLDAP",
    3269: "globalcatLDAPssl", 3306: "mysql", 3389: "ms-wbt-server", 5000: "http", 5432: "postgresql",
    5985: "wsman", 5986: "wsmans", 6379: "redis", 8000: "http", 8080: "http-proxy", 8443: "https-alt",
    8888: "http", 9000: "http", 11211: "memcache", 27017: "mongodb",
}


def guess_service(port: int, protocol: str = "tcp") -> str:
    """Best-effort service name for a port when Nmap data is unavailable."""
    if protocol == "udp":
        return {53: "domain", 69: "tftp", 123: "ntp", 161: "snmp", 500: "isakmp"}.get(port, "unknown")
    return COMMON_PORTS.get(port, "unknown")


def synthetic_host(ip: str, ports: List[int]) -> Host:
    """Build a Host from user-supplied ports (``--skip-nmap``)."""
    services = []
    for p in ports:
        name = guess_service(p)
        svc = Service(port=p, name=name)
        if p in (443, 8443, 5986, 636, 3269):
            svc.tunnel = "ssl"
        services.append(svc)
    return Host(address=ip, services=services)
