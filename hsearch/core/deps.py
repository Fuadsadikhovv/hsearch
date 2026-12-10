"""Tool and wordlist discovery.

hsearch never assumes a tool is installed. Modules ask this module for the
first available binary out of a preference list and skip their check when
none is found.
"""

from __future__ import annotations

import shutil
from dataclasses import dataclass
from pathlib import Path
from typing import Dict, Iterable, List, Optional, Sequence, Tuple


@dataclass(frozen=True)
class ToolSpec:
    """A capability that one of several binaries can provide."""

    key: str
    binaries: Tuple[str, ...]
    purpose: str
    required: bool = False


TOOL_SPECS: Tuple[ToolSpec, ...] = (
    ToolSpec("nmap", ("nmap",), "Port & service scanning", required=True),
    ToolSpec("curl", ("curl",), "HTTP headers / banner grabbing"),
    ToolSpec("openssl", ("openssl",), "TLS certificate / SAN extraction"),
    ToolSpec("dirbuster", ("ffuf", "feroxbuster", "gobuster"), "Directory & file discovery"),
    ToolSpec("vhost", ("ffuf", "gobuster"), "Virtual host / subdomain fuzzing"),
    ToolSpec("whatweb", ("whatweb",), "Web technology fingerprinting"),
    ToolSpec("wafw00f", ("wafw00f",), "WAF detection"),
    ToolSpec("nikto", ("nikto",), "Web misconfiguration scan (full profile)"),
    ToolSpec("nuclei", ("nuclei",), "Exposure/misconfig templates (full profile)"),
    ToolSpec("wpscan", ("wpscan",), "WordPress enumeration"),
    ToolSpec("dig", ("dig",), "DNS records / zone transfer"),
    ToolSpec("smbclient", ("smbclient",), "SMB null-session share listing"),
    ToolSpec("netexec", ("nxc", "netexec", "crackmapexec", "cme"), "SMB/AD enumeration"),
    ToolSpec("enum4linux", ("enum4linux-ng", "enum4linux"), "SMB/RPC enumeration"),
    ToolSpec("ldapsearch", ("ldapsearch",), "Anonymous LDAP queries"),
    ToolSpec("showmount", ("showmount",), "NFS export listing"),
    ToolSpec("snmpwalk", ("snmpwalk",), "SNMP walk"),
    ToolSpec("searchsploit", ("searchsploit",), "Local exploit-db lookups"),
)

_SECLISTS = Path("/usr/share/seclists")
_WORDLISTS = Path("/usr/share/wordlists")

WORDLIST_CANDIDATES: Dict[str, List[Path]] = {
    "dir_small": [
        _SECLISTS / "Discovery/Web-Content/common.txt",
        _WORDLISTS / "dirb/common.txt",
        Path("/usr/share/dirb/wordlists/common.txt"),
    ],
    "dir_medium": [
        _SECLISTS / "Discovery/Web-Content/raft-medium-directories.txt",
        _SECLISTS / "Discovery/Web-Content/directory-list-2.3-small.txt",
        _WORDLISTS / "dirbuster/directory-list-2.3-small.txt",
        _SECLISTS / "Discovery/Web-Content/common.txt",
        _WORDLISTS / "dirb/common.txt",
    ],
    "dir_large": [
        _SECLISTS / "Discovery/Web-Content/directory-list-2.3-medium.txt",
        _WORDLISTS / "dirbuster/directory-list-2.3-medium.txt",
        _SECLISTS / "Discovery/Web-Content/raft-medium-directories.txt",
        _SECLISTS / "Discovery/Web-Content/common.txt",
    ],
    "vhost": [
        _SECLISTS / "Discovery/DNS/subdomains-top1million-5000.txt",
        _SECLISTS / "Discovery/DNS/bitquark-subdomains-top100000.txt",
        _SECLISTS / "Discovery/DNS/namelist.txt",
        _WORDLISTS / "amass/subdomains-top1mil-5000.txt",
    ],
}


def which(binary: str) -> Optional[str]:
    """Thin wrapper around :func:`shutil.which` (patched in tests)."""
    return shutil.which(binary)


def resolve_tool(*binaries: str) -> Optional[str]:
    """Return the full path of the first installed binary, or ``None``."""
    for name in binaries:
        path = which(name)
        if path:
            return path
    return None


def resolve_tool_name(*binaries: str) -> Optional[Tuple[str, str]]:
    """Return ``(name, path)`` for the first installed binary, or ``None``."""
    for name in binaries:
        path = which(name)
        if path:
            return name, path
    return None


def resolve_wordlist(kind: str, override: Optional[Path] = None,
                     candidates: Optional[Iterable[Path]] = None) -> Optional[Path]:
    """Pick the first existing wordlist for ``kind``; an explicit override wins."""
    if override is not None:
        return override if Path(override).is_file() else None
    for path in candidates if candidates is not None else WORDLIST_CANDIDATES.get(kind, []):
        if Path(path).is_file():
            return Path(path)
    return None


@dataclass
class DepStatus:
    """Detection result for one tool capability."""

    spec: ToolSpec
    found: Optional[str]
    path: Optional[str]


def check_tools(specs: Sequence[ToolSpec] = TOOL_SPECS) -> List[DepStatus]:
    """Detect every known tool capability."""
    out: List[DepStatus] = []
    for spec in specs:
        hit = resolve_tool_name(*spec.binaries)
        out.append(DepStatus(spec, hit[0] if hit else None, hit[1] if hit else None))
    return out


def check_wordlists() -> Dict[str, Optional[Path]]:
    """Detect the default wordlist for each category."""
    return {kind: resolve_wordlist(kind) for kind in WORDLIST_CANDIDATES}
