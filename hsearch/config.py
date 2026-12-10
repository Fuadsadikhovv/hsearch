"""Scan configuration and profiles."""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path
from typing import Dict, List, Optional


@dataclass(frozen=True)
class Profile:
    """Tunable knobs for a scan profile."""

    name: str
    min_rate: int
    nmap_timing: str
    full_port_timeout: int
    service_scan_timeout: int
    tool_timeout: int
    dir_wordlist_size: str  # "small" | "medium" | "large"
    fuzz_threads: int
    run_nikto: bool
    run_nuclei: bool
    run_dirbust: bool
    run_vhost: bool
    udp_top_ports: int


PROFILES: Dict[str, Profile] = {
    "fast": Profile(
        name="fast",
        min_rate=5000,
        nmap_timing="-T4",
        full_port_timeout=600,
        service_scan_timeout=600,
        tool_timeout=300,
        dir_wordlist_size="small",
        fuzz_threads=60,
        run_nikto=False,
        run_nuclei=False,
        run_dirbust=True,
        run_vhost=True,
        udp_top_ports=20,
    ),
    "standard": Profile(
        name="standard",
        min_rate=3000,
        nmap_timing="-T4",
        full_port_timeout=1200,
        service_scan_timeout=1200,
        tool_timeout=900,
        dir_wordlist_size="medium",
        fuzz_threads=40,
        run_nikto=False,
        run_nuclei=False,
        run_dirbust=True,
        run_vhost=True,
        udp_top_ports=50,
    ),
    "full": Profile(
        name="full",
        min_rate=2000,
        nmap_timing="-T4",
        full_port_timeout=2400,
        service_scan_timeout=2400,
        tool_timeout=1800,
        dir_wordlist_size="large",
        fuzz_threads=40,
        run_nikto=True,
        run_nuclei=True,
        run_dirbust=True,
        run_vhost=True,
        udp_top_ports=100,
    ),
}


@dataclass
class ScanConfig:
    """Runtime configuration assembled from CLI arguments."""

    target: str
    profile: Profile
    output_dir: Optional[Path] = None
    domain: Optional[str] = None
    ports: List[int] = field(default_factory=list)
    web_only: bool = False
    skip_nmap: bool = False
    udp: bool = False
    wordlist: Optional[Path] = None
    vhost_wordlist: Optional[Path] = None
    threads: int = 4
    timeout: Optional[int] = None  # overrides profile.tool_timeout
    verbose: bool = False

    @property
    def tool_timeout(self) -> int:
        """Per-command timeout in seconds."""
        return self.timeout if self.timeout else self.profile.tool_timeout
