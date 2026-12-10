"""Thread-safe collection of everything modules discover."""

from __future__ import annotations

import threading
from dataclasses import dataclass, field
from typing import Dict, List, Optional, Set


@dataclass
class Finding:
    """A notable observation from a module."""

    module: str
    title: str
    detail: str = ""
    severity: str = "info"  # info | low | medium | high
    port: Optional[int] = None


@dataclass
class WebPath:
    """A discovered URL path."""

    url: str
    status: int
    size: Optional[int] = None
    redirect: str = ""


@dataclass
class ExploitLead:
    """A searchsploit hit for a service version."""

    query: str
    title: str
    path: str
    edb_id: str = ""
    port: Optional[int] = None


SEVERITY_ORDER = {"high": 0, "medium": 1, "low": 2, "info": 3}


@dataclass
class Findings:
    """Aggregated results. All mutators are safe to call from worker threads."""

    target_ip: str = ""
    domains: List[str] = field(default_factory=list)
    hostnames: List[str] = field(default_factory=list)
    vhosts: List[str] = field(default_factory=list)
    technologies: Dict[str, Set[str]] = field(default_factory=dict)  # url -> techs
    web_paths: Dict[str, List[WebPath]] = field(default_factory=dict)  # base url -> paths
    items: List[Finding] = field(default_factory=list)
    exploits: List[ExploitLead] = field(default_factory=list)
    skipped: List[str] = field(default_factory=list)
    next_steps: List[str] = field(default_factory=list)
    errors: List[str] = field(default_factory=list)
    _lock: threading.RLock = field(default_factory=threading.RLock, repr=False, compare=False)

    def add_domain(self, domain: str) -> bool:
        """Register a domain (e.g. ``box.htb``); returns True if new."""
        domain = domain.strip().strip(".").lower()
        if not domain:
            return False
        with self._lock:
            if domain in self.domains:
                return False
            self.domains.append(domain)
        self.add_hostname(domain)
        return True

    def add_hostname(self, name: str) -> bool:
        name = name.strip().strip(".").lower()
        with self._lock:
            if not name or name in self.hostnames:
                return False
            self.hostnames.append(name)
            return True

    def add_vhost(self, name: str) -> None:
        name = name.strip().lower()
        with self._lock:
            if name and name not in self.vhosts:
                self.vhosts.append(name)
        self.add_hostname(name)

    def add_tech(self, url: str, tech: str) -> None:
        with self._lock:
            self.technologies.setdefault(url, set()).add(tech)

    def add_paths(self, base_url: str, paths: List[WebPath]) -> None:
        with self._lock:
            existing = self.web_paths.setdefault(base_url, [])
            seen = {p.url for p in existing}
            for p in paths:
                if p.url not in seen:
                    existing.append(p)
                    seen.add(p.url)

    def add(self, module: str, title: str, detail: str = "", severity: str = "info",
            port: Optional[int] = None) -> Finding:
        f = Finding(module, title, detail, severity, port)
        with self._lock:
            self.items.append(f)
        return f

    def add_exploit(self, lead: ExploitLead) -> None:
        with self._lock:
            if not any(e.path == lead.path and e.port == lead.port for e in self.exploits):
                self.exploits.append(lead)

    def skip(self, reason: str) -> None:
        with self._lock:
            if reason not in self.skipped:
                self.skipped.append(reason)

    def suggest(self, step: str) -> None:
        with self._lock:
            if step not in self.next_steps:
                self.next_steps.append(step)

    def error(self, msg: str) -> None:
        with self._lock:
            self.errors.append(msg)

    @property
    def primary_domain(self) -> Optional[str]:
        with self._lock:
            return self.domains[0] if self.domains else None

    def sorted_items(self) -> List[Finding]:
        with self._lock:
            return sorted(self.items, key=lambda f: (SEVERITY_ORDER.get(f.severity, 9),
                                                     f.port or 0, f.module))

    def hosts_line(self) -> Optional[str]:
        """The ``/etc/hosts`` line to add for every discovered name."""
        with self._lock:
            names = list(self.hostnames)
        if not names or not self.target_ip:
            return None
        return f"{self.target_ip} {' '.join(names)}"
