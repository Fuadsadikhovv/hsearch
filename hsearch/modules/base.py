"""Base classes shared by every enumeration module."""

from __future__ import annotations

import threading
from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional

from hsearch.config import ScanConfig
from hsearch.core import deps
from hsearch.core.findings import Findings
from hsearch.core.nmap_parser import Host, Service
from hsearch.core.runner import CommandRunner
from hsearch.core.target import Target
from hsearch.core.workspace import Workspace
from hsearch.reporting.console import UI


@dataclass
class ModuleContext:
    """Everything a module needs to do its job."""

    config: ScanConfig
    target: Target
    ip: str
    workspace: Workspace
    runner: CommandRunner
    findings: Findings
    ui: UI
    host: Optional[Host] = None
    shared: Dict[str, Any] = field(default_factory=dict)
    shared_lock: threading.Lock = field(default_factory=threading.Lock)

    @property
    def stopped(self) -> bool:
        """True once the user pressed Ctrl+C."""
        return self.runner.stop_event.is_set()

    @property
    def services(self) -> List[Service]:
        return self.host.open_services if self.host else []

    def tool(self, *binaries: str, purpose: str) -> Optional[str]:
        """Resolve the first available binary or record a skip and return None."""
        path = deps.resolve_tool(*binaries)
        if path is None:
            msg = f"{purpose}: skipped ({' / '.join(binaries)} not installed)"
            self.findings.skip(msg)
            self.ui.warn(msg)
        return path

    def run(self, cmd: List[str], out: Optional[tuple] = None, timeout: Optional[int] = None,
            stdin_data: Optional[str] = None):
        """Run a command, saving output to ``workspace/<sub>/<file>`` when ``out`` is given."""
        path = self.workspace.path(*out) if out else None
        return self.runner.run(cmd, timeout=timeout or self.config.tool_timeout,
                               output_file=path, stdin_data=stdin_data)


class BaseModule(ABC):
    """An enumeration module triggered by discovered services.

    Attributes:
        name: Short identifier shown in logs and the report.
        stage: 1 = quick discovery (runs first, may reveal domains);
               2 = heavier enumeration that benefits from stage-1 results.
        per_service: If True the engine schedules one job per matched service
                     (e.g. every HTTP port); otherwise one job for all matches.
    """

    name: str = "base"
    stage: int = 2
    per_service: bool = False

    @abstractmethod
    def match(self, service: Service) -> bool:
        """Return True if this module should handle ``service``."""

    def select(self, services: List[Service]) -> List[Service]:
        return [s for s in services if s.is_open and self.match(s)]

    @abstractmethod
    def run(self, ctx: ModuleContext, services: List[Service]) -> None:
        """Enumerate the given services, recording results in ``ctx.findings``."""
