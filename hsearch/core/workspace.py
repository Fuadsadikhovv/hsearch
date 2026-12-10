"""Output directory management."""

from __future__ import annotations

import re
from datetime import datetime
from pathlib import Path
from typing import Optional

SUBDIRS = ("nmap", "web", "smb", "ftp", "dns", "ldap", "misc", "exploits")


class Workspace:
    """An organised per-run output directory."""

    def __init__(self, root: Path) -> None:
        self.root = Path(root)

    @classmethod
    def create(cls, target_slug: str, base: Optional[Path] = None,
               now: Optional[datetime] = None) -> "Workspace":
        """Create ``hsearch_<target>_<timestamp>/`` (or use ``base`` directly)."""
        if base is not None:
            root = Path(base).resolve()
        else:
            ts = (now or datetime.now()).strftime("%Y%m%d_%H%M%S")
            root = Path.cwd() / f"hsearch_{target_slug}_{ts}"
        ws = cls(root)
        ws.root.mkdir(parents=True, exist_ok=True)
        for sub in SUBDIRS:
            (ws.root / sub).mkdir(exist_ok=True)
        return ws

    def path(self, sub: str, filename: str) -> Path:
        """Return a safe path inside a service subfolder."""
        safe = re.sub(r"[^A-Za-z0-9._-]", "_", filename)
        folder = self.root / sub
        folder.mkdir(parents=True, exist_ok=True)
        return folder / safe

    @property
    def report_path(self) -> Path:
        return self.root / "report.md"
