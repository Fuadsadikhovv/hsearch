"""FTP anonymous login check (stdlib ``ftplib``, read-only)."""

from __future__ import annotations

import ftplib
from typing import List

from hsearch.core.nmap_parser import Service
from hsearch.modules.base import BaseModule, ModuleContext

MAX_ENTRIES = 300


class FTPModule(BaseModule):
    """Tries ``anonymous`` login and lists files (two levels deep)."""

    name = "ftp"
    stage = 2
    per_service = True

    def match(self, service: Service) -> bool:
        return service.protocol == "tcp" and (service.name == "ftp" or service.port == 21)

    def run(self, ctx: ModuleContext, services: List[Service]) -> None:
        for svc in services:
            if not ctx.stopped:
                self._check(ctx, svc)

    def _check(self, ctx: ModuleContext, svc: Service) -> None:
        port = svc.port
        if "Anonymous FTP login allowed" in svc.scripts.get("ftp-anon", ""):
            ctx.findings.add(self.name, f"Anonymous FTP login allowed on {port} (nmap ftp-anon)",
                             severity="high", port=port)
        lines: List[str] = []
        try:
            ftp = ftplib.FTP()
            banner = ftp.connect(ctx.ip, port, timeout=15)
            lines.append(f"banner: {banner}")
            ftp.login("anonymous", "anonymous@example.com")
        except (ftplib.all_errors) as exc:  # type: ignore[misc]
            lines.append(f"anonymous login failed: {exc}")
            ctx.workspace.path("ftp", f"ftp_{port}.txt").write_text("\n".join(lines))
            ctx.ui.info(f"[ftp:{port}] anonymous login refused")
            return

        ctx.ui.high(f"[ftp:{port}] anonymous login allowed")
        ctx.findings.add(self.name, f"Anonymous FTP login on {port}", severity="high", port=port)
        entries: List[str] = []

        def walk(path: str, depth: int) -> None:
            if depth > 2 or len(entries) >= MAX_ENTRIES or ctx.stopped:
                return
            listing: List[str] = []
            try:
                ftp.retrlines(f"LIST -a {path}" if path else "LIST -a", listing.append)
            except ftplib.all_errors:
                try:
                    listing.clear()
                    ftp.retrlines(f"LIST {path}" if path else "LIST", listing.append)
                except ftplib.all_errors:
                    return
            for ln in listing:
                parts = ln.split(None, 8)
                if len(parts) < 9 or parts[8] in (".", ".."):
                    continue
                name = f"{path}/{parts[8]}" if path else parts[8]
                entries.append(f"{parts[0]} {parts[4]:>10} {name}")
                if ln.startswith("d"):
                    walk(name, depth + 1)

        walk("", 0)
        try:
            ftp.quit()
        except ftplib.all_errors:
            pass
        lines.append("\n# listing")
        lines += entries
        ctx.workspace.path("ftp", f"ftp_{port}.txt").write_text("\n".join(lines))
        files = [e for e in entries if not e.startswith("d")]
        if entries:
            ctx.findings.add(self.name, f"Anonymous FTP on {port}: {len(files)} file(s) visible "
                             f"({', '.join(e.split()[-1] for e in files[:6])})", severity="high", port=port)
            ctx.findings.suggest(f"Download everything: wget -m --no-passive ftp://anonymous:anonymous@{ctx.ip}:{port}/")
