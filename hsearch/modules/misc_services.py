"""Checks for other services common on HTB boxes."""

from __future__ import annotations

import re
import socket
from typing import Callable, Dict, List

from hsearch.core import deps
from hsearch.core.nmap_parser import Service
from hsearch.modules.base import BaseModule, ModuleContext


def _raw(ip: str, port: int, payload: bytes, timeout: float = 6.0, maxlen: int = 65536) -> bytes:
    """Send ``payload`` and read the reply (read-only protocol probes)."""
    data = b""
    try:
        with socket.create_connection((ip, port), timeout=timeout) as s:
            if payload:
                s.sendall(payload)
            s.settimeout(timeout)
            while len(data) < maxlen:
                chunk = s.recv(4096)
                if not chunk:
                    break
                data += chunk
                if payload and len(chunk) < 4096:
                    break
    except OSError:
        pass
    return data


class MiscServicesModule(BaseModule):
    """NFS, SNMP, SSH, Redis, databases, RDP/WinRM, rsync, SMTP and friends."""

    name = "misc"
    stage = 2

    def __init__(self) -> None:
        self.handlers: Dict[str, Callable[[ModuleContext, Service], None]] = {
            "nfs": self._nfs, "ssh": self._ssh, "redis": self._redis, "snmp": self._snmp,
            "mysql": self._db, "ms-sql-s": self._db, "postgresql": self._db, "mongodb": self._db,
            "ms-wbt-server": self._rdp, "wsman": self._winrm, "wsmans": self._winrm,
            "rsync": self._rsync, "smtp": self._smtp, "telnet": self._telnet, "memcache": self._memcache,
            "tftp": self._tftp,
        }

    @staticmethod
    def kind(service: Service) -> str:
        """Normalise a service to a handler key."""
        name = service.name.lower()
        port = service.port
        if name in ("nfs", "nfs_acl", "mountd") or port == 2049:
            return "nfs"
        if name == "rpcbind" and "nfs" in service.scripts.get("rpcinfo", ""):
            return "nfs"
        if name == "ssh" or port == 22:
            return "ssh"
        if name == "redis" or port == 6379:
            return "redis"
        if name == "snmp" or (port == 161 and service.protocol == "udp"):
            return "snmp"
        if name.startswith("memcache") or port == 11211:
            return "memcache"
        if name in ("ms-wbt-server",) or port == 3389:
            return "ms-wbt-server"
        if name in ("wsman", "wsmans") or port in (5985, 5986):
            return "wsmans" if port == 5986 else "wsman"
        if name in ("smtp", "submission", "smtps") or port in (25, 587, 465):
            return "smtp"
        mapping = {3306: "mysql", 1433: "ms-sql-s", 5432: "postgresql", 27017: "mongodb", 873: "rsync",
                   23: "telnet", 69: "tftp"}
        return name if name in ("mysql", "ms-sql-s", "postgresql", "mongodb", "rsync", "telnet", "tftp") \
            else mapping.get(port, name)

    def match(self, service: Service) -> bool:
        return self.kind(service) in self.handlers

    def run(self, ctx: ModuleContext, services: List[Service]) -> None:
        done = set()
        for svc in services:
            if ctx.stopped:
                return
            key = self.kind(svc)
            if key == "nfs" and "nfs" in done:
                continue
            done.add(key)
            try:
                self.handlers[key](ctx, svc)
            except Exception as exc:  # one broken check must not kill the module
                ctx.findings.error(f"misc/{key}:{svc.port}: {exc}")

    # -- handlers ---------------------------------------------------------
    def _nfs(self, ctx: ModuleContext, svc: Service) -> None:
        showmount = ctx.tool("showmount", purpose="NFS export listing")
        if not showmount:
            ctx.findings.suggest(f"NFS present: showmount -e {ctx.ip} (install nfs-common)")
            return
        res = ctx.run([showmount, "-e", ctx.ip], out=("misc", "nfs_showmount.txt"), timeout=60)
        exports = [ln.split()[0] for ln in res.stdout.splitlines()[1:] if ln.strip().startswith("/")]
        if exports:
            ctx.findings.add(self.name, f"NFS exports: {', '.join(exports)}",
                             res.stdout.strip(), "high", 2049)
            ctx.ui.high(f"[nfs] exports: {', '.join(exports)}")
            for e in exports:
                ctx.findings.suggest(f"Mount NFS share: sudo mkdir -p /mnt/nfs && sudo mount -t nfs "
                                     f"{ctx.ip}:{e} /mnt/nfs -o nolock (watch for UID-based access)")

    def _ssh(self, ctx: ModuleContext, svc: Service) -> None:
        banner = _raw(ctx.ip, svc.port, b"", timeout=5, maxlen=256).decode(errors="replace").strip()
        if banner:
            ctx.workspace.path("misc", f"ssh_{svc.port}_banner.txt").write_text(banner + "\n")
        if deps.resolve_tool("nmap") and not ctx.stopped:
            res = ctx.run(["nmap", "-Pn", "-p", str(svc.port), "--script", "ssh-auth-methods", ctx.ip],
                          out=("misc", f"ssh_{svc.port}_auth.txt"), timeout=60)
            if "password" in res.stdout:
                ctx.findings.add(self.name, f"SSH on {svc.port} accepts password authentication",
                                 severity="info", port=svc.port)
        if svc.product:
            m = re.search(r"Ubuntu[- ](\S+)", f"{svc.version} {svc.extrainfo}")
            hint = f" ({m.group(0)})" if m else ""
            ctx.findings.add(self.name, f"SSH {svc.banner}{hint}", severity="info", port=svc.port)

    def _redis(self, ctx: ModuleContext, svc: Service) -> None:
        data = _raw(ctx.ip, svc.port, b"INFO\r\n").decode(errors="replace")
        ctx.workspace.path("misc", f"redis_{svc.port}.txt").write_text(data or "(no response)")
        if "redis_version" in data:
            ver = re.search(r"redis_version:(\S+)", data)
            ctx.findings.add(self.name, f"Unauthenticated Redis {ver.group(1) if ver else ''} on {svc.port}",
                             severity="high", port=svc.port)
            ctx.ui.high(f"[redis] unauthenticated access on {svc.port}")
            ctx.findings.suggest(f"Redis is open: redis-cli -h {ctx.ip} (CONFIG GET dir, keys *, "
                                 f"write SSH key / webshell / module load RCE)")
        elif "NOAUTH" in data:
            ctx.findings.add(self.name, f"Redis on {svc.port} requires auth", severity="info", port=svc.port)

    def _memcache(self, ctx: ModuleContext, svc: Service) -> None:
        data = _raw(ctx.ip, svc.port, b"stats\r\n").decode(errors="replace")
        if "STAT version" in data:
            ctx.findings.add(self.name, f"Unauthenticated memcached on {svc.port}", severity="high", port=svc.port)
            ctx.workspace.path("misc", f"memcache_{svc.port}.txt").write_text(data)

    def _snmp(self, ctx: ModuleContext, svc: Service) -> None:
        snmpwalk = ctx.tool("snmpwalk", purpose="SNMP walk")
        if not snmpwalk:
            return
        oid = "1.3.6.1.2.1.1" if ctx.config.profile.name == "fast" else "1.3.6.1"
        with ctx.ui.status("[snmp] walking with community 'public'"):
            res = ctx.run([snmpwalk, "-v2c", "-c", "public", "-t", "3", "-r", "1", ctx.ip, oid],
                          out=("misc", "snmpwalk_public.txt"), timeout=min(ctx.config.tool_timeout, 600))
        if res.stdout.strip() and "Timeout" not in res.stdout[:200]:
            ctx.findings.add(self.name, "SNMP community 'public' readable", severity="high", port=161)
            ctx.ui.high("[snmp] community 'public' works")
            ctx.findings.suggest("Grep the SNMP walk for credentials/process args: grep -iE "
                                 "'pass|user|login|hrSWRunParameters' misc/snmpwalk_public.txt")

    def _db(self, ctx: ModuleContext, svc: Service) -> None:
        kind = self.kind(svc)
        label = {"mysql": "MySQL", "ms-sql-s": "MSSQL", "postgresql": "PostgreSQL", "mongodb": "MongoDB"}[kind]
        ctx.findings.add(self.name, f"{label} exposed on {svc.port}: {svc.banner or 'version unknown'}",
                         severity="medium", port=svc.port)
        hints = {
            "mysql": f"mysql -h {ctx.ip} -P {svc.port} -u root (try blank/root/password)",
            "ms-sql-s": f"impacket-mssqlclient sa@{ctx.ip} -windows-auth (try blank / reused creds); "
                        f"nxc mssql {ctx.ip} -u '' -p ''",
            "postgresql": f"psql -h {ctx.ip} -p {svc.port} -U postgres (try postgres:postgres)",
            "mongodb": f"mongosh --host {ctx.ip} --port {svc.port} (often no auth)",
        }
        ctx.findings.suggest(hints[kind])
        if kind == "mongodb":
            out = svc.scripts.get("mongodb-databases", "")
            if out and "Authentication" not in out:
                ctx.findings.add(self.name, "MongoDB lists databases without authentication",
                                 severity="high", port=svc.port)

    def _rdp(self, ctx: ModuleContext, svc: Service) -> None:
        ctx.findings.add(self.name, f"RDP on {svc.port}", severity="info", port=svc.port)

    def _winrm(self, ctx: ModuleContext, svc: Service) -> None:
        ctx.findings.add(self.name, f"WinRM on {svc.port} - shell access once creds are found",
                         severity="medium", port=svc.port)
        ctx.findings.suggest(f"Test creds over WinRM: nxc winrm {ctx.ip} -u USER -p PASS; "
                             f"evil-winrm -i {ctx.ip} -u USER -p PASS")

    def _rsync(self, ctx: ModuleContext, svc: Service) -> None:
        rsync = deps.resolve_tool("rsync")
        if not rsync:
            ctx.findings.suggest(f"rsync open: rsync --list-only rsync://{ctx.ip}/")
            return
        res = ctx.run([rsync, "--list-only", "--contimeout=10", f"rsync://{ctx.ip}:{svc.port}/"],
                      out=("misc", "rsync_modules.txt"), timeout=60)
        mods = [ln.split()[0] for ln in res.stdout.splitlines() if ln.strip()]
        if mods:
            ctx.findings.add(self.name, f"rsync modules listed anonymously: {', '.join(mods)}",
                             severity="high", port=svc.port)

    def _smtp(self, ctx: ModuleContext, svc: Service) -> None:
        banner = _raw(ctx.ip, svc.port, b"", timeout=8, maxlen=512).decode(errors="replace").strip()
        if banner:
            ctx.workspace.path("misc", f"smtp_{svc.port}_banner.txt").write_text(banner + "\n")
            m = re.search(r"220[ -](\S+)", banner)
            if m and "." in m.group(1):
                ctx.findings.add_hostname(m.group(1))
        ctx.findings.suggest(f"SMTP user enumeration: smtp-user-enum -M VRFY -U <users> -t {ctx.ip} -p {svc.port}")

    def _telnet(self, ctx: ModuleContext, svc: Service) -> None:
        ctx.findings.add(self.name, f"Telnet on {svc.port} - try default credentials", severity="medium",
                         port=svc.port)

    def _tftp(self, ctx: ModuleContext, svc: Service) -> None:
        ctx.findings.add(self.name, "TFTP open (UDP 69) - try fetching known config files", severity="medium",
                         port=svc.port)
