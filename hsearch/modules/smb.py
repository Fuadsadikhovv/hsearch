"""SMB null/guest session enumeration."""

from __future__ import annotations

import re
from typing import List

from hsearch.core import deps
from hsearch.core.nmap_parser import Service
from hsearch.modules.base import BaseModule, ModuleContext

DEFAULT_SHARES = {"ADMIN$", "C$", "IPC$", "PRINT$"}


def parse_smbclient_shares(text: str) -> List[str]:
    """Extract share names from ``smbclient -L`` output."""
    shares = []
    for line in text.splitlines():
        m = re.match(r"^\s+(\S.*?)\s+(Disk|IPC|Printer)\b", line)
        if m and m.group(1) not in ("Sharename",):
            shares.append(m.group(1).strip())
    return shares


def parse_nxc_shares(text: str) -> List[tuple]:
    """Extract ``(share, perms)`` rows from netexec/crackmapexec ``--shares`` output."""
    rows = []
    for line in text.splitlines():
        line = re.sub(r"\x1b\[[0-9;]*m", "", line)
        m = re.search(r"\s(\S+)\s+(READ,WRITE|READ|WRITE)\b", line)
        if m:
            rows.append((m.group(1), m.group(2)))
    return rows


class SMBModule(BaseModule):
    """SMB share listing with null and guest sessions."""

    name = "smb"
    stage = 2

    def match(self, service: Service) -> bool:
        return service.protocol == "tcp" and (service.port in (139, 445)
                                              or service.name in ("microsoft-ds", "netbios-ssn"))

    def run(self, ctx: ModuleContext, services: List[Service]) -> None:
        ip = ctx.ip
        for svc in services:
            sec = svc.scripts.get("smb2-security-mode", "") + svc.scripts.get("smb-security-mode", "")
            if "not required" in sec:
                ctx.findings.add(self.name, "SMB signing not required", "NTLM relay may be possible",
                                 "low", svc.port)
        accessible: List[str] = []

        smbclient = ctx.tool("smbclient", purpose="SMB null-session share listing")
        if smbclient and not ctx.stopped:
            res = ctx.run([smbclient, "-N", "-L", f"//{ip}/"], out=("smb", "smbclient_null.txt"), timeout=60)
            shares = parse_smbclient_shares(res.stdout)
            if shares:
                custom = [s for s in shares if s.upper() not in DEFAULT_SHARES]
                ctx.findings.add(self.name, f"Null session share listing: {', '.join(shares)}",
                                 severity="high" if custom else "medium", port=445)
                ctx.ui.good(f"[smb] null session shares: {', '.join(shares)}")
                accessible += custom

        nxc = deps.resolve_tool_name("nxc", "netexec", "crackmapexec", "cme")
        if nxc is None:
            ctx.findings.skip("SMB netexec checks: skipped (nxc / netexec / crackmapexec not installed)")
        else:
            for user, label in (("", "null"), ("guest", "guest")):
                if ctx.stopped:
                    break
                res = ctx.run([nxc[1], "smb", ip, "-u", user, "-p", "", "--shares"],
                              out=("smb", f"{nxc[0]}_{label}.txt"), timeout=120)
                m = re.search(r"\(domain:([^)]+)\)", res.stdout)
                if m and "." in m.group(1):
                    ctx.findings.add_domain(m.group(1))
                n = re.search(r"\(name:([^)]+)\)", res.stdout)
                if n and m and "." in m.group(1):
                    ctx.findings.add_hostname(f"{n.group(1).lower()}.{m.group(1).lower()}")
                for share, perms in parse_nxc_shares(res.stdout):
                    sev = "high" if "WRITE" in perms or share.upper() not in DEFAULT_SHARES else "medium"
                    ctx.findings.add(self.name, f"{label} session: share '{share}' is {perms}", severity=sev,
                                     port=445)
                    if share.upper() not in DEFAULT_SHARES:
                        accessible.append(share)
                if user == "" and "[+]" in res.stdout:
                    ctx.findings.add(self.name, "Null session authentication accepted", severity="medium", port=445)
                    ctx.findings.suggest(f"Null session works: {nxc[0]} smb {ip} -u '' -p '' --users --rid-brute")

        e4l = ctx.tool("enum4linux-ng", "enum4linux", purpose="enum4linux SMB/RPC enumeration")
        if e4l and not ctx.stopped:
            with ctx.ui.status("[smb] enum4linux"):
                res = ctx.run([e4l, "-A", ip], out=("smb", "enum4linux.txt"))
            users = sorted(set(re.findall(r"username:\s*(\S+)", res.stdout)))
            if users:
                ctx.findings.add(self.name, f"Users via RPC: {', '.join(users[:20])}", severity="high", port=445)
            m = re.search(r"DNS domain:\s*(\S+)", res.stdout)
            if m and "." in m.group(1):
                ctx.findings.add_domain(m.group(1))

        for share in sorted(set(accessible)):
            ctx.findings.suggest(f"Browse share: smbclient -N //{ip}/{share}  (then 'recurse ON; ls')")
        if accessible:
            ctx.findings.suggest(f"Spider readable shares: nxc smb {ip} -u guest -p '' -M spider_plus")
