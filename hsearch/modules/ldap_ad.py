"""Active Directory / LDAP / Kerberos discovery."""

from __future__ import annotations

import re
from typing import List, Optional

from hsearch.core.nmap_parser import Service
from hsearch.modules.base import BaseModule, ModuleContext

AD_PORTS = {88, 389, 636, 3268, 3269}


def dn_to_domain(dn: str) -> Optional[str]:
    """``DC=corp,DC=htb`` -> ``corp.htb``."""
    parts = re.findall(r"DC=([^,]+)", dn, re.I)
    return ".".join(p.lower() for p in parts) if parts else None


def parse_rootdse(text: str) -> dict:
    """Parse the interesting attributes out of an anonymous rootDSE query."""
    info: dict = {"namingContexts": []}
    for line in text.splitlines():
        if ":" not in line or line.startswith("#"):
            continue
        key, _, val = line.partition(":")
        key, val = key.strip(), val.strip()
        if key == "namingContexts":
            info["namingContexts"].append(val)
        elif key in ("defaultNamingContext", "dnsHostName", "domainFunctionality", "serverName",
                     "ldapServiceName", "rootDomainNamingContext"):
            info[key] = val
    return info


class LDAPModule(BaseModule):
    """Anonymous rootDSE + base DN query; runs early because it reveals the domain."""

    name = "ldap/ad"
    stage = 1

    def match(self, service: Service) -> bool:
        return service.protocol == "tcp" and (service.port in AD_PORTS or "ldap" in service.name.lower()
                                              or service.name.startswith("kerberos"))

    def run(self, ctx: ModuleContext, services: List[Service]) -> None:
        ports = {s.port for s in services}
        if 88 in ports:
            ctx.findings.add(self.name, "Kerberos (88) open - target is likely a Domain Controller",
                             severity="medium", port=88)
        for svc in services:
            m = re.search(r"Domain:\s*([A-Za-z0-9.-]+?)0?\.?,", svc.extrainfo)
            if m:
                ctx.findings.add_domain(m.group(1))

        ldap_ports = [p for p in (389, 3268) if p in ports] or [s.port for s in services
                                                                 if "ldap" in s.name and not s.is_ssl]
        ldapsearch = ctx.tool("ldapsearch", purpose="anonymous LDAP queries") if ldap_ports else None
        if ldapsearch:
            port = ldap_ports[0]
            uri = f"ldap://{ctx.ip}:{port}"
            res = ctx.run([ldapsearch, "-x", "-H", uri, "-s", "base", "-b", ""],
                          out=("ldap", "rootdse.txt"), timeout=60)
            info = parse_rootdse(res.stdout)
            base_dn = info.get("defaultNamingContext") or next(
                (c for c in info["namingContexts"] if c.upper().startswith("DC=")), None)
            if base_dn:
                domain = dn_to_domain(base_dn)
                if domain:
                    ctx.findings.add_domain(domain)
                    ctx.ui.good(f"[ldap] base DN {base_dn} -> domain {domain}")
                    ctx.findings.add(self.name, f"AD domain {domain} (base DN {base_dn})", severity="medium",
                                     port=port)
                if info.get("dnsHostName"):
                    ctx.findings.add_hostname(info["dnsHostName"])
                if ctx.stopped:
                    return
                res2 = ctx.run([ldapsearch, "-x", "-H", uri, "-b", base_dn, "-z", "500",
                                "(objectClass=person)", "sAMAccountName", "description", "memberOf"],
                               out=("ldap", "anonymous_people.txt"), timeout=120)
                users = re.findall(r"^sAMAccountName:\s*(\S+)", res2.stdout, re.M)
                if users:
                    ctx.findings.add(self.name, f"Anonymous LDAP bind lists {len(users)} account(s): "
                                     f"{', '.join(users[:15])}", severity="high", port=port)
                    ctx.ui.high(f"[ldap] anonymous bind exposes {len(users)} accounts")
                    descs = re.findall(r"^description:\s*(.+)$", res2.stdout, re.M)
                    for d in descs:
                        if re.search(r"pass|pwd|cred", d, re.I):
                            ctx.findings.add(self.name, f"Possible credential in LDAP description: {d[:120]}",
                                             severity="high", port=port)
                    names_path = ctx.workspace.path("ldap", "users.txt")
                    names_path.write_text("\n".join(users) + "\n")
                    ctx.findings.suggest(f"AS-REP roast the LDAP users: impacket-GetNPUsers {domain or 'DOMAIN'}/ "
                                         f"-usersfile {names_path} -dc-ip {ctx.ip} -no-pass")

        domain = ctx.findings.primary_domain
        if 88 in ports:
            d = domain or "<domain>"
            ctx.findings.suggest(f"Enumerate users via Kerberos: kerbrute userenum -d {d} --dc {ctx.ip} "
                                 f"/usr/share/seclists/Usernames/xato-net-10-million-usernames.txt")
            ctx.findings.suggest(f"With any creds: bloodhound-python -d {d} -u USER -p PASS -ns {ctx.ip} -c all; "
                                 f"impacket-GetUserSPNs {d}/USER:PASS -dc-ip {ctx.ip} -request")
