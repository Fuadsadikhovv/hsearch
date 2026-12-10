"""DNS enumeration: reverse lookup, record queries and zone transfer."""

from __future__ import annotations

from typing import List

from hsearch.core.nmap_parser import Service
from hsearch.core.target import is_valid_hostname
from hsearch.modules.base import BaseModule, ModuleContext


def parse_axfr(text: str, domain: str) -> List[str]:
    """Return hostnames from a successful ``dig axfr`` answer."""
    if "Transfer failed" in text or ("XFR size" not in text and "SOA" not in text):
        return []
    names = []
    for line in text.splitlines():
        if line.startswith(";") or not line.strip():
            continue
        parts = line.split()
        if len(parts) >= 4 and parts[2] == "IN":
            name = parts[0].rstrip(".").lower()
            if name.endswith(domain) and is_valid_hostname(name) and name not in names:
                names.append(name)
            if parts[3] in ("CNAME", "NS", "MX", "SRV"):
                target = parts[-1].rstrip(".").lower()
                if target.endswith(domain) and is_valid_hostname(target) and target not in names:
                    names.append(target)
    return names


class DNSModule(BaseModule):
    """dig-based DNS checks against the target's own resolver."""

    name = "dns"
    stage = 2

    def match(self, service: Service) -> bool:
        return service.port == 53 or service.name == "domain"

    def run(self, ctx: ModuleContext, services: List[Service]) -> None:
        dig = ctx.tool("dig", purpose="DNS enumeration")
        if not dig:
            return
        ip = ctx.ip
        tcp = ["+tcp"] if any(s.protocol == "tcp" for s in services) else []
        res = ctx.run([dig, "+short", "-x", ip, f"@{ip}"] + tcp, out=("dns", "reverse.txt"), timeout=30)
        for name in res.stdout.split():
            name = name.rstrip(".").lower()
            if is_valid_hostname(name) and "." in name and not name.endswith("in-addr.arpa"):
                ctx.findings.add_hostname(name)
                ctx.ui.good(f"[dns] PTR {ip} -> {name}")

        domains = list(ctx.findings.domains)
        if not domains:
            msg = "DNS zone transfer: no domain known (use -d box.htb)"
            ctx.findings.skip(msg)
            ctx.ui.warn(msg)
            return
        for domain in domains:
            if ctx.stopped:
                return
            for rtype in ("ANY", "NS", "MX", "TXT", "SOA"):
                ctx.run([dig, rtype, domain, f"@{ip}", "+noall", "+answer"] + tcp,
                        out=("dns", f"{domain}_{rtype}.txt"), timeout=30)
            axfr = ctx.run([dig, "axfr", domain, f"@{ip}"], out=("dns", f"{domain}_axfr.txt"), timeout=60)
            names = parse_axfr(axfr.stdout, domain)
            if names:
                ctx.findings.add(self.name, f"Zone transfer allowed for {domain}: {len(names)} name(s)",
                                 ", ".join(names[:25]), "high", 53)
                ctx.ui.high(f"[dns] AXFR succeeded for {domain}: {', '.join(names[:10])}")
                for n in names:
                    if n != domain:
                        ctx.findings.add_vhost(n)
            else:
                ctx.ui.info(f"[dns] zone transfer refused for {domain}")
            ctx.findings.suggest(f"Brute-force subdomains via the box's DNS: "
                                 f"gobuster dns -d {domain} -r {ip}:53 -w <subdomains wordlist>")
