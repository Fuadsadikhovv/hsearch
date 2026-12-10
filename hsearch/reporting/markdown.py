"""Markdown report generation."""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path
from typing import List, Optional

from hsearch import __version__
from hsearch.core.findings import Findings
from hsearch.core.nmap_parser import Host, Service

INTERESTING_STATUS = {200, 204, 301, 302, 307, 308, 401, 403, 405, 500}


@dataclass
class ReportMeta:
    """Run metadata shown at the top of the report."""

    target: str
    ip: str
    profile: str
    started: datetime
    finished: Optional[datetime] = None
    status: str = "COMPLETED"  # COMPLETED | INTERRUPTED | FAILED
    command: str = ""
    workspace: str = ""
    modules_run: List[str] = field(default_factory=list)


def _md(text: str) -> str:
    """Escape characters that break Markdown tables."""
    return str(text).replace("|", "\\|").replace("\n", " ")


def _services_table(services: List[Service]) -> List[str]:
    rows = ["| Port | Proto | Service | Version |", "|---:|---|---|---|"]
    for s in sorted(services, key=lambda s: (s.protocol, s.port)):
        rows.append(f"| {s.port} | {s.protocol} | {_md(s.display_name or '?')} | {_md(s.banner) or '-'} |")
    return rows


def render_report(meta: ReportMeta, host: Optional[Host], findings: Findings,
                  extra_services: Optional[List[Service]] = None) -> str:
    """Render the full ``report.md`` content.

    Args:
        meta: Run metadata.
        host: Parsed Nmap host (may be ``None`` if scanning failed or was interrupted).
        findings: Aggregated module results.
        extra_services: Additional services (e.g. UDP) not part of ``host``.
    """
    services = list(host.open_services) if host else []
    services += [s for s in (extra_services or []) if s.is_open]
    finished = meta.finished or datetime.now()
    duration = finished - meta.started
    out: List[str] = []
    out.append(f"# hsearch report - {meta.target}")
    out.append("")
    if meta.status != "COMPLETED":
        out.append(f"> **Status: {meta.status}** - results below are partial.")
        out.append("")
    out.append("## Executive summary")
    out.append("")
    out.append("| | |")
    out.append("|---|---|")
    out.append(f"| Target | `{_md(meta.target)}` |")
    out.append(f"| IP | `{meta.ip}` |")
    out.append(f"| Profile | {meta.profile} |")
    out.append(f"| Started | {meta.started:%Y-%m-%d %H:%M:%S} |")
    out.append(f"| Duration | {str(duration).split('.')[0]} |")
    out.append(f"| Status | **{meta.status}** |")
    out.append(f"| Open ports | {', '.join(f'{s.port}/{s.protocol}' for s in services) or 'none found'} |")
    if host and host.os_matches:
        out.append(f"| OS guess | {_md(host.os_matches[0])} |")
    if meta.command:
        out.append(f"| Command | `{_md(meta.command)}` |")
    out.append(f"| hsearch | v{__version__} |")
    out.append("")

    high = [f for f in findings.sorted_items() if f.severity == "high"]
    if high:
        out.append("### Top findings")
        out.append("")
        for f in high[:15]:
            out.append(f"- **{_md(f.title)}**" + (f" (port {f.port})" if f.port else ""))
        out.append("")

    hosts_line = findings.hosts_line()
    if hosts_line:
        out.append("## /etc/hosts")
        out.append("")
        out.append("```bash")
        out.append(f"echo '{hosts_line}' | sudo tee -a /etc/hosts")
        out.append("```")
        out.append("")

    out.append("## Open ports & services")
    out.append("")
    if services:
        out += _services_table(services)
    else:
        out.append("_No open ports recorded._")
    out.append("")

    if findings.domains or findings.hostnames or findings.vhosts:
        out.append("## Hostnames, domains & vhosts")
        out.append("")
        if findings.domains:
            out.append(f"- **Domains:** {', '.join(f'`{d}`' for d in findings.domains)}")
        if findings.hostnames:
            out.append(f"- **Hostnames:** {', '.join(f'`{h}`' for h in findings.hostnames)}")
        if findings.vhosts:
            out.append(f"- **Discovered vhosts/subdomains:** {', '.join(f'`{v}`' for v in findings.vhosts)}")
        out.append("")

    if findings.technologies:
        out.append("## Web technologies")
        out.append("")
        for url, techs in sorted(findings.technologies.items()):
            out.append(f"- **{url}**: {', '.join(sorted(techs))}")
        out.append("")

    paths_present = {k: v for k, v in findings.web_paths.items() if v}
    if paths_present:
        out.append("## Web content discovered")
        out.append("")
        for base, paths in sorted(paths_present.items()):
            shown = [p for p in paths if p.status in INTERESTING_STATUS or p.status == 0]
            out.append(f"### {base} ({len(paths)} path(s))")
            out.append("")
            out.append("| Status | URL | Size | Redirect |")
            out.append("|---:|---|---:|---|")
            for p in sorted(shown, key=lambda p: (p.status or 999, p.url))[:150]:
                out.append(f"| {p.status or '-'} | {_md(p.url)} | {p.size if p.size is not None else '-'} | "
                           f"{_md(p.redirect) or ''} |")
            if len(shown) > 150:
                out.append(f"\n_{len(shown) - 150} more in the raw tool output under `web/`._")
            out.append("")

    items = findings.sorted_items()
    if items:
        out.append("## Service findings")
        out.append("")
        out.append("| Severity | Port | Module | Finding |")
        out.append("|---|---:|---|---|")
        for f in items:
            title = _md(f.title) + (f"<br>{_md(f.detail)[:300]}" if f.detail else "")
            out.append(f"| {f.severity.upper()} | {f.port or '-'} | {f.module} | {title} |")
        out.append("")

    out.append("## Exploit leads (searchsploit)")
    out.append("")
    if findings.exploits:
        out.append("| Port | Query | EDB-ID | Title | Path |")
        out.append("|---:|---|---|---|---|")
        for e in findings.exploits:
            out.append(f"| {e.port or '-'} | {_md(e.query)} | {e.edb_id} | {_md(e.title)} | `{_md(e.path)}` |")
        out.append("")
        out.append("_Leads are version-string matches only; verify applicability before use._")
    else:
        out.append("_No searchsploit matches (or searchsploit not installed)._")
    out.append("")

    out.append("## Suggested next steps")
    out.append("")
    steps = list(findings.next_steps) or _generic_steps(services)
    for s in steps:
        out.append(f"- [ ] {s}")
    out.append("")

    if findings.skipped:
        out.append("## Skipped checks")
        out.append("")
        for s in findings.skipped:
            out.append(f"- {s}")
        out.append("")
    if findings.errors:
        out.append("## Errors")
        out.append("")
        for e in findings.errors:
            out.append(f"- `{_md(e)}`")
        out.append("")

    out.append("## Raw output")
    out.append("")
    out.append(f"All raw tool output is saved under `{meta.workspace or '.'}` "
               "(`nmap/`, `web/`, `smb/`, `ftp/`, `dns/`, `ldap/`, `misc/`, `exploits/`).")
    out.append("")
    out.append("---")
    out.append("_Generated by hsearch. For authorized testing only (e.g. Hack The Box labs)._")
    return "\n".join(out) + "\n"


def _generic_steps(services: List[Service]) -> List[str]:
    """Fallback next steps when modules suggested nothing."""
    steps = ["Review `nmap/services.nmap` for script output the parser did not highlight"]
    if any(s.is_http for s in services):
        steps.append("Browse every web port manually with Burp running; check source and JS files")
    if any(s.name == "ssh" for s in services):
        steps.append("SSH is usually the foothold *after* finding creds - focus on other services first")
    return steps


def write_report(path: Path, content: str) -> Path:
    path.write_text(content, encoding="utf-8")
    return path
