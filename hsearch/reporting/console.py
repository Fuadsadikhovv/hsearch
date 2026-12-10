"""Rich terminal output."""

from __future__ import annotations

from typing import Dict, List, Optional

from rich.console import Console
from rich.markup import escape
from rich.panel import Panel
from rich.table import Table

from hsearch.core.deps import DepStatus
from hsearch.core.findings import Findings
from hsearch.core.nmap_parser import Service

SEV_STYLE = {"high": "bold red", "medium": "yellow", "low": "cyan", "info": "dim"}


class UI:
    """Thread-safe console wrapper used by every module."""

    def __init__(self, verbose: bool = False, console: Optional[Console] = None) -> None:
        self.console = console or Console(highlight=False)
        self.verbose = verbose

    def banner(self, text: str) -> None:
        self.console.print(Panel.fit(text, border_style="cyan"))

    def phase(self, text: str) -> None:
        self.console.rule(f"[bold cyan]{escape(text)}")

    def info(self, text: str) -> None:
        self.console.print(f"[cyan][*][/] {escape(text)}")

    def good(self, text: str) -> None:
        self.console.print(f"[green][+][/] {escape(text)}")

    def warn(self, text: str) -> None:
        self.console.print(f"[yellow][!][/] {escape(text)}")

    def error(self, text: str) -> None:
        self.console.print(f"[bold red][x][/] {escape(text)}")

    def high(self, text: str) -> None:
        self.console.print(f"[bold red][!!][/] [bold]{escape(text)}[/]")

    def debug(self, text: str) -> None:
        if self.verbose:
            self.console.print(f"[dim]\\[.] {escape(text)}[/]")

    def status(self, text: str):
        return self.console.status(escape(text), spinner="dots")


def deps_table(tools: List[DepStatus], wordlists: Dict[str, object]) -> Table:
    """Build the ``--check-deps`` table."""
    table = Table(title="hsearch dependency check", show_lines=False)
    table.add_column("Capability")
    table.add_column("Candidates", style="dim")
    table.add_column("Status")
    table.add_column("Used for")
    for st in tools:
        if st.found:
            status = f"[green]✔ {st.found}[/]"
        else:
            status = "[bold red]✘ missing (required)[/]" if st.spec.required else "[yellow]✘ missing[/]"
        table.add_row(st.spec.key, ", ".join(st.spec.binaries), status, st.spec.purpose)
    table.add_section()
    for kind, path in wordlists.items():
        table.add_row(f"wordlist:{kind}", "", f"[green]✔[/] {path}" if path else "[yellow]✘ not found[/]",
                      "Directory fuzzing" if kind.startswith("dir") else "Vhost/subdomain fuzzing")
    return table


def ports_table(services: List[Service]) -> Table:
    table = Table(title="Open ports")
    table.add_column("Port", justify="right")
    table.add_column("Service")
    table.add_column("Version")
    for s in sorted(services, key=lambda s: (s.protocol, s.port)):
        table.add_row(f"{s.port}/{s.protocol}", s.display_name or "?", s.banner)
    return table


def summary_panel(findings: Findings, report_path: str, status: str) -> None:
    """Print the end-of-run summary."""
    console = Console(highlight=False)
    if findings.hosts_line():
        console.print(Panel(f"[bold]echo '{escape(findings.hosts_line() or '')}' | sudo tee -a /etc/hosts[/]",
                            title="Add to /etc/hosts", border_style="red"))
    items = findings.sorted_items()
    notable = [f for f in items if f.severity in ("high", "medium")]
    if notable:
        t = Table(title="Key findings")
        t.add_column("Sev")
        t.add_column("Port", justify="right")
        t.add_column("Module")
        t.add_column("Finding")
        for f in notable[:30]:
            t.add_row(f"[{SEV_STYLE[f.severity]}]{f.severity.upper()}[/]", str(f.port or "-"),
                      escape(f.module), escape(f.title))
        console.print(t)
    if findings.exploits:
        console.print(f"[yellow]searchsploit leads:[/] {len(findings.exploits)} (see report)")
    if findings.next_steps:
        console.print("[bold]Suggested next steps:[/]")
        for step in findings.next_steps[:12]:
            console.print(f"  • {escape(step)}")
    style = "green" if status == "COMPLETED" else "yellow"
    console.print(f"\n[{style}]Scan {status}.[/] Report: [bold]{report_path}[/]")
