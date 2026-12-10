"""Command-line interface for hsearch."""

from __future__ import annotations

import argparse
import sys
from pathlib import Path
from typing import List, Optional

from hsearch import __version__
from hsearch.config import PROFILES, ScanConfig
from hsearch.core import deps
from hsearch.core.target import TargetError, validate_domain
from hsearch.reporting.console import UI, deps_table

EPILOG = """examples:
  hsearch 10.10.11.42                      standard scan (full TCP, -sC -sV, service modules)
  hsearch 10.10.11.42 -d box.htb           also fuzz vhosts / try AXFR for box.htb
  hsearch 10.10.11.42 --profile fast       quicker, smaller wordlists
  sudo hsearch 10.10.11.42 --profile full --udp
  hsearch http://box.htb:8080 --web-only   web checks only, no nmap
  hsearch 10.10.11.42 --skip-nmap --ports 80,445
  hsearch --check-deps                     show installed tools & wordlists

For authorized testing only (e.g. Hack The Box labs you are enrolled in).
"""


def parse_ports(value: str) -> List[int]:
    """Parse ``22,80,8000-8010`` into a sorted list of ports."""
    ports = set()
    for part in value.split(","):
        part = part.strip()
        if not part:
            continue
        if "-" in part:
            lo, hi = part.split("-", 1)
            a, b = int(lo), int(hi)
            if a > b:
                a, b = b, a
            ports.update(range(a, b + 1))
        else:
            ports.add(int(part))
    if not ports or any(not (0 < p < 65536) for p in ports):
        raise argparse.ArgumentTypeError(f"invalid port list: {value!r}")
    return sorted(ports)


def _domain(value: str) -> str:
    try:
        return validate_domain(value)
    except TargetError as exc:
        raise argparse.ArgumentTypeError(str(exc)) from exc


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="hsearch",
        description="Automated initial reconnaissance for Hack The Box machines.",
        epilog=EPILOG,
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    p.add_argument("target", nargs="?", help="IP address, hostname or URL")
    p.add_argument("-d", "--domain", type=_domain, help="domain for vhost/DNS enumeration (e.g. box.htb)")
    p.add_argument("--profile", choices=sorted(PROFILES), default="standard",
                   help="scan depth (default: standard)")
    mode = p.add_mutually_exclusive_group()
    mode.add_argument("--web-only", action="store_true", help="only run web modules (no nmap)")
    mode.add_argument("--skip-nmap", action="store_true",
                      help="skip nmap; enumerate the ports given with --ports (or the URL port)")
    p.add_argument("-p", "--ports", type=parse_ports, default=[],
                   help="ports to use instead of full discovery (e.g. 22,80,8000-8100)")
    p.add_argument("--udp", action="store_true", help="add a top-ports UDP scan (requires root)")
    p.add_argument("-w", "--wordlist", type=Path, help="directory fuzzing wordlist")
    p.add_argument("--vhost-wordlist", type=Path, help="vhost/subdomain fuzzing wordlist")
    p.add_argument("-o", "--output", type=Path, help="output directory (default: ./hsearch_<target>_<time>)")
    p.add_argument("-t", "--threads", type=int, default=4, help="parallel modules (default: 4)")
    p.add_argument("--timeout", type=int, help="per-command timeout in seconds (default: from profile)")
    p.add_argument("--check-deps", action="store_true", help="show detected tools and wordlists, then exit")
    p.add_argument("-v", "--verbose", action="store_true", help="verbose output")
    p.add_argument("-V", "--version", action="version", version=f"hsearch {__version__}")
    return p


def check_deps(ui: UI) -> int:
    """Print the dependency table; non-zero exit if a required tool is missing."""
    tools = deps.check_tools()
    ui.console.print(deps_table(tools, deps.check_wordlists()))
    missing = [t.spec.key for t in tools if not t.found]
    if missing:
        ui.console.print(
            "\n[dim]Install missing tools on Parrot/Kali: sudo apt install nmap ffuf feroxbuster gobuster "
            "whatweb wafw00f nikto smbclient enum4linux-ng netexec wpscan exploitdb nfs-common snmp "
            "ldap-utils dnsutils seclists[/]")
    return 1 if any(t.spec.required and not t.found for t in tools) else 0


def main(argv: Optional[List[str]] = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    ui = UI(verbose=args.verbose)

    if args.check_deps:
        return check_deps(ui)
    if not args.target:
        parser.print_usage(sys.stderr)
        ui.error("a target is required (or use --check-deps)")
        return 2
    if args.skip_nmap and not args.ports and "://" not in args.target:
        ui.error("--skip-nmap needs --ports or a URL target with a port")
        return 2
    if args.threads < 1:
        ui.error("--threads must be >= 1")
        return 2
    for wl in (args.wordlist, args.vhost_wordlist):
        if wl is not None and not wl.is_file():
            ui.error(f"wordlist not found: {wl}")
            return 2

    config = ScanConfig(
        target=args.target,
        profile=PROFILES[args.profile],
        output_dir=args.output,
        domain=args.domain,
        ports=args.ports,
        web_only=args.web_only,
        skip_nmap=args.skip_nmap,
        udp=args.udp,
        wordlist=args.wordlist,
        vhost_wordlist=args.vhost_wordlist,
        threads=args.threads,
        timeout=args.timeout,
        verbose=args.verbose,
    )
    from hsearch.core.engine import Engine  # imported lazily to keep --help fast

    return Engine(config, ui).run()


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
