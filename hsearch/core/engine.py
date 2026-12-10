"""Orchestration: scanning -> service dispatch -> reporting."""

from __future__ import annotations

import shlex
import signal
import sys
import threading
from concurrent.futures import FIRST_COMPLETED, Future, ThreadPoolExecutor, wait
from datetime import datetime
from typing import Dict, List, Optional, Tuple

from hsearch.config import ScanConfig
from hsearch.core import deps
from hsearch.core.findings import Findings
from hsearch.core.http import port_open
from hsearch.core.nmap_parser import Host, Service, base_domain, harvest_names
from hsearch.core.runner import CommandRunner
from hsearch.core.target import Target, TargetError, parse_target
from hsearch.core.workspace import Workspace
from hsearch.modules import all_modules, web_modules
from hsearch.modules.base import BaseModule, ModuleContext
from hsearch.modules import nmap_scan
from hsearch.reporting.console import UI, ports_table, summary_panel
from hsearch.reporting.markdown import ReportMeta, render_report, write_report

Job = Tuple[int, BaseModule, List[Service]]


def plan_jobs(modules: List[BaseModule], services: List[Service]) -> List[Job]:
    """Map discovered services to module jobs, ordered by stage.

    Per-service modules (e.g. web) get one job per matching port so ports are
    enumerated in parallel; other modules get one job with all their services.
    """
    jobs: List[Job] = []
    for mod in modules:
        matched = mod.select(services)
        if not matched:
            continue
        if mod.per_service:
            jobs += [(mod.stage, mod, [s]) for s in matched]
        else:
            jobs.append((mod.stage, mod, matched))
    return sorted(jobs, key=lambda j: j[0])


class Engine:
    """Runs one complete hsearch scan."""

    def __init__(self, config: ScanConfig, ui: Optional[UI] = None) -> None:
        self.config = config
        self.ui = ui or UI(verbose=config.verbose)
        self.runner = CommandRunner(default_timeout=config.tool_timeout)
        self.findings = Findings()
        self.interrupted = False
        self.host: Optional[Host] = None
        self.udp_services: List[Service] = []
        self.modules_run: List[str] = []

    # -- signals ----------------------------------------------------------
    def _on_sigint(self, signum, frame) -> None:  # noqa: ARG002
        if self.interrupted:
            raise KeyboardInterrupt
        self.interrupted = True
        self.ui.console.print("\n[bold yellow][!] Ctrl+C received - stopping tools and writing partial "
                              "report (press again to force quit)[/]")
        killed = self.runner.terminate_all()
        if killed:
            self.ui.warn(f"terminated {killed} running process(es)")

    # -- main -------------------------------------------------------------
    def run(self) -> int:
        cfg = self.config
        try:
            target = parse_target(cfg.target)
        except TargetError as exc:
            self.ui.error(str(exc))
            return 2
        if not target.ip:
            self.ui.error(f"could not resolve {target.host}; add it to /etc/hosts or pass the IP instead")
            return 2
        if not (cfg.web_only or cfg.skip_nmap) and not deps.resolve_tool("nmap"):
            self.ui.error("nmap is required for port scanning (sudo apt install nmap), "
                          "or use --web-only / --skip-nmap --ports ...")
            return 2

        ws = Workspace.create(target.slug, cfg.output_dir)
        ip = target.ip
        self.findings.target_ip = ip
        if cfg.domain:
            self.findings.add_domain(cfg.domain)
        if target.domain:
            self.findings.add_hostname(target.domain)
            self.findings.add_domain(base_domain(target.domain))

        ctx = ModuleContext(config=cfg, target=target, ip=ip, workspace=ws, runner=self.runner,
                            findings=self.findings, ui=self.ui)
        meta = ReportMeta(target=target.raw, ip=ip, profile=cfg.profile.name, started=datetime.now(),
                          command="hsearch " + " ".join(shlex.quote(a) for a in sys.argv[1:]),
                          workspace=str(ws.root))
        self.ui.banner(f"[bold]hsearch[/] → {target.host} ({ip})   profile: {cfg.profile.name}   "
                       f"threads: {cfg.threads}\noutput: {ws.root}")

        old_handler = None
        if threading.current_thread() is threading.main_thread():
            old_handler = signal.signal(signal.SIGINT, self._on_sigint)
        status = "COMPLETED"
        try:
            self._scan(ctx, target)
            if not self.interrupted:
                self._harvest()
                self._dispatch(ctx)
        except KeyboardInterrupt:
            self.interrupted = True
            self.runner.terminate_all()
        except Exception as exc:  # never lose the report because of a bug
            status = "FAILED"
            self.findings.error(f"engine: {exc!r}")
            self.ui.error(f"unexpected error: {exc!r}")
        finally:
            if old_handler is not None:
                signal.signal(signal.SIGINT, old_handler)
            if self.interrupted:
                status = "INTERRUPTED"
            meta.finished = datetime.now()
            meta.status = status
            meta.modules_run = self.modules_run
            ctx.host = self.host
            report = render_report(meta, self.host, self.findings, self.udp_services)
            write_report(ws.report_path, report)
            summary_panel(self.findings, str(ws.report_path), status)
        return {"COMPLETED": 0, "INTERRUPTED": 130}.get(status, 1)

    # -- phases -----------------------------------------------------------
    def _scan(self, ctx: ModuleContext, target: Target) -> None:
        cfg = self.config
        if cfg.web_only:
            self.ui.phase("Web-only mode (skipping nmap)")
            self.host = self._web_only_host(target)
        elif cfg.skip_nmap:
            ports = cfg.ports or ([target.port] if target.port else [])
            self.ui.phase("Skipping nmap: using supplied ports")
            self.host = nmap_scan.synthetic_host(ctx.ip, ports)
            if target.port and target.scheme:
                for s in self.host.services:
                    if s.port == target.port:
                        s.name = target.scheme
                        s.tunnel = "ssl" if target.scheme == "https" else ""
        else:
            self.ui.phase("Port scanning")
            ports = cfg.ports or nmap_scan.full_tcp_scan(ctx)
            if self.interrupted:
                return
            self.host = nmap_scan.service_scan(ctx, ports) if ports else Host(address=ctx.ip)
            if cfg.udp and not self.interrupted:
                self.udp_services = nmap_scan.udp_scan(ctx)
        ctx.host = self.host
        if self.udp_services and self.host is not None:
            self.host.services += self.udp_services
            self.udp_services = []
        if self.host and self.host.open_services:
            self.ui.console.print(ports_table(self.host.open_services))

    def _web_only_host(self, target: Target) -> Host:
        if target.port:
            candidates = [(target.port, target.scheme or ("https" if target.port in (443, 8443) else "http"))]
        else:
            candidates = [(80, "http"), (443, "https")]
        services = []
        for port, scheme in candidates:
            if target.port or port_open(target.scan_address, port):
                svc = Service(port=port, name=scheme, tunnel="ssl" if scheme == "https" else "")
                services.append(svc)
        if not services:
            self.ui.warn("no web port reachable on 80/443; pass a URL with a port, e.g. http://10.10.10.10:8080")
        return Host(address=target.scan_address, services=services)

    def _harvest(self) -> None:
        if not self.host:
            return
        names = harvest_names([self.host])
        for d in names["domains"]:
            if self.findings.add_domain(d):
                self.ui.good(f"domain discovered from nmap output: {d}")
        for h in names["hostnames"]:
            self.findings.add_hostname(h)
        line = self.findings.hosts_line()
        if line:
            self.ui.high(f"Add to /etc/hosts:  {line}")

    def _dispatch(self, ctx: ModuleContext) -> None:
        if not self.host or not self.host.open_services:
            self.ui.warn("no open services to enumerate")
            return
        modules = web_modules() if self.config.web_only else all_modules()
        jobs = plan_jobs(modules, self.host.open_services)
        for stage in sorted({j[0] for j in jobs}):
            if self.interrupted:
                break
            stage_jobs = [j for j in jobs if j[0] == stage]
            self.ui.phase(f"Enumeration stage {stage}: " + ", ".join(sorted({j[1].name for j in stage_jobs})))
            self._run_jobs(ctx, stage_jobs)

    def _run_jobs(self, ctx: ModuleContext, jobs: List[Job]) -> None:
        pool = ThreadPoolExecutor(max_workers=max(1, self.config.threads), thread_name_prefix="hsearch")
        futures: Dict[Future, str] = {}
        for _, mod, services in jobs:
            label = f"{mod.name}:{','.join(str(s.port) for s in services)}"
            futures[pool.submit(self._safe_run, mod, ctx, services, label)] = label
        pending = set(futures)
        try:
            while pending and not self.interrupted:
                done, pending = wait(pending, timeout=0.5, return_when=FIRST_COMPLETED)
        finally:
            # Running modules notice ctx.stopped quickly; wait so the report sees
            # their results. A second Ctrl+C raises KeyboardInterrupt here.
            pool.shutdown(wait=True, cancel_futures=True)

    def _safe_run(self, mod: BaseModule, ctx: ModuleContext, services: List[Service], label: str) -> None:
        if ctx.stopped:
            return
        self.modules_run.append(label)
        self.ui.debug(f"start {label}")
        try:
            mod.run(ctx, services)
        except Exception as exc:  # isolate module failures
            self.findings.error(f"{label}: {exc!r}")
            self.ui.error(f"module {label} failed: {exc!r}")
        else:
            self.ui.debug(f"done {label}")
