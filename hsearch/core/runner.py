"""Safe subprocess execution with timeouts and clean termination.

Every command is passed as an argument list; ``shell=True`` is never used.
Child processes run in their own session so the whole process group can be
killed on timeout or Ctrl+C.
"""

from __future__ import annotations

import logging
import os
import signal
import subprocess
import threading
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Dict, List, Optional, Sequence

log = logging.getLogger("hsearch")


@dataclass
class CommandResult:
    """Outcome of one external command."""

    cmd: List[str]
    returncode: Optional[int]
    stdout: str
    stderr: str
    duration: float
    timed_out: bool = False
    interrupted: bool = False
    not_found: bool = False

    @property
    def ok(self) -> bool:
        """True when the command ran to completion with exit code 0."""
        return self.returncode == 0 and not (self.timed_out or self.interrupted or self.not_found)

    @property
    def cmdline(self) -> str:
        """Human-readable command line (for logs and reports only)."""
        return " ".join(_quote(c) for c in self.cmd)


def _quote(arg: str) -> str:
    if not arg or any(ch in arg for ch in " '\"$`\\|&;<>()*?"):
        return "'" + arg.replace("'", "'\\''") + "'"
    return arg


class CommandRunner:
    """Runs external commands, tracking live processes for clean shutdown."""

    def __init__(self, default_timeout: int = 900) -> None:
        self.default_timeout = default_timeout
        self._procs: Dict[int, subprocess.Popen] = {}
        self._lock = threading.Lock()
        self.stop_event = threading.Event()
        self.history: List[CommandResult] = []

    def run(
        self,
        cmd: Sequence[str],
        timeout: Optional[int] = None,
        output_file: Optional[Path] = None,
        stdin_data: Optional[str] = None,
        env: Optional[Dict[str, str]] = None,
    ) -> CommandResult:
        """Run ``cmd`` and return its result; never raises for tool failures.

        Args:
            cmd: Program and arguments as a list (no shell interpretation).
            timeout: Seconds before the process group is killed.
            output_file: If given, stdout (and stderr, if any) is saved here.
            stdin_data: Optional text piped to stdin.
            env: Extra environment variables.
        """
        argv = [str(c) for c in cmd]
        timeout = timeout or self.default_timeout
        start = time.monotonic()

        if self.stop_event.is_set():
            return CommandResult(argv, None, "", "skipped: run interrupted", 0.0, interrupted=True)

        full_env = os.environ.copy()
        if env:
            full_env.update(env)

        log.debug("exec: %s", " ".join(_quote(a) for a in argv))
        try:
            proc = subprocess.Popen(
                argv,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                stdin=subprocess.PIPE if stdin_data is not None else subprocess.DEVNULL,
                text=True,
                errors="replace",
                start_new_session=True,
                env=full_env,
            )
        except FileNotFoundError:
            res = CommandResult(argv, None, "", f"{argv[0]}: not found", 0.0, not_found=True)
            self._record(res, output_file)
            return res
        except PermissionError as exc:
            res = CommandResult(argv, None, "", f"{argv[0]}: {exc}", 0.0, not_found=True)
            self._record(res, output_file)
            return res

        with self._lock:
            self._procs[proc.pid] = proc

        timed_out = False
        try:
            stdout, stderr = proc.communicate(input=stdin_data, timeout=timeout)
        except subprocess.TimeoutExpired:
            timed_out = True
            self._kill(proc)
            stdout, stderr = proc.communicate()
            stderr = (stderr or "") + f"\n[hsearch] command timed out after {timeout}s"
        finally:
            with self._lock:
                self._procs.pop(proc.pid, None)

        res = CommandResult(
            cmd=argv,
            returncode=proc.returncode,
            stdout=stdout or "",
            stderr=stderr or "",
            duration=time.monotonic() - start,
            timed_out=timed_out,
            interrupted=self.stop_event.is_set(),
        )
        self._record(res, output_file)
        return res

    def _record(self, res: CommandResult, output_file: Optional[Path]) -> None:
        with self._lock:
            self.history.append(res)
        if output_file is None:
            return
        try:
            output_file.parent.mkdir(parents=True, exist_ok=True)
            with output_file.open("w", encoding="utf-8") as fh:
                fh.write(f"# command: {res.cmdline}\n")
                fh.write(f"# exit: {res.returncode}  duration: {res.duration:.1f}s"
                         f"{'  TIMEOUT' if res.timed_out else ''}"
                         f"{'  INTERRUPTED' if res.interrupted else ''}\n\n")
                fh.write(res.stdout)
                if res.stderr.strip():
                    fh.write("\n\n# ---- stderr ----\n")
                    fh.write(res.stderr)
        except OSError as exc:  # pragma: no cover - disk issues
            log.warning("could not write %s: %s", output_file, exc)

    @staticmethod
    def _kill(proc: subprocess.Popen) -> None:
        """Terminate a process group: SIGTERM, then SIGKILL after a grace period."""
        try:
            pgid = os.getpgid(proc.pid)
        except ProcessLookupError:
            return
        for sig, wait in ((signal.SIGTERM, 3.0), (signal.SIGKILL, 2.0)):
            try:
                os.killpg(pgid, sig)
            except ProcessLookupError:
                return
            try:
                proc.wait(timeout=wait)
                return
            except subprocess.TimeoutExpired:
                continue

    def terminate_all(self) -> int:
        """Stop accepting new commands and kill every running child group."""
        self.stop_event.set()
        with self._lock:
            procs = list(self._procs.values())
        for proc in procs:
            self._kill(proc)
        return len(procs)
