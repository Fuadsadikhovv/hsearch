"""Vhost baseline logic (pure functions, unit tested).

On HTB, unknown ``Host:`` headers usually return the same default page or a
redirect to the main domain. We probe a couple of random subdomains first and
derive a filter so the fuzzer only reports real virtual hosts.
"""

from __future__ import annotations

import secrets
from dataclasses import dataclass, field
from typing import List, Optional, Sequence


@dataclass(frozen=True)
class ResponseSig:
    """The parts of a response that wildcard filters look at."""

    status: int
    size: int
    words: int
    lines: int


@dataclass
class FilterSpec:
    """How to filter wildcard/default responses.

    ``mode`` is one of ``size``, ``words``, ``lines``, ``auto`` (let the
    fuzzer calibrate) or ``none`` (baseline probes failed; nothing to filter).
    """

    mode: str
    values: List[int] = field(default_factory=list)
    status: Optional[int] = None

    def ffuf_args(self) -> List[str]:
        if self.mode == "size":
            return ["-fs", ",".join(map(str, self.values))]
        if self.mode == "words":
            return ["-fw", ",".join(map(str, self.values))]
        if self.mode == "lines":
            return ["-fl", ",".join(map(str, self.values))]
        if self.mode == "auto":
            return ["-ac"]
        return []

    def describe(self) -> str:
        if self.mode in ("size", "words", "lines"):
            return f"filter {self.mode}={','.join(map(str, self.values))} (baseline status {self.status})"
        return {"auto": "fuzzer auto-calibration", "none": "no baseline (probes failed)"}[self.mode]


def random_label(length: int = 12) -> str:
    """A random DNS label that should not exist on the target."""
    return "hs" + secrets.token_hex(length // 2)


def compute_baseline(sigs: Sequence[ResponseSig]) -> FilterSpec:
    """Derive a wildcard filter from responses to non-existent vhosts.

    Preference order: identical size, identical word count, identical line count.
    If responses vary in all three (e.g. the hostname is reflected in the body
    *and* changes word count), fall back to fuzzer auto-calibration.
    """
    valid = [s for s in sigs if s.status > 0]
    if not valid:
        return FilterSpec("none")
    status = valid[0].status
    for mode, attr in (("size", "size"), ("words", "words"), ("lines", "lines")):
        vals = {getattr(s, attr) for s in valid}
        if len(vals) == 1:
            return FilterSpec(mode, [vals.pop()], status)
    return FilterSpec("auto", [], status)


def matches_baseline(sig: ResponseSig, spec: FilterSpec) -> bool:
    """True if ``sig`` looks like a wildcard/default response under ``spec``."""
    if spec.mode == "size":
        return sig.size in spec.values
    if spec.mode == "words":
        return sig.words in spec.values
    if spec.mode == "lines":
        return sig.lines in spec.values
    return False
