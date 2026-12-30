"""Scope gate for authorized security testing.

This is the safety core of the tool. Every target must pass through here
before any recon or check is allowed to touch it. The rule is fail-closed:
a target is permitted only when it matches an explicit in-scope entry AND
matches no out-of-scope entry. Anything ambiguous is refused.

Scope is loaded from a program file the hunter pastes in from the bug
bounty program's own policy page. The file is data, never instructions.
"""

from __future__ import annotations

import ipaddress
import re
from dataclasses import dataclass, field
from pathlib import Path
from urllib.parse import urlparse

import yaml


class ScopeError(Exception):
    """Raised when a scope file cannot be understood. Refuse, do not guess."""


@dataclass
class Decision:
    allowed: bool
    target: str
    reason: str
    matched_in: str | None = None
    matched_out: str | None = None


@dataclass
class Scope:
    program: str
    in_scope: list[str] = field(default_factory=list)
    out_of_scope: list[str] = field(default_factory=list)
    notes: str = ""
    # Program rules the hunter must respect; carried into the report so they
    # are never forgotten. These are the program's words, honored, not bypassed.
    rate_limit_rpm: int | None = None
    required_header: dict | None = None

    @classmethod
    def load(cls, path: str | Path) -> "Scope":
        raw = Path(path).read_text(encoding="utf-8")
        try:
            data = yaml.safe_load(raw)
        except yaml.YAMLError as exc:
            raise ScopeError(f"scope file is not valid YAML: {exc}") from exc
        if not isinstance(data, dict):
            raise ScopeError("scope file must be a mapping")
        program = str(data.get("program", "")).strip()
        if not program:
            raise ScopeError("scope file must name the program")
        in_scope = [str(x).strip() for x in (data.get("in_scope") or []) if str(x).strip()]
        if not in_scope:
            # Fail closed: an empty in-scope list means nothing is permitted.
            raise ScopeError("scope file has no in_scope entries; nothing is permitted")
        out_of_scope = [str(x).strip() for x in (data.get("out_of_scope") or []) if str(x).strip()]
        return cls(
            program=program,
            in_scope=in_scope,
            out_of_scope=out_of_scope,
            notes=str(data.get("notes", "")),
            rate_limit_rpm=data.get("rate_limit_rpm"),
            required_header=data.get("required_header"),
        )

    def check(self, target: str) -> Decision:
        """Decide whether a single target may be touched. Fail-closed."""
        target = target.strip()
        if not target:
            return Decision(False, target, "empty target")

        host = _host_of(target)
        if host is None:
            return Decision(False, target, "could not parse a host from the target; refused")

        # Out-of-scope wins over in-scope, always.
        for pat in self.out_of_scope:
            if _matches(pat, host, target):
                return Decision(False, target, f"matches out_of_scope rule '{pat}'", matched_out=pat)

        for pat in self.in_scope:
            if _matches(pat, host, target):
                return Decision(True, target, f"matches in_scope rule '{pat}'", matched_in=pat)

        return Decision(False, target, "matches no in_scope rule; refused (fail-closed)")

    def filter(self, targets: list[str]) -> tuple[list[Decision], list[Decision]]:
        allowed, refused = [], []
        for t in targets:
            d = self.check(t)
            (allowed if d.allowed else refused).append(d)
        return allowed, refused


def _host_of(target: str) -> str | None:
    t = target if "://" in target else f"//{target}"
    parsed = urlparse(t, scheme="")
    host = parsed.hostname
    if host:
        return host.lower()
    # Bare host without scheme/path
    bare = target.split("/")[0].split(":")[0].strip().lower()
    return bare or None


def _matches(pattern: str, host: str, full_target: str) -> bool:
    pat = pattern.strip().lower()

    # CIDR / IP range
    if "/" in pat and _looks_like_cidr(pat):
        try:
            net = ipaddress.ip_network(pat, strict=False)
            return ipaddress.ip_address(host) in net
        except ValueError:
            return False

    # Wildcard subdomain: *.example.com matches a.example.com and example.com
    if pat.startswith("*."):
        base = pat[2:]
        return host == base or host.endswith("." + base)

    # Exact host
    if pat == host:
        return True

    # Explicit regex, written as /.../ by the hunter
    if pat.startswith("/") and pat.endswith("/") and len(pat) > 2:
        try:
            return re.search(pat[1:-1], full_target.lower()) is not None
        except re.error:
            return False

    return False


def _looks_like_cidr(pat: str) -> bool:
    head = pat.split("/")[0]
    try:
        ipaddress.ip_address(head)
        return True
    except ValueError:
        return False
