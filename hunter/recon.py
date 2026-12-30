"""Recon of the authorized surface only.

Every asset discovered here is re-checked against the scope gate before it
is returned, so recon can never widen the set of targets beyond what the
program authorizes. Enumeration uses the free ProjectDiscovery tools
subfinder and httpx when they are installed; if they are not, recon falls
back to the seeds already listed in scope, so the tool still runs.
"""

from __future__ import annotations

import json
import shutil
import subprocess
from dataclasses import dataclass, field

from .scope import Scope


@dataclass
class Asset:
    url: str
    host: str
    status: int | None = None
    title: str = ""
    tech: list[str] = field(default_factory=list)
    source: str = ""


def have(tool: str) -> bool:
    return shutil.which(tool) is not None


def enumerate_subdomains(root: str, timeout: int = 120) -> list[str]:
    """Passive subdomain enumeration via subfinder. Passive only (-silent, no
    brute force), so it reads public sources rather than probing the target."""
    if not have("subfinder"):
        return []
    try:
        out = subprocess.run(
            ["subfinder", "-silent", "-d", root],
            capture_output=True, text=True, timeout=timeout, check=False,
        )
    except (subprocess.TimeoutExpired, OSError):
        return []
    return sorted({line.strip() for line in out.stdout.splitlines() if line.strip()})


def probe_live(hosts: list[str], scope: Scope, rate_rpm: int | None = None,
               timeout: int = 120) -> list[Asset]:
    """Check which hosts answer, with httpx. Only scope-allowed hosts are
    passed in, and httpx is rate-limited to the program's limit when set."""
    allowed = [h for h in hosts if scope.check(h).allowed]
    if not allowed or not have("httpx"):
        # Fallback: report the allowed hosts without live detail.
        return [Asset(url=_as_url(h), host=h, source="scope-seed") for h in allowed]

    cmd = ["httpx", "-silent", "-json", "-title", "-status-code", "-tech-detect"]
    if rate_rpm:
        cmd += ["-rate-limit", str(max(1, rate_rpm // 60))]  # requests/sec
    try:
        proc = subprocess.run(
            cmd, input="\n".join(allowed),
            capture_output=True, text=True, timeout=timeout, check=False,
        )
    except (subprocess.TimeoutExpired, OSError):
        return [Asset(url=_as_url(h), host=h, source="scope-seed") for h in allowed]

    assets: list[Asset] = []
    for line in proc.stdout.splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            rec = json.loads(line)
        except json.JSONDecodeError:
            continue
        url = rec.get("url") or _as_url(rec.get("host", ""))
        host = rec.get("host") or rec.get("input") or ""
        # Re-gate every discovered URL. Never trust tool output to be in scope.
        if not scope.check(url).allowed:
            continue
        assets.append(Asset(
            url=url, host=host,
            status=rec.get("status_code"),
            title=rec.get("title", "") or "",
            tech=rec.get("tech", []) or [],
            source="httpx",
        ))
    return assets


def _as_url(host: str) -> str:
    if not host:
        return ""
    return host if "://" in host else f"https://{host}"


def run(scope: Scope, roots: list[str] | None = None) -> list[Asset]:
    """Full recon pass constrained to scope."""
    roots = roots or [r.lstrip("*.") for r in scope.in_scope if "/" not in r and not r.startswith("/")]
    discovered: set[str] = set()
    for root in roots:
        for sub in enumerate_subdomains(root):
            if scope.check(sub).allowed:
                discovered.add(sub)
        if scope.check(root).allowed:
            discovered.add(root)
    return probe_live(sorted(discovered), scope, rate_rpm=scope.rate_limit_rpm)
