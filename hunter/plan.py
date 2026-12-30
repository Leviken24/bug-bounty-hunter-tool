"""Suggest what to test, then wait for the hunter to approve each item.

The planner never runs anything. It looks at a discovered asset and its
inputs and proposes candidate checks, each with a plain-language reason.
Nothing moves to the probe stage until the hunter marks it approved, one
item at a time. This keeps a human in the loop for every action that
touches the target.
"""

from __future__ import annotations

import uuid
from dataclasses import dataclass, field
from urllib.parse import parse_qs, urlparse

# Catalogue of check types the tool knows how to run. Each is a standard,
# well-understood web check. Severity is a starting guess, confirmed later
# only by evidence from a probe.
CATALOGUE = {
    "reflected-input": "Does a parameter's value come back in the response unchanged? (reflection / possible XSS)",
    "error-signal": "Does a malformed value make the app return a server error or a database message? (possible injection point)",
    "open-redirect": "Does a redirect parameter send the browser to an attacker-chosen host?",
    "missing-auth": "Is an endpoint that looks private reachable without a session?",
    "security-headers": "Are response security headers (CSP, HSTS, X-Frame-Options) missing?",
    "idor-candidate": "Does the path or a parameter carry an object id that could be swapped for another user's?",
}


@dataclass
class Candidate:
    id: str
    url: str
    param: str | None
    check: str
    reason: str
    approved: bool = False
    skipped: bool = False

    def describe(self) -> str:
        where = f"parameter `{self.param}`" if self.param else "the endpoint"
        return f"[{self.check}] on {where} of {self.url}\n    why: {self.reason}"


@dataclass
class Plan:
    candidates: list[Candidate] = field(default_factory=list)

    def pending(self) -> list[Candidate]:
        return [c for c in self.candidates if not c.approved and not c.skipped]

    def approved(self) -> list[Candidate]:
        return [c for c in self.candidates if c.approved]

    def approve(self, cid: str) -> bool:
        for c in self.candidates:
            if c.id == cid:
                c.approved, c.skipped = True, False
                return True
        return False

    def skip(self, cid: str) -> bool:
        for c in self.candidates:
            if c.id == cid:
                c.skipped, c.approved = True, False
                return True
        return False


def suggest(asset_url: str, extra_params: list[str] | None = None) -> list[Candidate]:
    """Propose checks for one asset based on its URL shape and params."""
    out: list[Candidate] = []
    parsed = urlparse(asset_url)
    params = list(parse_qs(parsed.query).keys())
    for p in (extra_params or []):
        if p not in params:
            params.append(p)

    def add(check: str, param: str | None):
        out.append(Candidate(
            id=uuid.uuid4().hex[:8], url=asset_url, param=param,
            check=check, reason=CATALOGUE[check],
        ))

    # Endpoint-level checks, always proposed.
    add("security-headers", None)

    # Parameter-driven checks.
    for p in params:
        lp = p.lower()
        add("reflected-input", p)
        add("error-signal", p)
        if any(k in lp for k in ("url", "next", "redirect", "return", "dest")):
            add("open-redirect", p)
        if any(k in lp for k in ("id", "user", "account", "uid", "doc", "file")):
            add("idor-candidate", p)

    # Path-level signals.
    path = parsed.path.lower()
    if any(seg in path for seg in ("admin", "account", "settings", "dashboard", "api")):
        add("missing-auth", None)
    if any(seg.isdigit() for seg in path.split("/")):
        add("idor-candidate", None)

    return out


def build(asset_urls: list[str], params_by_url: dict[str, list[str]] | None = None) -> Plan:
    params_by_url = params_by_url or {}
    plan = Plan()
    for url in asset_urls:
        plan.candidates.extend(suggest(url, params_by_url.get(url)))
    return plan
