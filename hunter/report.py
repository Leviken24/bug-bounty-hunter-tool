"""Turn proven evidence into a report draft the hunter checks before sending.

Borrowing the fp-check idea: a finding is a *candidate* until the evidence
confirms it. This module separates confirmed findings (the response is the
proof) from leads that still need the hunter's manual confirmation, and
never claims something is exploitable on its own say-so.
"""

from __future__ import annotations

import json
from dataclasses import asdict
from datetime import date

from .probe import Evidence
from .scope import Scope

SEVERITY_ORDER = {"needs-review": 0, "low": 1, "info": 2}


def summarize(evidence: list[Evidence]) -> dict:
    hits = [e for e in evidence if e.found]
    leads = [e for e in hits if e.severity_guess == "needs-review"]
    hardening = [e for e in hits if e.severity_guess in ("low",)]
    return {
        "checks_run": len(evidence),
        "signals": len(hits),
        "leads_to_confirm": len(leads),
        "hardening_notes": len(hardening),
    }


def draft(scope: Scope, evidence: list[Evidence]) -> str:
    hits = sorted((e for e in evidence if e.found),
                  key=lambda e: SEVERITY_ORDER.get(e.severity_guess, 9))
    s = summarize(evidence)
    lines: list[str] = []
    lines.append(f"# Findings draft — {scope.program}")
    lines.append(f"_Date: {date.today().isoformat()}  ·  authorized testing within program scope_\n")
    if scope.rate_limit_rpm or scope.required_header:
        lines.append("**Program rules honored during testing:**")
        if scope.rate_limit_rpm:
            lines.append(f"- Rate limited to {scope.rate_limit_rpm} requests/min")
        if scope.required_header:
            lines.append(f"- Sent required identifying header: {scope.required_header}")
        lines.append("")
    lines.append("## Summary")
    lines.append(f"- Checks run: {s['checks_run']}")
    lines.append(f"- Signals seen: {s['signals']}")
    lines.append(f"- Leads to confirm manually: {s['leads_to_confirm']}")
    lines.append(f"- Hardening notes: {s['hardening_notes']}\n")

    if not hits:
        lines.append("No signals. Nothing to report yet.\n")
        return "\n".join(lines)

    lines.append("## Leads and notes")
    lines.append("_Each item below is a signal, not a confirmed vulnerability. "
                 "Confirm the impact yourself before submitting._\n")
    for i, e in enumerate(hits, 1):
        where = f"parameter `{e.param}`" if e.param else "endpoint"
        lines.append(f"### {i}. {e.check} — {where}")
        lines.append(f"- URL: `{e.url}`")
        lines.append(f"- What was seen: {e.detail}")
        if e.request_note:
            lines.append(f"- Request: {e.request_note}")
        if e.response_excerpt:
            excerpt = e.response_excerpt.replace("`", "'")[:300]
            lines.append(f"- Response excerpt:\n\n  ```\n  {excerpt}\n  ```")
        lines.append(f"- Next step: confirm impact and write up with a clear reproduction.\n")
    return "\n".join(lines)


def save_evidence(evidence: list[Evidence], path: str) -> None:
    with open(path, "w", encoding="utf-8") as fh:
        json.dump([asdict(e) for e in evidence], fh, indent=2)
