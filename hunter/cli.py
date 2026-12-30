"""Command line for the hunter tool.

Stages:
  scope   — load a program file and show what is in/out of scope
  recon   — map the authorized surface (subfinder/httpx, scope-gated)
  plan    — suggest checks for the mapped assets
  hunt    — walk the plan, approve each check one at a time, run it, report

Nothing touches a target until scope passes and the hunter approves it.
"""

from __future__ import annotations

import argparse
import sys

from . import recon as recon_mod
from .plan import build as build_plan
from .probe import Prober
from .report import draft, save_evidence
from .scope import Scope, ScopeError


def _load_scope(path: str) -> Scope:
    try:
        return Scope.load(path)
    except ScopeError as exc:
        print(f"refused: {exc}", file=sys.stderr)
        sys.exit(2)


def cmd_scope(args):
    scope = _load_scope(args.scope)
    print(f"Program: {scope.program}")
    print("In scope:")
    for r in scope.in_scope:
        print(f"  + {r}")
    print("Out of scope:")
    for r in scope.out_of_scope:
        print(f"  - {r}")
    if args.check:
        d = scope.check(args.check)
        verdict = "ALLOWED" if d.allowed else "REFUSED"
        print(f"\n{args.check}: {verdict} — {d.reason}")


def cmd_recon(args):
    scope = _load_scope(args.scope)
    assets = recon_mod.run(scope)
    if not assets:
        print("No in-scope live assets found (or subfinder/httpx not installed).")
        return
    for a in assets:
        status = a.status if a.status is not None else "?"
        print(f"{status}  {a.url}  {a.title}  {','.join(a.tech)}")


def cmd_plan(args):
    plan = build_plan(args.urls)
    for c in plan.candidates:
        print(f"{c.id}  {c.describe()}")


def cmd_hunt(args):
    scope = _load_scope(args.scope)
    plan = build_plan(args.urls)
    prober = Prober(scope)
    all_evidence = []

    pending = plan.pending()
    print(f"{len(pending)} suggested checks. Approve each one (y to run, n to skip, q to stop).\n")
    for c in pending:
        # Hard gate: never even offer a check on an out-of-scope target.
        if not scope.check(c.url).allowed:
            print(f"skipping (out of scope): {c.url}")
            continue
        print(c.describe())
        if args.yes:
            ans = "y"
        else:
            ans = input("  run this check? [y/N/q] ").strip().lower()
        if ans == "q":
            break
        if ans != "y":
            plan.skip(c.id)
            print("  skipped\n")
            continue
        plan.approve(c.id)
        ev = prober.run(c)
        all_evidence.append(ev)
        mark = "FOUND" if ev.found else "nothing"
        print(f"  -> {mark}: {ev.detail}\n")

    if args.evidence:
        save_evidence(all_evidence, args.evidence)
    report = draft(scope, all_evidence)
    if args.out:
        with open(args.out, "w", encoding="utf-8") as fh:
            fh.write(report)
        print(f"\nReport draft written to {args.out}")
    else:
        print("\n" + report)


def main(argv=None):
    p = argparse.ArgumentParser(prog="hunter", description="Scope-first bug bounty assistant")
    sub = p.add_subparsers(dest="cmd", required=True)

    sp = sub.add_parser("scope", help="load and inspect a program scope file")
    sp.add_argument("scope")
    sp.add_argument("--check", help="test one target against the scope")
    sp.set_defaults(func=cmd_scope)

    sr = sub.add_parser("recon", help="map the authorized surface")
    sr.add_argument("scope")
    sr.set_defaults(func=cmd_recon)

    spl = sub.add_parser("plan", help="suggest checks for given URLs")
    spl.add_argument("urls", nargs="+")
    spl.set_defaults(func=cmd_plan)

    sh = sub.add_parser("hunt", help="approve and run checks, then draft a report")
    sh.add_argument("scope")
    sh.add_argument("urls", nargs="+")
    sh.add_argument("--out", help="write the report draft to this file")
    sh.add_argument("--evidence", help="write raw evidence JSON to this file")
    sh.add_argument("--yes", action="store_true", help="approve all (use only on your own test app)")
    sh.set_defaults(func=cmd_hunt)

    args = p.parse_args(argv)
    args.func(args)


if __name__ == "__main__":
    main()
