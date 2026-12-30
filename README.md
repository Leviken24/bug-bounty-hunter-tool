# bug-bounty-hunter

A scope-first assistant for **authorized** bug bounty hunting. Built from
scratch, no paid services, no API keys. It is designed so you can't
accidentally test something you're not allowed to, and so you never get
flagged for breaking a program's rules.

> Standalone project — no dependency on anything else.

## The rule it's built around

Nothing touches a target unless **both** are true:

1. The **scope gate** confirms the target is in the program's scope. It is
   fail-closed: anything not clearly in scope is refused, and an out-of-scope
   entry always beats an in-scope one.
2. **You** approve the specific check, one at a time.

Every request also obeys the program's rate limit and sends your required
identifying header — the two things that usually get a hunter banned are
enforced, not optional. A finding is only ever a *signal* plus the response
that shows it; the report tells you to confirm impact yourself before
submitting. Nothing is called a vulnerability on the tool's say-so.

## Quick start

```bash
python -m venv .venv && source .venv/bin/activate   # Windows: .venv\Scripts\activate
pip install -r requirements.txt
python -m pytest tests/ -q                           # 14 tests, all green
```

Try it against the included local practice target (binds to 127.0.0.1 only):

```bash
python practice/target_app.py            # terminal 1
python -m hunter.cli hunt practice/scope.yml \
    "http://127.0.0.1:5099/search?q=hi" \
    "http://127.0.0.1:5099/item?id=1" \
    "http://127.0.0.1:5099/account" --yes --out report.md
```

See **[GUIDE.md](GUIDE.md)** for using it on a real program (you paste the
program's rules into a small scope file).

## Layout

```
hunter/      the tool (scope gate, recon, planner, prober, report, CLI)
practice/    a local practice target with planted weaknesses, for testing
tests/       unit + end-to-end tests
```

## Checks in v0.1 (websites)

Reflected input (possible XSS), leaked backend/SQL errors, open redirects,
endpoints reachable with no session, missing security headers, and object-ids
worth a manual access-control test. All non-destructive read-and-compare.

## Roadmap

- **v1 (now):** websites.
- **Next:** open-source code review.
- **Later:** mobile apps.
