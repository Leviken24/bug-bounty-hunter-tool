# hunter — a scope-first bug bounty assistant (v0.1)

Your own tool, built from scratch. No paid services, no keys. It is designed
so you can never, by accident, test something you're not allowed to, and so
you never get flagged for breaking a program's rules.

## The one rule it is built around

Nothing touches a target unless **both** are true:
1. The **scope gate** says the target is in the program's scope (fail-closed:
   anything not clearly in scope is refused).
2. **You** approve the specific check, one at a time.

On top of that, every request obeys the program's rate limit and sends the
program's required identifying header. A "finding" is only ever a *signal* —
the response that proves it — and the report tells you to confirm impact
yourself before submitting. Nothing is called a vulnerability on the tool's
say-so.

## Install

```
cd "bug-bounty-tool"
python -m venv .venv && .venv\Scripts\activate      # Windows
pip install -r requirements.txt
```

Optional, for the recon stage (free, well-known ProjectDiscovery tools):
- subfinder: https://github.com/projectdiscovery/subfinder
- httpx:     https://github.com/projectdiscovery/httpx

If they aren't installed, recon simply falls back to the hosts in your scope
file and the rest of the tool still works.

## The scope file

Paste the program's rules into a small YAML file. This is the only thing that
authorizes testing, so fill it from the program's own policy page:

```yaml
program: "Acme Bug Bounty"
in_scope:
  - "*.acme.com"          # wildcard subdomain
  - "api.acme.com"        # exact host
  - "203.0.113.0/24"      # an IP range, if the program lists one
out_of_scope:
  - "blog.acme.com"       # out-of-scope always wins over in-scope
  - "*.corp.acme.com"
rate_limit_rpm: 60        # the tool will not exceed this
required_header:          # the tool sends this on every request
  X-Bug-Bounty: "your-handle"
```

## Use it

```
# See exactly what is in and out of scope, and test one target:
python -m hunter.cli scope scope.yml --check https://api.acme.com/v1/users

# Map the authorized surface (uses subfinder/httpx when present):
python -m hunter.cli recon scope.yml

# Suggest checks for some URLs (no requests are sent):
python -m hunter.cli plan "https://api.acme.com/search?q=x"

# Walk the plan: approve each check (y/n/q), run it, get a report draft:
python -m hunter.cli hunt scope.yml "https://api.acme.com/search?q=x" --out report.md
```

During `hunt`, each suggested check is shown with its reason and waits for
your `y`. `--yes` approves everything at once — only ever use that against a
target you own, like the included practice app.

## Try it safely, right now

A local practice target with planted weaknesses is included. It binds to
`127.0.0.1` only. Never deploy it.

```
python practice/target_app.py          # terminal 1
python -m hunter.cli hunt practice/scope.yml \
    "http://127.0.0.1:5099/search?q=hi" \
    "http://127.0.0.1:5099/item?id=1" \
    "http://127.0.0.1:5099/go?url=/" \
    "http://127.0.0.1:5099/account" --yes --out report.md
```

Run the tests any time:

```
python -m pytest tests/ -q
```

## What it checks today (v0.1)

Reflection (possible XSS), leaked backend errors (possible injection point),
open redirect, endpoints reachable with no session, missing security headers,
and object-id spots worth a manual access-control test. Each is a standard,
non-destructive read-and-compare check.

## What it deliberately does not do

- It won't test anything outside scope, even if you ask it to.
- It won't disable rate limits or hide your identifying header (those are the
  two things that get hunters banned, so they're enforced, not optional).
- It won't call something a confirmed bug for you. You confirm and write up.

## Roadmap

- v1 (now): websites — scope gate, recon, approval-gated checks, report draft.
- Next: open-source code review, reusing the vetted Trail of Bits skills in
  `skills/` (they read source code, so they pair with this, not replace it).
- Later: mobile apps.
```
