"""Run approved checks and capture evidence.

Design rules, enforced here so they cannot be skipped:
  * Every request re-checks the target against the scope gate first.
  * Every request obeys the program's rate limit (requests/minute).
  * Every request carries the program's required identifying header, when
    the program asks for one, so the hunter is never flagged for hiding.
  * Checks are non-destructive: they read and compare responses. They do
    not delete, write, or send automated high-volume traffic.
  * A finding is recorded only when the response itself is the proof.
"""

from __future__ import annotations

import time
from dataclasses import dataclass, field
from urllib.parse import urlencode, urlparse, urlunparse, parse_qsl

import requests

from .plan import Candidate
from .scope import Scope

# A harmless, unique marker for reflection checks. If this exact string comes
# back in the response, the parameter is reflected. It contains no script.
REFLECT_MARKER = "hunterprobe_r3fl3ct_marker"

# Values that commonly make a fragile backend emit an error. We only read the
# response to see whether the app leaks a stack trace or DB message; we do not
# try to exploit anything.
ERROR_PROBES = ["'", '"', "\\", "%27", "`"]

DB_ERROR_SIGNS = [
    "sql syntax", "sqlite3.", "psycopg2", "pymysql", "you have an error in your sql",
    "unclosed quotation mark", "odbc", "ora-00933", "traceback (most recent call last)",
]

SECURITY_HEADERS = [
    "content-security-policy", "strict-transport-security",
    "x-frame-options", "x-content-type-options",
]


@dataclass
class Evidence:
    candidate_id: str
    url: str
    check: str
    param: str | None
    found: bool
    detail: str
    request_note: str = ""
    response_excerpt: str = ""
    severity_guess: str = "info"


class RateLimiter:
    def __init__(self, rpm: int | None):
        self.min_interval = (60.0 / rpm) if rpm else 0.0
        self._last = 0.0

    def wait(self):
        if self.min_interval <= 0:
            return
        now = time.monotonic()
        gap = now - self._last
        if gap < self.min_interval:
            time.sleep(self.min_interval - gap)
        self._last = time.monotonic()


class Prober:
    def __init__(self, scope: Scope, timeout: float = 10.0, session: requests.Session | None = None):
        self.scope = scope
        self.timeout = timeout
        self.limiter = RateLimiter(scope.rate_limit_rpm)
        self.sess = session or requests.Session()
        self.sess.headers["User-Agent"] = "bug-bounty-hunter (authorized testing)"
        if scope.required_header:
            # Program-required identifying header, e.g. {"X-Bug-Bounty": "handle"}.
            for k, v in scope.required_header.items():
                self.sess.headers[str(k)] = str(v)

    def _get(self, url: str, params: dict | None = None) -> requests.Response | None:
        if not self.scope.check(url).allowed:
            return None
        self.limiter.wait()
        try:
            return self.sess.get(url, params=params, timeout=self.timeout, allow_redirects=False)
        except requests.RequestException:
            return None

    def run(self, c: Candidate) -> Evidence:
        fn = getattr(self, f"_check_{c.check.replace('-', '_')}", None)
        if fn is None:
            return Evidence(c.id, c.url, c.check, c.param, False, "no runner for this check")
        return fn(c)

    def run_all(self, candidates: list[Candidate]) -> list[Evidence]:
        return [self.run(c) for c in candidates if c.approved]

    # --- individual checks -------------------------------------------------

    def _with_param(self, url: str, param: str, value: str) -> str:
        parts = urlparse(url)
        q = dict(parse_qsl(parts.query))
        q[param] = value
        return urlunparse(parts._replace(query=urlencode(q)))

    def _check_security_headers(self, c: Candidate) -> Evidence:
        r = self._get(c.url)
        if r is None:
            return Evidence(c.id, c.url, c.check, None, False, "no response / out of scope")
        missing = [h for h in SECURITY_HEADERS if h not in {k.lower() for k in r.headers}]
        return Evidence(
            c.id, c.url, c.check, None, bool(missing),
            detail=("missing: " + ", ".join(missing)) if missing else "all present",
            severity_guess="low" if missing else "info",
            response_excerpt=str(dict(r.headers))[:400],
        )

    def _check_reflected_input(self, c: Candidate) -> Evidence:
        if not c.param:
            return Evidence(c.id, c.url, c.check, None, False, "no parameter")
        test_url = self._with_param(c.url, c.param, REFLECT_MARKER)
        r = self._get(test_url)
        if r is None:
            return Evidence(c.id, c.url, c.check, c.param, False, "no response / out of scope")
        found = REFLECT_MARKER in r.text
        return Evidence(
            c.id, test_url, c.check, c.param, found,
            detail="value reflected unescaped — worth manual XSS review" if found else "not reflected",
            request_note=f"set {c.param}={REFLECT_MARKER}",
            response_excerpt=_excerpt(r.text, REFLECT_MARKER),
            severity_guess="needs-review" if found else "info",
        )

    def _check_error_signal(self, c: Candidate) -> Evidence:
        if not c.param:
            return Evidence(c.id, c.url, c.check, None, False, "no parameter")
        for probe in ERROR_PROBES:
            test_url = self._with_param(c.url, c.param, probe)
            r = self._get(test_url)
            if r is None:
                continue
            low = r.text.lower()
            for sign in DB_ERROR_SIGNS:
                if sign in low:
                    return Evidence(
                        c.id, test_url, c.check, c.param, True,
                        detail=f"backend error leaked ('{sign}') — possible injection point, confirm manually",
                        request_note=f"set {c.param}={probe!r}",
                        response_excerpt=_excerpt(low, sign),
                        severity_guess="needs-review",
                    )
        return Evidence(c.id, c.url, c.check, c.param, False, "no error signal")

    def _check_open_redirect(self, c: Candidate) -> Evidence:
        if not c.param:
            return Evidence(c.id, c.url, c.check, None, False, "no parameter")
        marker_host = "example.net"
        test_url = self._with_param(c.url, c.param, f"https://{marker_host}/")
        r = self._get(test_url)
        if r is None:
            return Evidence(c.id, c.url, c.check, c.param, False, "no response / out of scope")
        loc = r.headers.get("Location", "")
        found = urlparse(loc).hostname == marker_host
        return Evidence(
            c.id, test_url, c.check, c.param, found,
            detail=f"redirects off-site to {loc}" if found else "no off-site redirect",
            request_note=f"set {c.param}=https://{marker_host}/",
            response_excerpt=f"HTTP {r.status_code}, Location: {loc}",
            severity_guess="needs-review" if found else "info",
        )

    def _check_missing_auth(self, c: Candidate) -> Evidence:
        r = self._get(c.url)
        if r is None:
            return Evidence(c.id, c.url, c.check, None, False, "no response / out of scope")
        looks_open = r.status_code == 200 and len(r.text) > 0
        return Evidence(
            c.id, c.url, c.check, None, looks_open,
            detail=(f"HTTP 200 with no session — confirm it should require login"
                    if looks_open else f"HTTP {r.status_code}, likely protected"),
            response_excerpt=f"HTTP {r.status_code}, {len(r.text)} bytes",
            severity_guess="needs-review" if looks_open else "info",
        )

    def _check_idor_candidate(self, c: Candidate) -> Evidence:
        # Flag only. Changing another user's id without that user's consent is
        # a real access-control test the hunter must run manually and carefully.
        return Evidence(
            c.id, c.url, c.check, c.param, True,
            detail="object id present — test access control manually with two accounts you own",
            severity_guess="needs-review",
        )


def _excerpt(text: str, needle: str, span: int = 80) -> str:
    i = text.find(needle)
    if i < 0:
        return text[:160]
    start = max(0, i - span)
    return text[start:i + len(needle) + span]
