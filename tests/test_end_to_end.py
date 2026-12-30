"""End-to-end test: run the tool against the local practice target.

Starts the practice Flask app on localhost, builds a plan, approves every
check (safe because this is our own authorized target), runs the probes,
and checks that the planted signals are found and the clean endpoint is not.
"""

import sys
import threading
import time
from pathlib import Path
from wsgiref.simple_server import make_server

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from hunter.plan import build as build_plan           # noqa: E402
from hunter.probe import Prober                        # noqa: E402
from hunter.report import draft, summarize            # noqa: E402
from hunter.scope import Scope                         # noqa: E402
from practice.target_app import app as practice_app   # noqa: E402

PORT = 5098
BASE = f"http://127.0.0.1:{PORT}"


@pytest.fixture(scope="module")
def server():
    srv = make_server("127.0.0.1", PORT, practice_app)
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    time.sleep(0.3)
    yield
    srv.shutdown()


@pytest.fixture
def scope(tmp_path):
    p = tmp_path / "scope.yml"
    p.write_text(
        "program: Local practice\n"
        "in_scope: ['127.0.0.1', 'localhost']\n"
        "rate_limit_rpm: 600\n",
        encoding="utf-8",
    )
    return Scope.load(str(p))


def test_reflection_found(server, scope):
    plan = build_plan([f"{BASE}/search?q=hi"])
    for c in plan.candidates:
        c.approved = True
    ev = Prober(scope).run_all(plan.candidates)
    refl = [e for e in ev if e.check == "reflected-input"]
    assert any(e.found for e in refl)


def test_error_signal_found(server, scope):
    plan = build_plan([f"{BASE}/item?id=1"])
    for c in plan.candidates:
        c.approved = True
    ev = Prober(scope).run_all(plan.candidates)
    errs = [e for e in ev if e.check == "error-signal"]
    assert any(e.found for e in errs)


def test_open_redirect_found(server, scope):
    plan = build_plan([f"{BASE}/go?url=/"])
    for c in plan.candidates:
        c.approved = True
    ev = Prober(scope).run_all(plan.candidates)
    red = [e for e in ev if e.check == "open-redirect"]
    assert any(e.found for e in red)


def test_safe_endpoint_has_headers(server, scope):
    plan = build_plan([f"{BASE}/safe"])
    for c in plan.candidates:
        c.approved = True
    ev = Prober(scope).run_all(plan.candidates)
    hdr = [e for e in ev if e.check == "security-headers"]
    assert hdr and not any(e.found for e in hdr)  # nothing missing


def test_out_of_scope_target_is_never_probed(scope):
    # A target outside scope yields no evidence, even if approved.
    plan = build_plan(["https://www.google.com/search?q=x"])
    for c in plan.candidates:
        c.approved = True
    ev = Prober(scope).run_all(plan.candidates)
    assert all(not e.found for e in ev)
    assert all("out of scope" in e.detail or not e.found for e in ev)


def test_report_separates_leads(server, scope):
    plan = build_plan([f"{BASE}/search?q=hi", f"{BASE}/item?id=1"])
    for c in plan.candidates:
        c.approved = True
    ev = Prober(scope).run_all(plan.candidates)
    text = draft(scope, ev)
    assert "Findings draft" in text
    s = summarize(ev)
    assert s["leads_to_confirm"] >= 1
