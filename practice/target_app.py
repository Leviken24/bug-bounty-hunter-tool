"""A local practice target with planted weaknesses.

This exists ONLY so the hunter tool can be validated end to end against a
site we fully control and are authorized to test. It binds to localhost.
Never deploy it. The planted issues are the kind of thing the tool should
flag: a reflected parameter, a leaked backend error, and an open redirect.
"""

from flask import Flask, request, redirect, Response

app = Flask(__name__)


@app.route("/")
def home():
    return "practice target — for local authorized testing only"


@app.route("/search")
def search():
    # Reflects the query back without escaping (reflection signal).
    q = request.args.get("q", "")
    return f"<html><body>You searched for: {q}</body></html>"


@app.route("/item")
def item():
    # Leaks a fake DB error when the id is malformed (error signal).
    item_id = request.args.get("id", "1")
    if not item_id.isdigit():
        return ("You have an error in your SQL syntax near '%s'" % item_id), 500
    return f"item {item_id}"


@app.route("/go")
def go():
    # Follows a user-controlled redirect target (open-redirect signal).
    dest = request.args.get("url", "/")
    return redirect(dest, code=302)


@app.route("/account")
def account():
    # Returns 200 with no session (missing-auth signal).
    return "account dashboard (should require login)"


@app.route("/safe")
def safe():
    # A clean endpoint, with security headers set — should produce no signal.
    r = Response("all good")
    r.headers["Content-Security-Policy"] = "default-src 'self'"
    r.headers["Strict-Transport-Security"] = "max-age=63072000"
    r.headers["X-Frame-Options"] = "DENY"
    r.headers["X-Content-Type-Options"] = "nosniff"
    return r


if __name__ == "__main__":
    app.run(host="127.0.0.1", port=5099)
