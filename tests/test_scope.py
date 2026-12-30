"""Tests for the scope gate — the safety core. These must stay green."""

import textwrap
from pathlib import Path

import pytest

from hunter.scope import Scope, ScopeError


def write(tmp_path: Path, body: str) -> str:
    p = tmp_path / "scope.yml"
    p.write_text(textwrap.dedent(body), encoding="utf-8")
    return str(p)


def test_empty_in_scope_is_refused(tmp_path):
    with pytest.raises(ScopeError):
        Scope.load(write(tmp_path, """
            program: X
            in_scope: []
        """))


def test_no_program_is_refused(tmp_path):
    with pytest.raises(ScopeError):
        Scope.load(write(tmp_path, """
            in_scope: [example.com]
        """))


def test_exact_host_allowed(tmp_path):
    s = Scope.load(write(tmp_path, """
        program: X
        in_scope: [app.example.com]
    """))
    assert s.check("https://app.example.com/login").allowed
    assert not s.check("https://other.example.com/").allowed


def test_wildcard_subdomain(tmp_path):
    s = Scope.load(write(tmp_path, """
        program: X
        in_scope: ["*.example.com"]
    """))
    assert s.check("https://a.example.com/").allowed
    assert s.check("https://example.com/").allowed
    assert not s.check("https://example.com.evil.com/").allowed


def test_out_of_scope_wins(tmp_path):
    s = Scope.load(write(tmp_path, """
        program: X
        in_scope: ["*.example.com"]
        out_of_scope: ["admin.example.com"]
    """))
    assert not s.check("https://admin.example.com/").allowed
    assert s.check("https://www.example.com/").allowed


def test_cidr(tmp_path):
    s = Scope.load(write(tmp_path, """
        program: X
        in_scope: ["10.0.0.0/24"]
    """))
    assert s.check("http://10.0.0.5/").allowed
    assert not s.check("http://10.0.1.5/").allowed


def test_unparseable_target_refused(tmp_path):
    s = Scope.load(write(tmp_path, """
        program: X
        in_scope: [example.com]
    """))
    assert not s.check("").allowed


def test_lookalike_not_allowed(tmp_path):
    s = Scope.load(write(tmp_path, """
        program: X
        in_scope: [example.com]
    """))
    # A different host that merely contains the name must be refused.
    assert not s.check("https://example.com.attacker.test/").allowed
