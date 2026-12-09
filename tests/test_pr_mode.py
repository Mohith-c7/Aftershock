"""PR mode: `scan --diff-base` reports only the findings a branch introduces."""

import subprocess

import pytest
import yaml
from typer.testing import CliRunner

from aftershock import cli, scan
from aftershock.db import Store
from aftershock.models import Rule, ValidationResult

RULE_YAML = yaml.safe_dump({"rules": [{"id": "x", "message": "m", "severity": "ERROR",
                                        "languages": ["python"], "pattern": "eval(...)"}]})
PASSED = ValidationResult(syntax_ok=True, matches_before=1, matches_after=0, matches_mutant=1)


def git(repo, *args):
    return subprocess.run(["git", "-C", str(repo), *args], check=True, capture_output=True, text=True).stdout


@pytest.fixture()
def repo(tmp_path):
    r = tmp_path / "app"
    r.mkdir()
    git(r, "init", "-q", "-b", "main")
    git(r, "config", "user.email", "t@example.invalid")
    git(r, "config", "user.name", "t")
    git(r, "config", "core.autocrlf", "false")
    (r / "old.py").write_text("def a(x):\n    return eval(x)\n", encoding="utf-8")
    git(r, "add", ".")
    git(r, "commit", "-qm", "base")
    git(r, "checkout", "-qb", "feature")
    # the existing bug only moves down; a new one is added
    (r / "old.py").write_text("# header\n\ndef a(x):\n    return eval(x)\n", encoding="utf-8")
    (r / "new.py").write_text("def b(y):\n    return eval(y)\n", encoding="utf-8")
    git(r, "add", ".")
    git(r, "commit", "-qm", "feature")
    git(r, "checkout", "-q", "main")
    (r / "later.py").write_text("eval(z)\n", encoding="utf-8")  # lands on main after the branch point
    git(r, "add", ".")
    git(r, "commit", "-qm", "main moves on")
    git(r, "checkout", "-q", "feature")
    return r


@pytest.fixture()
def home(tmp_path, monkeypatch):
    monkeypatch.setenv("AFTERSHOCK_HOME", str(tmp_path / "home"))
    store = Store(cli.get_settings().db_path)
    store.save_rule(Rule("GHSA-a", "x", "python", RULE_YAML, status="validated", validation=PASSED))
    return store


def test_merge_base_is_the_branch_point(repo):
    base = scan.merge_base(repo, "main")
    assert base == git(repo, "rev-parse", "HEAD~1").strip()  # not main's newer commit


def test_diff_base_reports_only_what_the_branch_adds(repo, home):
    res = CliRunner().invoke(cli.app, ["scan", str(repo), "--diff-base", "main", "--fail-on-findings"])
    assert res.exit_code == 2, res.output
    assert "new.py:2" in res.output
    assert "old.py" not in res.output  # an existing bug that only moved is not the PR's fault
    assert "later.py" not in res.output  # not on this branch at all
    assert "added since main" in res.output
    assert home.list_findings() == []  # PR scans are not saved for triage by default


def test_diff_base_save_and_full_scan(repo, home):
    res = CliRunner().invoke(cli.app, ["scan", str(repo), "--diff-base", "main", "--save"])
    assert res.exit_code == 0 and len(home.list_findings()) == 1
    full = CliRunner().invoke(cli.app, ["scan", str(repo)])
    assert "old.py:4" in full.output and "new.py:2" in full.output


def test_diff_base_errors_are_clear(repo, home, tmp_path):
    res = CliRunner().invoke(cli.app, ["scan", str(repo), "--diff-base", "nope"])
    assert res.exit_code == 1 and "cannot compare with nope" in res.output
    plain = tmp_path / "plain"
    plain.mkdir()
    (plain / "a.py").write_text("eval(x)\n", encoding="utf-8")
    res = CliRunner().invoke(cli.app, ["scan", str(plain), "--diff-base", "main"])
    assert res.exit_code == 1 and "git checkout" in res.output
    res = CliRunner().invoke(cli.app, ["scan", "acme/app", "--diff-base", "main"])
    assert res.exit_code == 1 and "needs a local git checkout" in res.output
    with pytest.raises(ValueError, match="invalid ref"):
        scan.merge_base(repo, "--upload-pack=x")


def test_nothing_new_passes(repo, home):
    git(repo, "checkout", "-q", "main")
    git(repo, "checkout", "-qb", "clean-change")
    (repo / "readme.py").write_text("x = 1\n", encoding="utf-8")
    git(repo, "add", ".")
    git(repo, "commit", "-qm", "harmless")
    res = CliRunner().invoke(cli.app, ["scan", str(repo), "--diff-base", "main", "--fail-on-findings"])
    assert res.exit_code == 0 and "0 finding(s)" in res.output
