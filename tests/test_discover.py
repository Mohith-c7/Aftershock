"""Wider scanning: `aftershock discover` and `scan --targets`."""

from __future__ import annotations

import httpx
import pytest
import yaml
from typer.testing import CliRunner

from aftershock import cli, discover
from aftershock.db import Store
from aftershock.models import Advisory, FixCommit, Rule, ValidationResult
from aftershock.watch import load_targets


def _client(pages: dict[int, list] | None = None, status: int = 200, seen: list | None = None):
    def handler(request: httpx.Request) -> httpx.Response:
        if seen is not None:
            seen.append(request.url)
        if status != 200:
            return httpx.Response(status, json={"error": "x"})
        page = int(request.url.params.get("page", "1"))
        return httpx.Response(200, json=(pages or {}).get(page, []))
    return httpx.Client(transport=httpx.MockTransport(handler))


def pkg(name, url, downloads=None, dependents=0):
    return {"name": name, "repository_url": url, "downloads": downloads, "dependent_packages_count": dependents}


def test_only_real_github_repositories_are_kept_and_ranked():
    items = [
        pkg("a", "https://github.com/Acme/Web.git", 10),
        pkg("b", "https://gitlab.com/x/y", 999),                       # not GitHub
        pkg("c", "https://github.com/../../evil", 999),                 # not a real name
        pkg("d", "https://github.com/o%2f/r", 999),
        pkg("e", "javascript:alert(1)", 999),
        pkg("f", None, 999),
        pkg("g", "https://github.com/big/app", 500),
        pkg("h", "https://github.com/acme/web", 5),                     # same repo as "a"
        pkg("i", "https://github.com/vuln/lib", 1000),                  # excluded: the vulnerable project
        pkg("j", "https://github.com/go/mod", None, 40),               # no downloads: ranked by dependents
        "not a dict",
    ]
    deps = discover.find_dependents("lib", "PyPI", limit=10, client=_client({1: items}), exclude={"vuln/lib"})
    assert [d.repo for d in deps] == ["big/app", "acme/web", "go/mod"]
    assert deps[1].package == "a" and deps[2].dependents == 40


def test_names_are_encoded_and_ecosystems_mapped():
    seen = []
    discover.find_dependents("github.com/gin-gonic/gin", "Go", client=_client({1: []}, seen=seen))
    discover.find_dependents("com.fasterxml.jackson.core:jackson-databind", "maven", client=_client({1: []}, seen=seen))
    discover.find_dependents("@babel/core", "npm", client=_client({1: []}, seen=seen))
    assert "/proxy.golang.org/packages/github.com%2Fgin-gonic%2Fgin/" in str(seen[0])
    assert "/repo1.maven.org/packages/com.fasterxml.jackson.core%3Ajackson-databind/" in str(seen[1])
    assert "/npmjs.org/packages/%40babel%2Fcore/" in str(seen[2])
    assert all(u.host == "packages.ecosyste.ms" for u in seen)
    with pytest.raises(ValueError, match="unsupported ecosystem"):
        discover.find_dependents("x", "cargo", client=_client())


def test_paging_stops_and_errors_are_clear():
    seen = []
    full = [pkg(f"p{i}", f"https://github.com/o/r{i}", 1000 - i) for i in range(discover.PER_PAGE)]
    deps = discover.find_dependents("lib", "npm", limit=3, client=_client({1: full, 2: full}, seen=seen))
    assert len(deps) == 3 and len(seen) == 1  # enough candidates after one page
    with pytest.raises(ValueError, match="not in the ecosyste.ms index"):
        discover.find_dependents("nope", "PyPI", client=_client(status=404))
    with pytest.raises(ValueError, match="unexpected answer"):
        discover.find_dependents("x", "PyPI", client=httpx.Client(transport=httpx.MockTransport(
            lambda r: httpx.Response(200, json={"error": "x"}))))


def test_targets_file_round_trip(tmp_path):
    deps = [discover.Dependent("big/app", "app", 500, 0), discover.Dependent("go/mod", "mod", 0, 40)]
    out = tmp_path / "t.txt"
    discover.write_targets(deps, out, "dependents of lib\nsecond line")
    assert load_targets(out) == ["big/app", "go/mod"]
    (tmp_path / "x.txt").write_text("acme/a   # trailing comment\n\n# whole line\n./local\n", encoding="utf-8")
    assert load_targets(tmp_path / "x.txt") == ["acme/a", "./local"]


@pytest.fixture()
def home(tmp_path, monkeypatch):
    monkeypatch.setenv("AFTERSHOCK_HOME", str(tmp_path / "home"))
    return tmp_path


def test_discover_from_an_advisory(home, monkeypatch):
    store = Store(cli.get_settings().db_path)
    store.save_advisory(Advisory(id="GHSA-xc3p-ff3m-f46v", aliases=[], summary="s", ecosystem="Go",
                                 package="github.com/vuln/lib",
                                 fix_commits=[FixCommit(owner="vuln", repo="lib", sha="a" * 40)]))
    calls = {}

    def fake(package, ecosystem, limit, exclude):
        calls.update(package=package, ecosystem=ecosystem, exclude=exclude)
        return [discover.Dependent("big/app", "github.com/big/app", 0, 12)]

    monkeypatch.setattr(discover, "find_dependents", fake)
    out = home / "targets.txt"
    r = CliRunner().invoke(cli.app, ["discover", "GHSA-xc3p-ff3m-f46v", "-o", str(out)])
    assert r.exit_code == 0, r.output
    assert calls == {"package": "github.com/vuln/lib", "ecosystem": "Go", "exclude": {"vuln/lib"}}
    assert "big/app" in r.output and load_targets(out) == ["big/app"]
    r = CliRunner().invoke(cli.app, ["discover", "some-package"])
    assert r.exit_code == 1 and "--ecosystem" in r.output


def test_scan_reads_a_targets_file(home):
    store = Store(cli.get_settings().db_path)
    rule = yaml.safe_dump({"rules": [{"id": "x", "message": "m", "severity": "ERROR", "languages": ["python"],
                                      "pattern": "eval(...)"}]})
    store.save_rule(Rule("GHSA-a", "x", "python", rule, status="validated",
                         validation=ValidationResult(syntax_ok=True, matches_before=1, matches_after=0, matches_mutant=1)))
    code = home / "code"
    code.mkdir()
    (code / "a.py").write_text("eval(x)\n", encoding="utf-8")
    targets = home / "t.txt"
    targets.write_text(f"# from discover\n{code}   # local checkout\n", encoding="utf-8")
    r = CliRunner().invoke(cli.app, ["scan", "--targets", str(targets), "--no-save", "--fail-on-new"])
    assert r.exit_code == 2 and "a.py:1" in r.output and "not saved" in r.output and "(known)" not in r.output
    assert store.list_findings() == []
    r = CliRunner().invoke(cli.app, ["scan"])
    assert r.exit_code == 1 and "Nothing to scan" in r.output
