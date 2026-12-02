"""Audit P2/P3: scan targets and exit codes, token accounting, subprocess env, rule-file limits,
SARIF identity, DB schema version, moved findings and GitHub download caps."""

import subprocess
from types import SimpleNamespace

import httpx
import pytest
import yaml
from typer.testing import CliRunner

from aftershock import github, scan, semgrep
from aftershock.db import SCHEMA_VERSION, Store
from aftershock.export import findings_to_sarif
from aftershock.generate import MAX_RULE_CHARS, _normalise_rule
from aftershock.llm import ClaudeLLM
from aftershock.models import Advisory, Finding, FixCommit, Rule

RULE = {"id": "x", "message": "m", "severity": "ERROR", "languages": ["python"],
        "pattern": "eval(...)"}


def _yaml(*rules: dict) -> str:
    return yaml.safe_dump({"rules": list(rules)}, sort_keys=False)


def _finding(**kw) -> Finding:
    base = dict(rule_db_id=1, advisory_id="GHSA-a", target="t", path="a.py", start_line=3,
                end_line=3, snippet="eval(x)")
    return Finding(**{**base, **kw})


# ---- scan targets ---------------------------------------------------------------------------

def test_path_typo_is_an_error_not_a_github_fetch(tmp_path):
    with pytest.raises(ValueError, match="No such file"):
        scan.resolve_target("./no-such-dir", tmp_path)
    with pytest.raises(ValueError, match="No such file"):
        scan.resolve_target(str(tmp_path / "missing" / "x"), tmp_path)


@pytest.mark.parametrize("target", ["acme/app@-x", "acme/app@a..b", "acme/app@a b", "acme/app@v1.lock", ".hidden/app"])
def test_bad_slugs_and_refs_are_refused(tmp_path, target, monkeypatch):
    monkeypatch.setattr(scan, "_git", lambda *a: pytest.fail("git must not run"))
    with pytest.raises(ValueError):
        scan.resolve_target(target, tmp_path)


def test_git_errors_carry_gits_message(monkeypatch):
    def boom(cmd, **kw):
        raise subprocess.CalledProcessError(128, cmd, stderr="fatal: couldn't find remote ref nope\n")
    monkeypatch.setattr(subprocess, "run", boom)
    with pytest.raises(ValueError, match="couldn't find remote ref nope"):
        scan._git("-C", "x", "fetch", "origin")


def test_scan_skips_excluded_dirs_and_keeps_file_names(tmp_path):
    (tmp_path / "app.py").write_text("eval(x)\n", encoding="utf-8")
    data = tmp_path / ".aftershock"
    data.mkdir()
    (data / "pre_fix.py").write_text("eval(y)\n", encoding="utf-8")
    rules = [Rule("GHSA-a", "x", "python", _yaml(RULE), status="validated", id=1)]
    found = scan.scan_path(tmp_path, "t", rules, exclude=[data])
    assert [f.path for f in found] == ["app.py"]
    single = scan.scan_path(tmp_path / "app.py", "t", rules)
    assert [f.path for f in single] == ["app.py"]


# ---- CLI exit codes -------------------------------------------------------------------------

def _cli(tmp_path, monkeypatch, findings, fail=False):
    from aftershock import cli

    monkeypatch.setenv("AFTERSHOCK_HOME", str(tmp_path))
    store = Store(cli.get_settings().db_path)
    store.save_rule(Rule("GHSA-a", "x", "python", _yaml(RULE), status="validated"))
    store.close()

    def resolve(t, cache):
        if fail:
            raise ValueError("git fetch failed: nope")
        return tmp_path, "t"
    monkeypatch.setattr(scan, "resolve_target", resolve)
    monkeypatch.setattr(scan, "scan_path", lambda *a, **k: findings)
    return cli


def test_scan_exit_codes(tmp_path, monkeypatch):
    cli = _cli(tmp_path, monkeypatch, [_finding()])
    assert CliRunner().invoke(cli.app, ["scan", "t"]).exit_code == 0
    assert CliRunner().invoke(cli.app, ["scan", "t", "--fail-on-findings"]).exit_code == 2
    cli = _cli(tmp_path, monkeypatch, [])
    assert CliRunner().invoke(cli.app, ["scan", "t", "--fail-on-findings"]).exit_code == 0
    cli = _cli(tmp_path, monkeypatch, [], fail=True)
    res = CliRunner().invoke(cli.app, ["scan", "t"])
    assert res.exit_code == 1 and "nope" in res.output


def test_triage_rejects_unknown_status(tmp_path, monkeypatch):
    from aftershock import cli

    monkeypatch.setenv("AFTERSHOCK_HOME", str(tmp_path))
    res = CliRunner().invoke(cli.app, ["triage", "1", "maybe"])
    assert res.exit_code == 2  # usage error from the Enum, nothing written


# ---- LLM accounting -------------------------------------------------------------------------

class _Stream:
    def __init__(self, resp):
        self.resp = resp

    def __enter__(self):
        return self

    def __exit__(self, *a):
        return False

    def get_final_message(self):
        return self.resp


def test_tokens_sum_every_billed_iteration_and_request_is_cached():
    usage = SimpleNamespace(
        input_tokens=5, output_tokens=1,
        iterations=[SimpleNamespace(input_tokens=100, output_tokens=0, cache_read_input_tokens=0,
                                    cache_creation_input_tokens=0),
                    SimpleNamespace(input_tokens=5, output_tokens=1, cache_read_input_tokens=80,
                                    cache_creation_input_tokens=20)])
    resp = SimpleNamespace(content=[SimpleNamespace(type="text", text="{}")], stop_reason="end_turn",
                           usage=usage, model="fallback-model")
    seen = {}
    client = SimpleNamespace(beta=SimpleNamespace(messages=SimpleNamespace(
        stream=lambda **kw: (seen.update(kw), _Stream(resp))[1])))
    llm = ClaudeLLM("m", client=client)
    llm.chat_json("s", [{"role": "user", "content": "x"}], {"type": "object"})
    assert (llm.input_tokens, llm.output_tokens) == (105, 1)
    assert (llm.cache_read_tokens, llm.cache_write_tokens) == (80, 20)
    assert llm.models == {"fallback-model": 1}
    assert seen["cache_control"] == {"type": "ephemeral"}


# ---- Semgrep subprocess ---------------------------------------------------------------------

def test_semgrep_env_has_no_secrets(monkeypatch):
    monkeypatch.setenv("ANTHROPIC_API_KEY", "sk-test")
    monkeypatch.setenv("GITHUB_TOKEN", "ghp-test")
    monkeypatch.setenv("NVD_API_KEY", "n")
    monkeypatch.setenv("AFTERSHOCK_TEST_HARMLESS", "1")
    env = semgrep._env()
    assert not {"ANTHROPIC_API_KEY", "GITHUB_TOKEN", "NVD_API_KEY"} & env.keys()
    assert env["AFTERSHOCK_TEST_HARMLESS"] == "1" and env["SEMGREP_SEND_METRICS"] == "off"


def test_missing_semgrep_is_its_own_error(monkeypatch):
    monkeypatch.delenv("AFTERSHOCK_SEMGREP", raising=False)
    monkeypatch.setattr(semgrep.shutil, "which", lambda name: None)
    with pytest.raises(semgrep.SemgrepNotInstalled):
        semgrep.semgrep_binary()


# ---- rule-file limits -----------------------------------------------------------------------

def test_yaml_aliases_are_rejected():
    text = "x: &p {pattern: 'eval(...)'}\nrules:\n  - id: a\n    message: m\n    severity: ERROR\n" \
           "    languages: [python]\n    pattern-either: [*p]\n"
    with pytest.raises(ValueError, match="anchors"):
        _normalise_rule(text, "GHSA-a", "python")


def test_one_rule_only_and_size_cap():
    with pytest.raises(ValueError, match="exactly ONE"):
        _normalise_rule(_yaml(RULE, {**RULE, "id": "y", "languages": ["python"]}), "GHSA-a", "python")
    with pytest.raises(ValueError, match="too long"):
        _normalise_rule(_yaml({**RULE, "message": "m" * MAX_RULE_CHARS}), "GHSA-a", "python")
    out, rule_id = _normalise_rule(_yaml(RULE), "GHSA-a", "python")
    assert rule_id == "x-python" and "eval(...)" in out


# ---- SARIF ----------------------------------------------------------------------------------

def test_sarif_fingerprints_differ_per_target():
    rule = Rule("GHSA-a", "x", "python", _yaml(RULE), status="validated", id=1)
    fs = [_finding(target="repo-a"), _finding(target="repo-b")]
    sarif = findings_to_sarif(fs, {1: rule}, {"GHSA-a": Advisory(id="GHSA-a")})
    results = sarif["runs"][0]["results"]
    prints = {r["partialFingerprints"]["aftershock/v1"] for r in results}
    assert len(prints) == 2
    assert {r["properties"]["target"] for r in results} == {"repo-a", "repo-b"}


# ---- DB -------------------------------------------------------------------------------------

def test_schema_version_is_set_and_newer_db_is_refused(tmp_path):
    db = tmp_path / "db"
    store = Store(db)
    assert store.conn.execute("PRAGMA user_version").fetchone()[0] == SCHEMA_VERSION
    assert store.conn.execute("PRAGMA foreign_keys").fetchone()[0] == 1
    store.conn.execute(f"PRAGMA user_version = {SCHEMA_VERSION + 1}")
    store.conn.commit()
    store.close()
    with pytest.raises(RuntimeError, match="newer Aftershock"):
        Store(db)


def test_moved_finding_keeps_its_triage(tmp_path):
    store = Store(tmp_path / "db")
    store.save_rule(Rule("GHSA-a", "x", "python", "y", status="validated"))
    first = _finding(start_line=3, end_line=3)
    store.save_findings([first])
    store.set_finding_status(first.id, "dismissed")
    moved = _finding(start_line=7, end_line=7)  # two lines added above it
    assert store.save_findings([moved]) == [None]
    assert moved.status == "dismissed"
    rows = store.list_findings()
    assert len(rows) == 1 and rows[0].start_line == 7


def test_identical_snippets_in_one_file_stay_separate(tmp_path):
    store = Store(tmp_path / "db")
    store.save_rule(Rule("GHSA-a", "x", "python", "y", status="validated"))
    first = _finding(start_line=3, end_line=3)
    store.save_findings([first])
    store.set_finding_status(first.id, "dismissed")
    # Same scan finds the old spot again AND a second copy of the same call further down.
    again, copy = _finding(start_line=3, end_line=3), _finding(start_line=30, end_line=30)
    ids = store.save_findings([again, copy])
    assert ids[0] is None and ids[1] is not None
    assert again.status == "dismissed" and copy.status == "new"
    assert sorted(f.start_line for f in store.list_findings()) == [3, 30]


# ---- GitHub caps ----------------------------------------------------------------------------

def test_oversized_files_are_skipped(tmp_path, monkeypatch):
    sha = "a" * 40
    patch = (f"From {sha} Mon Sep 17 00:00:00 2001\nSubject: [PATCH] fix\n\n---\n"
             "diff --git a/big.py b/big.py\n--- a/big.py\n+++ b/big.py\n@@ -1 +1 @@\n-a\n+b\n"
             "diff --git a/ok.py b/ok.py\n--- a/ok.py\n+++ b/ok.py\n@@ -1 +1 @@\n-a\n+b\n")
    monkeypatch.setattr(github, "MAX_FILE_BYTES", 10)

    def handler(req: httpx.Request) -> httpx.Response:
        if req.url.path.endswith(".patch"):
            return httpx.Response(200, content=patch.encode())
        body = b"x" * 50 if "big.py" in req.url.path else b"small"
        return httpx.Response(200, content=body)

    client = httpx.Client(transport=httpx.MockTransport(handler))
    diff = github.fetch_commit_diff(FixCommit("o", "r", sha, "test"), tmp_path, client)
    assert [f.path for f in diff.files] == ["ok.py"]


def test_oversized_patch_is_refused(tmp_path, monkeypatch):
    sha = "b" * 40
    monkeypatch.setattr(github, "MAX_PATCH_BYTES", 10)
    client = httpx.Client(transport=httpx.MockTransport(
        lambda req: httpx.Response(200, content=b"From " + b"x" * 100)))
    with pytest.raises(github.TooLarge):
        github.fetch_patch(FixCommit("o", "r", sha, "test"), tmp_path, client)
