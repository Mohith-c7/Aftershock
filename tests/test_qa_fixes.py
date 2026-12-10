"""Regression tests for docs/QA-FINDINGS.md (QA-01..QA-18; dashboard items live in test_web.py)."""

import logging
import pathlib
import socket
import sqlite3
from types import SimpleNamespace

import pytest
import yaml
from typer.testing import CliRunner

from aftershock import cli, pipeline, scan
from aftershock.config import Settings
from aftershock.db import SCHEMA_VERSION, Store
from aftershock.export import build_rule_pack
from aftershock.llm import ClaudeLLM
from aftershock.models import Advisory, FixCommit, Rule, ValidationResult

RULE = {"id": "x", "message": "m", "severity": "ERROR", "languages": ["python"], "pattern": "eval(...)"}
RULE_YAML = yaml.safe_dump({"rules": [RULE]}, sort_keys=False)
PASSED = ValidationResult(syntax_ok=True, matches_before=1, matches_after=0, matches_mutant=1, near_fix=1)


def _home(tmp_path, monkeypatch):
    monkeypatch.setenv("AFTERSHOCK_HOME", str(tmp_path / "home"))
    return Store(cli.get_settings().db_path)


def _invoke(*args):
    return CliRunner().invoke(cli.app, list(args))


# ---- QA-02 / QA-13: clean CLI errors ----------------------------------------------------------

@pytest.mark.parametrize("args", [["bench", "missing-seeds.txt"], ["watch", "--targets", "missing.txt"]])
def test_missing_input_files_are_usage_errors(tmp_path, monkeypatch, args):
    _home(tmp_path, monkeypatch)
    monkeypatch.chdir(tmp_path)
    res = _invoke(*args)
    assert res.exit_code == 2 and "Traceback" not in res.output and "does not exist" in res.output


@pytest.mark.parametrize("bad", ["notanid", "GHSA-nope-nope-nope", "../etc"])
def test_advisory_ids_are_checked_before_any_network_call(tmp_path, monkeypatch, bad):
    _home(tmp_path, monkeypatch)
    monkeypatch.setattr(pipeline, "ingest", lambda *a: pytest.fail("must not fetch"))
    for cmd in ("ingest", "hunt"):
        res = _invoke(cmd, bad)
        assert res.exit_code == 2 and "doesn't look like an advisory id" in res.output


def test_empty_findings_list_says_so(tmp_path, monkeypatch):
    _home(tmp_path, monkeypatch)
    assert "No findings with status confirmed." in _invoke("findings", "--status", "confirmed").output


def test_no_rules_message_mentions_add_rule(tmp_path, monkeypatch):
    _home(tmp_path, monkeypatch)
    res = _invoke("scan", str(tmp_path))
    assert res.exit_code == 1 and "add-rule" in res.output


# ---- QA-05: token line and cost ------------------------------------------------------------------

def test_token_line_counts_cached_input_and_estimates_cost(monkeypatch):
    monkeypatch.delenv("AFTERSHOCK_PRICE_PER_MTOK", raising=False)
    llm = ClaudeLLM("claude-opus-5-5", client=SimpleNamespace())
    llm.input_tokens, llm.output_tokens, llm.cache_read_tokens, llm.cache_write_tokens = 4, 1_000, 0, 8_000
    line = cli._token_line(llm)
    assert "8,004 in (0 cache read, 8,000 cache write) / 1,000 out" in line
    # 4*4 + 1000*20 + 8000*4*1.25 = 60_016 -> $0.06
    assert "~$0.06" in line
    monkeypatch.setenv("AFTERSHOCK_PRICE_PER_MTOK", "1,1,1")
    assert llm.estimated_cost() == pytest.approx((4 + 1000 + 8000 * 1.25) / 1e6)
    assert ClaudeLLM("some-future-model", client=SimpleNamespace()).estimated_cost() == pytest.approx(0.0)
    monkeypatch.delenv("AFTERSHOCK_PRICE_PER_MTOK")
    assert ClaudeLLM("some-future-model", client=SimpleNamespace()).estimated_cost() is None


# ---- QA-06: new vs known in scan output, --fail-on-new ------------------------------------------

def test_scan_marks_new_and_known_and_fail_on_new(tmp_path, monkeypatch):
    store = _home(tmp_path, monkeypatch)
    store.save_rule(Rule("GHSA-a", "x", "python", RULE_YAML, status="validated", validation=PASSED))
    app = tmp_path / "app"
    app.mkdir()
    (app / "a.py").write_text("eval(x)\n", encoding="utf-8")
    first = _invoke("scan", str(app), "--fail-on-new")
    assert first.exit_code == 2 and "(1 new)" in first.output and "(new) eval(x)" in first.output
    second = _invoke("scan", str(app), "--fail-on-new")
    assert second.exit_code == 0 and "(0 new)" in second.output and "(known) eval(x)" in second.output
    assert _invoke("scan", str(app), "--fail-on-findings").exit_code == 2


# ---- QA-07 / QA-08: breadth check and fix-commit tracking --------------------------------------

def test_breadth_check_records_matches_in_fixed_repo(tmp_path, monkeypatch):
    repo = tmp_path / "repo"
    (repo / "pkg").mkdir(parents=True)
    (repo / "pkg" / "other.py").write_text("def f(x):\n    return eval(x)\n", encoding="utf-8")
    (repo / "pkg" / "fixed.py").write_text("def g(x):\n    return int(x)\n", encoding="utf-8")
    monkeypatch.setattr(scan, "checkout_for_breadth", lambda owner, name, sha, cache, langs, host="github.com": repo)
    rule = Rule("GHSA-a", "x", "python", RULE_YAML, status="validated",
                validation=ValidationResult(**PASSED.__dict__))
    settings = Settings(data_dir=tmp_path, model="m", max_repair_rounds=1, github_token=None)
    pipeline.breadth_check(rule, FixCommit("o", "r", "a" * 40, "test"), settings)
    assert rule.validation.fixed_repo_matches == 1
    assert rule.validation.fixed_repo_locations == ["pkg/other.py:2"]


def test_breadth_check_failure_leaves_check_unrun(tmp_path, monkeypatch):
    def boom(owner, name, sha, cache, langs, host="github.com"):
        raise ValueError("git fetch failed")
    monkeypatch.setattr(scan, "checkout_for_breadth", boom)
    rule = Rule("GHSA-a", "x", "python", RULE_YAML, validation=ValidationResult(**PASSED.__dict__))
    pipeline.breadth_check(rule, FixCommit("o", "r", "a" * 40, "test"),
                           Settings(data_dir=tmp_path, model="m", max_repair_rounds=1, github_token=None))
    assert rule.validation.fixed_repo_matches == -1
    assert rule.validation.breadth_note == "could not run: git fetch failed"


def test_rule_output_names_commit_and_breadth(capsys):
    v = ValidationResult(**{**PASSED.__dict__, "fixed_repo_matches": 7,
                            "fixed_repo_locations": [f"f{i}.py:1" for i in range(7)]})
    cli._print_rule(Rule("GHSA-a", "x", "python", RULE_YAML, status="validated", validation=v, id=1,
                         commit_url="https://github.com/o/r/commit/abc"))
    out = capsys.readouterr().out
    assert "validated against https://github.com/o/r/commit/abc" in out
    assert "also matches 7 place(s)" in out and "(+2 more)" in out


def test_commit_url_round_trips_and_v1_database_is_migrated(tmp_path):
    db = tmp_path / "old.db"
    conn = sqlite3.connect(db)  # a v1 database, as written by the previous release
    conn.executescript("""
        CREATE TABLE rules (id INTEGER PRIMARY KEY AUTOINCREMENT, advisory_id TEXT NOT NULL,
          rule_id TEXT NOT NULL, language TEXT NOT NULL, yaml TEXT NOT NULL, status TEXT NOT NULL,
          rounds INTEGER NOT NULL DEFAULT 0, explanation TEXT NOT NULL DEFAULT '', validation TEXT,
          created_at TEXT NOT NULL DEFAULT (datetime('now')));
        INSERT INTO rules (advisory_id, rule_id, language, yaml, status) VALUES ('GHSA-a','x','python','y','validated');
        PRAGMA user_version = 1;""")
    conn.close()
    store = Store(db)
    assert store.conn.execute("PRAGMA user_version").fetchone()[0] == SCHEMA_VERSION
    assert store.get_rule(1).commit_url == ""
    rid = store.save_rule(Rule("GHSA-a", "x", "python", "y", commit_url="https://github.com/o/r/commit/abc"))
    assert store.get_rule(rid).commit_url == "https://github.com/o/r/commit/abc"


def test_rule_status_rules(tmp_path):
    store = Store(tmp_path / "db")
    good = store.save_rule(Rule("GHSA-a", "x", "python", "y", status="validated", validation=PASSED))
    bad = store.save_rule(Rule("GHSA-a", "x", "python", "y", status="rejected",
                               validation=ValidationResult(syntax_ok=True)))
    assert store.set_rule_status(good, "rejected") and store.get_rule(good).status == "rejected"
    assert store.set_rule_status(good, "validated")
    with pytest.raises(ValueError, match="passed validation"):
        store.set_rule_status(bad, "validated")
    with pytest.raises(ValueError, match="breadth or noise check flagged"):
        store.set_rule_status(good, "review")  # nothing flagged it
    assert store.set_rule_status(999, "rejected") is False


# ---- QA-09: busy port -----------------------------------------------------------------------------

def test_serve_reports_busy_port(tmp_path, monkeypatch):
    _home(tmp_path, monkeypatch)
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        s.listen()
        port = s.getsockname()[1]
        res = _invoke("serve", "--port", str(port))
    assert res.exit_code == 1 and "already in use" in res.output and f"--port {port + 1}" in res.output


# ---- QA-10: SDK request logs are quiet -----------------------------------------------------------

def test_sdk_loggers_are_quiet_without_verbose(tmp_path, monkeypatch):
    _home(tmp_path, monkeypatch)
    _invoke("findings")
    for name in ("anthropic", "httpx", "httpx2", "httpcore"):  # httpx2: the SDK's HTTP client logger
        assert logging.getLogger(name).level == logging.WARNING, name


# ---- QA-12: local labels don't leak the home path ----------------------------------------------

def test_local_label_hides_absolute_path(tmp_path):
    target = tmp_path / "my-service"
    target.mkdir()
    label = scan.local_label(target)
    assert label.startswith("my-service#") and str(tmp_path) not in label
    assert label == scan.local_label(target)  # stable, so triage sticks
    other = tmp_path / "x" / "my-service"
    other.mkdir(parents=True)
    assert scan.local_label(other) != label  # same name, different folder
    path, resolved_label = scan.resolve_target(str(target), tmp_path)
    assert resolved_label == label


# ---- QA-17: exported references and CWE ---------------------------------------------------------

def test_pack_keeps_only_trusted_references_and_normalises_cwe():
    sem = {**RULE, "metadata": {"cwe": "CWE-22: Path Traversal", "references": [
        "https://github.com/advisories/GHSA-a", "https://evil.example/phish", "http://github.com/x",
        "javascript:alert(1)", "https://cwe.mitre.org/data/definitions/22.html", 42]}}
    rule = Rule("GHSA-a", "x", "python", yaml.safe_dump({"rules": [sem]}), status="validated", id=1)
    out = yaml.safe_load(build_rule_pack([rule], {"GHSA-a": Advisory(id="GHSA-a", cwe_ids=["22"])}))
    meta = out["rules"][0]["metadata"]
    assert meta["cwe"] == ["CWE-22"]
    refs = meta["references"]
    assert "https://github.com/advisories/GHSA-a" in refs
    assert "https://cwe.mitre.org/data/definitions/22.html" in refs
    assert not any("evil" in r or r.startswith(("http:", "javascript:")) for r in refs)


def test_v2_database_gains_finding_context(tmp_path):
    db = tmp_path / "v2.db"
    conn = sqlite3.connect(db)
    conn.executescript("""
        CREATE TABLE findings (id INTEGER PRIMARY KEY AUTOINCREMENT, rule_db_id INTEGER NOT NULL,
          advisory_id TEXT NOT NULL, target TEXT NOT NULL, path TEXT NOT NULL, start_line INTEGER NOT NULL,
          end_line INTEGER NOT NULL, snippet TEXT NOT NULL DEFAULT '', status TEXT NOT NULL DEFAULT 'new',
          created_at TEXT NOT NULL DEFAULT (datetime('now')), UNIQUE (rule_db_id, target, path, start_line));
        PRAGMA user_version = 2;""")
    conn.close()
    store = Store(db)
    cols = {r["name"] for r in store.conn.execute("PRAGMA table_info(findings)")}
    assert "context" in cols and store.conn.execute("PRAGMA user_version").fetchone()[0] == SCHEMA_VERSION


def test_scan_stores_code_context(tmp_path):
    import json as _json

    src = tmp_path / "app.py"
    src.write_text("".join(f"line{i}\n" for i in range(1, 11)), encoding="utf-8")
    ctx = _json.loads(scan.code_context(src, 5, 5))
    assert ctx["start"] == 2 and ctx["lines"][0] == "line2" and ctx["lines"][-1] == "line8"
    assert scan.code_context(tmp_path / "missing.py", 1, 1) == ""


# ---- B-01: rules the breadth check flags wait for review ---------------------------------------

def _broad_rule(status="validated", matches=3):
    v = ValidationResult(**{**PASSED.__dict__, "fixed_repo_matches": matches,
                            "fixed_repo_locations": ["lib/x.py:1"] * matches})
    return Rule("GHSA-a", "x", "python", RULE_YAML, status=status, validation=v)


def test_flagged_rules_are_held_for_review():
    assert pipeline.settle_review(_broad_rule()).status == "review"
    assert pipeline.settle_review(_broad_rule(matches=0)).status == "validated"
    clean = Rule("GHSA-a", "x", "python", RULE_YAML, status="validated", validation=PASSED)
    assert pipeline.settle_review(clean).status == "validated"  # breadth not run: nothing to review
    assert pipeline.settle_review(_broad_rule(status="draft")).status == "draft"


def test_review_rules_are_not_scanned_or_exported(tmp_path, monkeypatch):
    store = _home(tmp_path, monkeypatch)
    rule = _broad_rule(status="review")
    store.save_rule(rule)
    res = _invoke("scan", str(tmp_path))
    assert res.exit_code == 1 and "No validated rules" in res.output
    pack = yaml.safe_load(build_rule_pack(store.list_rules(), {}))
    assert pack == {"rules": []}


def test_review_rule_command(tmp_path, monkeypatch):
    store = _home(tmp_path, monkeypatch)
    rid = store.save_rule(_broad_rule(status="review"))
    failed = store.save_rule(Rule("GHSA-a", "y", "python", RULE_YAML, status="rejected",
                                  validation=ValidationResult(syntax_ok=True)))
    res = _invoke("rules", "--status", "review")
    assert "needs review" in res.output and f"review-rule {rid} accept" in res.output
    res = _invoke("review-rule", str(rid), "accept")
    assert res.exit_code == 0 and "[validated]" in res.output
    assert store.get_rule(rid).status == "validated"
    assert _invoke("review-rule", str(rid), "reject").exit_code == 0 and store.get_rule(rid).status == "rejected"
    res = _invoke("review-rule", str(failed), "accept")
    assert res.exit_code == 1 and "passed validation" in res.output
    assert _invoke("review-rule", "999", "accept").exit_code == 1
    assert _invoke("review-rule", str(rid), "maybe").exit_code == 2


def test_v3_database_moves_flagged_rules_to_review(tmp_path):
    import json as _json

    db = tmp_path / "v3.db"
    store = Store(db)
    broad = store.save_rule(_broad_rule())  # saved as validated, as the previous release did
    clean = store.save_rule(Rule("GHSA-a", "z", "python", RULE_YAML, status="validated", validation=PASSED))
    store.conn.execute("PRAGMA user_version = 3")
    store.conn.commit()
    store.close()
    store = Store(db)
    assert store.get_rule(broad).status == "review" and store.get_rule(clean).status == "validated"
    assert _json.loads(store.conn.execute("SELECT validation FROM rules WHERE id = ?", (broad,)).fetchone()[0])


# ---- B-04: one sparse checkout per repository, size guard -----------------------------------

def _fake_git(calls, tree):
    def run(*args):
        calls.append(args)
        if "ls-tree" in args:
            return tree
        if args[0] == "init":
            (pathlib.Path(args[-1]) / ".git").mkdir(parents=True, exist_ok=True)
        return ""
    return run


def test_breadth_checkout_is_sparse_and_reused(tmp_path, monkeypatch):
    tree = ("100644 blob aaa 120\tpkg/a.py\n100644 blob bbb 99999\tdocs/big.pdf\n"
            "100644 blob ccc 50\tweb/x.js\n040000 tree ddd -\tpkg\n")
    calls = []
    monkeypatch.setattr(scan, "_git", _fake_git(calls, tree))
    dest = scan.checkout_for_breadth("o", "r", "a" * 40, tmp_path, ["python"])
    assert dest == tmp_path / "breadth" / "o__r"
    sparse = next(c for c in calls if "sparse-checkout" in c)
    assert "*.py" in sparse and "*.js" not in sparse  # only the rule's language is checked out
    calls.clear()
    scan.checkout_for_breadth("o", "r", "b" * 40, tmp_path, ["python"])  # another commit, same repo
    assert not any(c[0] == "init" for c in calls)  # the checkout is reused, not cloned again
    assert any("fetch" in c and "b" * 40 in c for c in calls)


def test_breadth_skips_huge_repositories(tmp_path, monkeypatch):
    many = "".join(f"100644 blob x{i} 10\tsrc/f{i}.ts\n" for i in range(scan.MAX_BREADTH_FILES + 1))
    calls = []
    monkeypatch.setattr(scan, "_git", _fake_git(calls, many))
    with pytest.raises(scan.RepoTooLarge, match="too large"):
        scan.checkout_for_breadth("o", "r", "a" * 40, tmp_path, ["typescript"])
    assert not any("checkout" in c for c in calls)  # nothing checked out
    ts_yaml = yaml.safe_dump({"rules": [{**RULE, "languages": ["typescript"]}]})
    rule = Rule("GHSA-a", "x", "typescript", ts_yaml, validation=ValidationResult(**PASSED.__dict__))
    pipeline.breadth_check(rule, FixCommit("o", "r", "a" * 40, "test"),
                           Settings(data_dir=tmp_path, model="m", max_repair_rounds=1, github_token=None))
    assert rule.validation.fixed_repo_matches == -1 and "too large" in rule.validation.breadth_note
    assert pipeline.settle_review(Rule("GHSA-a", "x", "typescript", RULE_YAML, status="validated",
                                       validation=rule.validation)).status == "validated"


def test_breadth_checkout_rejects_bad_input(tmp_path):
    with pytest.raises(ValueError):
        scan.checkout_for_breadth("o", "r", "../etc", tmp_path, ["python"])
    with pytest.raises(ValueError):
        scan.checkout_for_breadth("o", "r", "a" * 40, tmp_path, ["cobol"])
