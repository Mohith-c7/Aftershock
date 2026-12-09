"""B-03: noise check - run rules over clean, popular projects to measure precision."""

import yaml
from typer.testing import CliRunner

from aftershock import cli, corpus, scan
from aftershock.config import Settings
from aftershock.db import Store
from aftershock.models import Rule, ValidationResult

RULE_YAML = yaml.safe_dump({"rules": [{"id": "x", "message": "m", "severity": "ERROR",
                                        "languages": ["python"], "pattern": "eval(...)"}]})
PASSED = ValidationResult(syntax_ok=True, matches_before=1, matches_after=0, matches_mutant=1)


def _projects(tmp_path):
    clean = tmp_path / "clean"
    clean.mkdir()
    (clean / "ok.py").write_text("def f(x):\n    return int(x)\n", encoding="utf-8")
    noisy = tmp_path / "noisy"
    noisy.mkdir()
    (noisy / "bad.py").write_text("def g(x):\n    return eval(x)\n", encoding="utf-8")
    return {"org/clean": clean, "org/noisy": noisy}


def _fake_checkout(projects):
    def checkout(owner, repo, ref, cache, languages):
        if repo == "broken":
            raise ValueError("git fetch failed: no such tag")
        return projects[f"{owner}/{repo}"]
    return checkout


def test_noise_check_counts_matches_per_rule(tmp_path, monkeypatch):
    monkeypatch.setattr(corpus, "checkout_for_breadth", _fake_checkout(_projects(tmp_path)))
    rule = Rule("GHSA-a", "x", "python", RULE_YAML, status="validated", validation=PASSED, id=1)
    settings = Settings(data_dir=tmp_path, model="m", max_repair_rounds=1, github_token=None)
    rep = corpus.noise_check([rule], ["org/clean@v1", "org/noisy@v2", "org/broken@v1", "bad-entry"], settings)
    assert rep.scanned == ["org/clean@v1", "org/noisy@v2"]
    assert rep.count(1) == 1 and rep.matches[1] == ["org/noisy@v2:bad.py:2"]
    assert set(rep.errors) == {"org/broken@v1", "bad-entry"}


def test_noise_check_command_exit_codes(tmp_path, monkeypatch):
    projects = _projects(tmp_path)
    monkeypatch.setattr(corpus, "checkout_for_breadth", _fake_checkout(projects))
    monkeypatch.setenv("AFTERSHOCK_HOME", str(tmp_path / "home"))
    store = Store(cli.get_settings().db_path)
    store.save_rule(Rule("GHSA-a", "x", "python", RULE_YAML, status="validated", validation=PASSED))
    store.close()
    quiet = tmp_path / "quiet.txt"
    quiet.write_text("# clean only\norg/clean@v1\n", encoding="utf-8")
    loud = tmp_path / "loud.txt"
    loud.write_text("org/clean@v1\norg/noisy@v2  # has eval\n", encoding="utf-8")
    ok = CliRunner().invoke(cli.app, ["noise-check", "--corpus", str(quiet)])
    assert ok.exit_code == 0 and "1/1 rule(s) stayed silent" in ok.output, ok.output
    bad = CliRunner().invoke(cli.app, ["noise-check", "--corpus", str(loud)])
    assert bad.exit_code == 2 and "[noisy] rule #1" in bad.output and "org/noisy@v2:bad.py:2" in bad.output, bad.output


def test_default_corpus_is_pinned_and_disjoint_from_the_benchmark():
    from pathlib import Path

    bench = Path(__file__).resolve().parents[1] / "examples" / "bench-20.txt"
    bench_text = bench.read_text(encoding="utf-8").lower()
    for entry in corpus.DEFAULT_CORPUS:
        slug, _, tag = entry.partition("@")
        assert tag and scan._valid_ref(tag)
        assert f"# {slug.split('/')[1].lower()}:" not in bench_text  # bench lines read "# <package>: ..."
    assert corpus.load_corpus(None) == corpus.DEFAULT_CORPUS


# ---- B-05: noisy rules are held for review ---------------------------------------------------

def _store_with_rule(tmp_path, monkeypatch):
    monkeypatch.setattr(corpus, "checkout_for_breadth", _fake_checkout(_projects(tmp_path)))
    monkeypatch.setenv("AFTERSHOCK_HOME", str(tmp_path / "home"))
    store = Store(cli.get_settings().db_path)
    rid = store.save_rule(Rule("GHSA-a", "x", "python", RULE_YAML, status="validated",
                               validation=ValidationResult(**PASSED.__dict__)))
    loud = tmp_path / "loud.txt"
    loud.write_text("org/clean@v1\norg/noisy@v2\n", encoding="utf-8")
    return store, rid, loud


def test_noisy_rule_is_held_and_not_held_again_after_accept(tmp_path, monkeypatch):
    store, rid, loud = _store_with_rule(tmp_path, monkeypatch)
    res = CliRunner().invoke(cli.app, ["noise-check", "--corpus", str(loud)])
    assert res.exit_code == 2 and "now held for review" in res.output
    rule = store.get_rule(rid)
    assert rule.status == "review"
    assert rule.validation.corpus_matches == 1 and rule.validation.corpus_projects == 2
    assert rule.validation.corpus_locations == ["org/noisy@v2:bad.py:2"]
    # a person accepts it; the next run reports it but does not hold it again
    assert CliRunner().invoke(cli.app, ["review-rule", str(rid), "accept"]).exit_code == 0
    again = CliRunner().invoke(cli.app, ["noise-check", "--corpus", str(loud)])
    assert again.exit_code == 2 and "now held" not in again.output
    assert store.get_rule(rid).status == "validated"
    # and an accepted noisy rule can go back to review (undo)
    assert store.set_rule_status(rid, "review")


def test_report_only_does_not_hold(tmp_path, monkeypatch):
    store, rid, loud = _store_with_rule(tmp_path, monkeypatch)
    res = CliRunner().invoke(cli.app, ["noise-check", "--corpus", str(loud), "--report-only"])
    assert res.exit_code == 2 and "held" not in res.output
    rule = store.get_rule(rid)
    assert rule.status == "validated" and rule.validation.corpus_matches == 1  # still recorded


def test_noise_shows_on_rule_page(tmp_path, monkeypatch):
    from fastapi.testclient import TestClient

    from aftershock.web.app import create_app

    store, rid, loud = _store_with_rule(tmp_path, monkeypatch)
    CliRunner().invoke(cli.app, ["noise-check", "--corpus", str(loud)])
    page = TestClient(create_app(cli.get_settings().db_path), base_url="http://127.0.0.1").get(f"/rules/{rid}").text
    assert "Quiet on clean projects" in page and "1 place in clean, popular projects" in page
    assert "org/noisy@v2:bad.py:2" in page and "Accept rule" in page


# ---- B-06: test / example / vendored code does not count ---------------------------------------

def test_parse_entry_and_ignored_paths():
    assert corpus.parse_entry("o/r@v1") == ("o/r@v1", [])
    assert corpus.parse_entry("o/r@v1 exclude=lib/legacy,/old/") == ("o/r@v1", ["lib/legacy", "old"])
    import pytest

    with pytest.raises(ValueError, match="unknown corpus option"):
        corpus.parse_entry("o/r@v1 include=x")
    assert corpus.ignored("external/qunit/qunit.js", [], True)
    assert corpus.ignored("packages/a/__tests__/x.js", [], True)
    assert not corpus.ignored("src/ajax.js", [], True)
    assert not corpus.ignored("tests.py", [], True)  # only folders are skipped, not file names
    assert not corpus.ignored("external/qunit/qunit.js", [], False)
    assert corpus.ignored("lib/legacy/x.py", ["lib/legacy"], False)
    assert not corpus.ignored("lib/legacy2/x.py", ["lib/legacy"], False)


def test_matches_in_test_code_are_not_counted(tmp_path, monkeypatch):
    projects = _projects(tmp_path)
    # Semgrep itself already skips tests/ and vendor/; `external/` (jQuery's bundled QUnit) it does not
    (projects["org/clean"] / "external").mkdir()
    (projects["org/clean"] / "external" / "t.py").write_text("eval(x)\n", encoding="utf-8")
    (projects["org/clean"] / "lib").mkdir()
    (projects["org/clean"] / "lib" / "old.py").write_text("eval(y)\n", encoding="utf-8")
    monkeypatch.setattr(corpus, "checkout_for_breadth", _fake_checkout(projects))
    rule = Rule("GHSA-a", "x", "python", RULE_YAML, status="validated", validation=PASSED, id=1)
    settings = Settings(data_dir=tmp_path, model="m", max_repair_rounds=1, github_token=None)
    rep = corpus.noise_check([rule], ["org/clean@v1 exclude=lib"], settings)
    assert rep.count(1) == 0 and rep.ignored == 2
    loud = corpus.noise_check([rule], ["org/clean@v1"], settings, skip_defaults=False)
    assert rep.scanned == ["org/clean@v1"] and loud.count(1) == 2 and loud.ignored == 0


def test_rule_held_only_for_test_code_matches_is_released(tmp_path, monkeypatch):
    store, rid, loud = _store_with_rule(tmp_path, monkeypatch)
    CliRunner().invoke(cli.app, ["noise-check", "--corpus", str(loud)])
    assert store.get_rule(rid).status == "review"
    # the same project's match now lives in an examples folder, which no longer counts
    noisy = tmp_path / "noisy"
    (noisy / "bad.py").unlink()
    (noisy / "examples").mkdir()
    (noisy / "examples" / "bad.py").write_text("eval(x)\n", encoding="utf-8")
    res = CliRunner().invoke(cli.app, ["noise-check", "--corpus", str(loud)])
    assert res.exit_code == 0 and "[released] rule #" in res.output and "not counted" in res.output
    assert store.get_rule(rid).status == "validated"


def test_breadth_flag_keeps_a_rule_in_review(tmp_path, monkeypatch):
    store, rid, loud = _store_with_rule(tmp_path, monkeypatch)
    CliRunner().invoke(cli.app, ["noise-check", "--corpus", str(loud)])
    rule = store.get_rule(rid)
    rule.validation.fixed_repo_matches = 2  # the breadth check also flagged it
    store.update_validation(rule)
    quiet = tmp_path / "quiet.txt"
    quiet.write_text("org/clean@v1\n", encoding="utf-8")
    CliRunner().invoke(cli.app, ["noise-check", "--corpus", str(quiet)])
    assert store.get_rule(rid).status == "review"
