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
    assert ok.exit_code == 0 and "1/1 rule(s) stayed silent" in ok.output
    bad = CliRunner().invoke(cli.app, ["noise-check", "--corpus", str(loud)])
    assert bad.exit_code == 2 and "[noisy] rule #1" in bad.output and "org/noisy@v2:bad.py:2" in bad.output


def test_default_corpus_is_pinned_and_disjoint_from_the_benchmark():
    from pathlib import Path

    bench = Path(__file__).resolve().parents[1] / "examples" / "bench-20.txt"
    bench_text = bench.read_text(encoding="utf-8").lower()
    for entry in corpus.DEFAULT_CORPUS:
        slug, _, tag = entry.partition("@")
        assert tag and scan._valid_ref(tag)
        assert f"# {slug.split('/')[1].lower()}:" not in bench_text  # bench lines read "# <package>: ..."
    assert corpus.load_corpus(None) == corpus.DEFAULT_CORPUS
