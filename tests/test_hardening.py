"""Regression tests for the P0 audit findings (docs/AUDIT.md)."""

import time
from types import SimpleNamespace

import httpx
import pytest
import yaml
from typer.testing import CliRunner

from aftershock import pipeline, scan, watch
from aftershock.config import Settings
from aftershock.db import Store
from aftershock.export import build_rule_pack
from aftershock.generate import _normalise_rule
from aftershock.llm import ClaudeLLM, LLMError
from aftershock.models import Advisory, Finding, FixCommit, Rule
from aftershock.semgrep import check_rule_policy
from aftershock.validate import JS_ARROW_PARAMS, JS_DECL, mutate_identifiers

TAINT = {"id": "x", "message": "m", "severity": "ERROR", "languages": ["python"], "mode": "taint",
         "pattern-sources": [{"pattern": "input()"}], "pattern-sinks": [{"pattern": "eval(...)"}]}
JOIN = {"id": "j", "message": "m", "severity": "ERROR", "languages": ["python"], "mode": "join",
        "join": {"refs": [{"rule": "https://attacker.example/x.yaml", "as": "a"}], "on": ["a.$X == a.$X"]}}


def _yaml(rule: dict) -> str:
    return yaml.safe_dump({"rules": [rule]}, sort_keys=False)


# ---- P0-1/2: rule policy --------------------------------------------------------------------

@pytest.mark.parametrize("bad, reason", [
    (JOIN, "mode: join"),
    ({**TAINT, "mode": "extract"}, "mode: extract"),
    ({**TAINT, "extract": "x"}, "extract"),
    ({**TAINT, "r2c-internal-project-depends-on": {}}, "r2c-internal"),
    ({**TAINT, "languages": ["generic"]}, "not supported"),
    ({**TAINT, "languages": ["regex"]}, "not supported"),
    ({**TAINT, "languages": []}, "non-empty"),
])
def test_policy_rejects_dangerous_rules(bad, reason):
    with pytest.raises(ValueError, match=reason):
        check_rule_policy(bad)


def test_policy_language_must_match_target():
    check_rule_policy(TAINT, "python")
    check_rule_policy({**TAINT, "languages": ["javascript", "typescript"]}, "javascript")
    check_rule_policy({**TAINT, "languages": ["js"]}, "javascript")
    with pytest.raises(ValueError, match=r"must be \[javascript\]"):
        check_rule_policy(TAINT, "javascript")
    with pytest.raises(ValueError):
        check_rule_policy({**TAINT, "languages": ["python", "javascript"]}, "python")


def test_llm_join_rule_is_fed_back_not_validated():
    with pytest.raises(ValueError, match="join"):
        _normalise_rule(_yaml(JOIN), "GHSA-x", "python")


def test_scan_and_pack_drop_policy_violations():
    good = Rule("GHSA-a", "x", "python", _yaml(TAINT), status="validated", id=1)
    evil = Rule("GHSA-b", "j", "python", _yaml(JOIN), status="validated", id=2)
    combined = yaml.safe_load(scan.combine_rules([good, evil]))["rules"]
    assert [r["id"] for r in combined] == ["ph1.x"]
    pack = yaml.safe_load(build_rule_pack([good, evil], {}))["rules"]
    assert len(pack) == 1 and "join" not in str(pack)


# ---- P0-3: JS mutator ReDoS -----------------------------------------------------------------

def test_js_arrow_regexes_are_linear():
    hostile = "const x = (a): " + " " * 200_000 + "x"
    for rx in (JS_ARROW_PARAMS, JS_DECL):
        t = time.perf_counter()
        rx.search(hostile)
        assert time.perf_counter() - t < 1.0


def test_typed_arrow_function_name_is_kept():
    out = mutate_identifiers("const f = (a, b): Promise<void> => a + b;", "typescript")
    assert out == "const f = (ph_v1, ph_v2): Promise<void> => ph_v1 + ph_v2;"


def test_huge_files_are_not_mutated():
    code = "def f(a):\n    return a\n" + "#" * 300_000
    assert mutate_identifiers(code, "python") == code


# ---- P0-5: watcher keeps the cursor on environment / network problems -----------------------

def test_missing_api_key_becomes_llm_error():
    def create(**kw):
        raise TypeError('Could not resolve authentication method. Expected either api_key or auth_token')

    client = SimpleNamespace(beta=SimpleNamespace(messages=SimpleNamespace(stream=create)))
    with pytest.raises(LLMError, match="ANTHROPIC_API_KEY"):
        ClaudeLLM("m", client=client).chat_json("s", [{"role": "user", "content": "x"}], {})


def _status_error(code: int) -> httpx.HTTPStatusError:
    req = httpx.Request("GET", "https://github.com/o/r/commit/abc.patch")
    return httpx.HTTPStatusError("boom", request=req, response=httpx.Response(code, request=req))


def _settings(tmp_path):
    s = Settings(data_dir=tmp_path, model="m", max_repair_rounds=1, github_token=None)
    s.cache_dir.mkdir(parents=True, exist_ok=True)
    return s


@pytest.mark.parametrize("exc, keeps_cursor", [
    (httpx.ConnectError("down"), True),
    (_status_error(503), True),
    (_status_error(429), True),
    (_status_error(404), False),
])
def test_watch_network_errors(tmp_path, monkeypatch, exc, keeps_cursor):
    store = Store(tmp_path / "db")
    store.set_kv("watch:PyPI", "t0")
    monkeypatch.setattr(watch.osv, "modified_since", lambda eco, since: [("t1", "GHSA-a")])

    def broken(*a):
        raise exc

    monkeypatch.setattr(watch, "ingest", broken)
    watch.poll_once(store, _settings(tmp_path), llm=None, ecosystems=["PyPI"], targets=[])
    assert store.get_kv("watch:PyPI") == ("t0" if keeps_cursor else "t1")


def test_hunt_raises_transient_but_skips_missing_commit(tmp_path, monkeypatch):
    adv = Advisory(id="GHSA-a", fix_commits=[FixCommit("o", "r", "abc")])
    store, settings = Store(tmp_path / "db"), _settings(tmp_path)

    def fetch(exc):
        def _f(*a, **k):
            raise exc
        return _f

    monkeypatch.setattr(pipeline.github, "fetch_commit_diff", fetch(_status_error(404)))
    assert pipeline.hunt(adv, store, settings, llm=None) == []
    monkeypatch.setattr(pipeline.github, "fetch_commit_diff", fetch(_status_error(502)))
    with pytest.raises(httpx.HTTPStatusError):
        pipeline.hunt(adv, store, settings, llm=None)


# ---- P0-6/7: triage sticks, no duplicates across rule versions ------------------------------

def test_known_finding_keeps_status_across_rule_versions(tmp_path):
    store = Store(tmp_path / "db")
    store.save_rule(Rule("GHSA-a", "x", "python", "y", status="validated"))
    store.save_rule(Rule("GHSA-a", "x", "python", "y", status="validated"))  # findings need real rules
    f1 = Finding(rule_db_id=1, advisory_id="GHSA-a", target="t", path="a.py", start_line=3, end_line=3, snippet="s")
    assert store.save_finding(f1)
    store.set_finding_status(f1.id, "dismissed")
    f2 = Finding(rule_db_id=2, advisory_id="GHSA-a", target="t", path="a.py", start_line=3, end_line=3, snippet="s")
    assert store.save_finding(f2) is None
    assert f2.status == "dismissed"
    assert len(store.list_findings()) == 1


def test_latest_rules_keeps_newest_version():
    old = Rule("GHSA-a", "x", "python", "y", status="validated", id=1)
    new = Rule("GHSA-a", "x", "python", "y", status="validated", id=5)
    other = Rule("GHSA-b", "x", "python", "y", status="validated", id=3)
    assert [r.id for r in scan.latest_rules([old, new, other])] == [3, 5]


def test_cli_scan_hides_dismissed_from_output_and_sarif(tmp_path, monkeypatch):
    from aftershock import cli

    monkeypatch.setenv("AFTERSHOCK_HOME", str(tmp_path))
    store = Store(cli.get_settings().db_path)
    store.save_rule(Rule("GHSA-a", "x", "python", _yaml(TAINT), status="validated"))
    kept = Finding(rule_db_id=1, advisory_id="GHSA-a", target="t", path="a.py", start_line=1, end_line=1, snippet="s")
    gone = Finding(rule_db_id=1, advisory_id="GHSA-a", target="t", path="b.py", start_line=2, end_line=2, snippet="s",
                   status="dismissed")
    monkeypatch.setattr(scan, "resolve_target", lambda t, c: (tmp_path, "t"))
    monkeypatch.setattr(scan, "scan_path", lambda *a, **k: [kept, gone])
    out = tmp_path / "out.sarif"
    res = CliRunner().invoke(cli.app, ["scan", "t", "--sarif", str(out)])
    assert res.exit_code == 0, res.output
    assert "1 finding(s) (0 new, 1 dismissed, hidden)" in res.output
    assert "b.py" not in out.read_text(encoding="utf-8")
    assert "a.py" in out.read_text(encoding="utf-8")
