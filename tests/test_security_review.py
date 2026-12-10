"""Fixes from the OWASP Top 10 / API Top 10 review."""

from __future__ import annotations

import importlib.util
import threading
from pathlib import Path

import pytest
import yaml
from typer.testing import CliRunner

from aftershock import auth, cli, github
from aftershock.models import FixCommit
from aftershock.semgrep import check_rule_policy
from aftershock.sources import COMMIT_URL_RE
from aftershock.watch import WatchReport, _slack_escape

ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location("check_pack", ROOT / "action" / "check_pack.py")
check_pack = importlib.util.module_from_spec(spec)
spec.loader.exec_module(check_pack)

BASE = {"id": "r", "message": "m", "severity": "ERROR", "languages": ["python"], "pattern": "eval(...)"}
CASES = [
    {},
    {"languages": ["js"]},
    {"languages": ["go"]},
    {"languages": ["java"]},
    {"languages": ["golang", "java"]},
    {"languages": ["typescript", "javascript"]},
    {"mode": "taint", "pattern": None, "pattern-sources": [{"pattern": "a"}], "pattern-sinks": [{"pattern": "b"}]},
    {"mode": "join"},
    {"mode": "extract"},
    {"languages": ["generic"]},
    {"languages": ["regex"]},
    {"languages": "python"},
    {"languages": []},
    {"patterns": [{"pattern": "x"}, {"r2c-internal-project-depends-on": {"x": 1}}]},
    {"patterns": [{"join": {"refs": []}}]},
]


@pytest.mark.parametrize("change", CASES)
def test_action_pack_check_agrees_with_the_cli_policy(change):
    rule = {k: v for k, v in {**BASE, **change}.items() if v is not None}
    try:
        check_rule_policy(rule)
        cli_ok = True
    except ValueError:
        cli_ok = False
    action_ok = not check_pack.problems(yaml.safe_dump({"rules": [rule]}))
    assert action_ok == cli_ok


def test_action_pack_check_cli(tmp_path):
    good, bad = tmp_path / "good.yml", tmp_path / "bad.yml"
    good.write_text(yaml.safe_dump({"rules": [BASE]}), encoding="utf-8")
    bad.write_text(yaml.safe_dump({"rules": [BASE, {**BASE, "id": "s", "languages": ["generic"]}]}), encoding="utf-8")
    assert check_pack.main(["x", str(good)]) == 0
    assert check_pack.main(["x", str(bad)]) == 1
    assert check_pack.problems("rules: []") and check_pack.problems("{{{") and check_pack.problems("include: x\nrules: [1]")
    assert check_pack.main(["x", str(ROOT / "rules" / "aftershock-rules.yaml")]) == 0  # the published pack passes


def test_action_checks_every_pack_and_keeps_downloads_on_https():
    action = (ROOT / "action.yml").read_text(encoding="utf-8")
    assert action.count('python -I "$CHECK_PACK"') == 2  # the feed (with fallback) and every pack before running
    assert action.count("--proto '=https' --proto-redir '=https'") == 2


def test_slack_text_cannot_ping_or_hide_links():
    assert _slack_escape("<!channel> see <https://evil|docs> & more") == \
        "&lt;!channel&gt; see &lt;https://evil|docs&gt; &amp; more"
    assert isinstance(WatchReport, type)


@pytest.mark.parametrize("owner,repo", [("..", "x"), ("o", "."), ("o", "r/../../user"), ("o%2f..", "r"), ("", "r")])
def test_github_names_from_advisories_are_checked_before_any_request(owner, repo, tmp_path):
    with pytest.raises(ValueError, match="not a valid owner"):
        github.fetch_file(owner, repo, "abc", "a.py", tmp_path, token="t")
    with pytest.raises(ValueError, match="not a valid owner"):
        github.fetch_patch(FixCommit(owner=owner, repo=repo, sha="a" * 40), tmp_path, token="t")


def test_commit_links_with_odd_names_are_not_fix_commits():
    assert COMMIT_URL_RE.match("https://github.com/psf/requests/commit/" + "a" * 40)
    assert not COMMIT_URL_RE.match("https://github.com/o%2f/r/commit/" + "a" * 40)
    assert not COMMIT_URL_RE.match("https://github.com/o/r@x/commit/" + "a" * 40)


def test_parallel_guesses_cannot_pass_the_throttle_together():
    t = auth.LoginThrottle(limit=5, window=60)
    allowed = []
    barrier = threading.Barrier(50)

    def guess():
        barrier.wait()
        if t.begin("1.2.3.4", "alice") == 0:
            allowed.append(1)

    threads = [threading.Thread(target=guess) for _ in range(50)]
    for th in threads:
        th.start()
    for th in threads:
        th.join()
    assert len(allowed) == 5


def test_a_success_does_not_count_against_the_client():
    t = auth.LoginThrottle(limit=2, window=60)
    for _ in range(10):
        assert t.begin("c", "alice") == 0
        t.succeeded("c", "alice")
    assert t.retry_after("c", "bob") == 0


def test_busy_refusals_do_not_count_as_failures():
    t = auth.LoginThrottle(limit=2, window=60)
    for _ in range(5):
        assert t.begin("c", "alice") == 0
        t.cancel("c", "alice")
    assert t.retry_after("c", "alice") == 0


def test_sign_in_answers_busy_instead_of_queueing(tmp_path):
    pytest.importorskip("fastapi")
    from fastapi.testclient import TestClient

    from aftershock.db import Store
    from aftershock.web.app import create_app

    store = Store(tmp_path / "a.db")
    store.add_user("alice", auth.hash_password("correct horse battery"), role="admin")
    store.close()
    c = TestClient(create_app(tmp_path / "a.db"), base_url="http://127.0.0.1", follow_redirects=False)
    taken = 0
    while auth.LOGIN_SLOTS.acquire(blocking=False):
        taken += 1
    try:
        r = c.post("/login", data={"username": "alice", "password": "correct horse battery"})
        assert r.status_code == 503 and "busy" in r.text
    finally:
        for _ in range(taken):
            auth.LOGIN_SLOTS.release()
    assert c.post("/login", data={"username": "alice", "password": "correct horse battery"}).status_code == 303


def test_trust_proxy_must_be_an_address(tmp_path, monkeypatch):
    monkeypatch.setenv("AFTERSHOCK_HOME", str(tmp_path))
    r = CliRunner().invoke(cli.app, ["serve", "--trust-proxy", "*", "--port", "1"])
    assert r.exit_code == 1 and "IP address" in r.output
