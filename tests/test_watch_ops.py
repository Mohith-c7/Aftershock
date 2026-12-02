"""Watcher operations: daily Claude budget, webhook notifications, --fail-on-new, shared database."""

import json
import sqlite3
import threading
from dataclasses import replace

import httpx
import pytest
from typer.testing import CliRunner

from aftershock import cli, watch
from aftershock.config import Settings
from aftershock.db import Store
from aftershock.models import Advisory, Finding, FixCommit, Rule


class FakeLLM:
    """Costs $1.00 and 1 000 tokens per advisory hunted."""

    model = "fake"

    def __init__(self, priced: bool = True):
        self.priced, self.calls = priced, 0
        self.total_input_tokens, self.output_tokens = 0, 0

    def estimated_cost(self):
        return float(self.calls) if self.priced else None


def _settings(tmp_path, **kw):
    s = Settings(data_dir=tmp_path, model="m", max_repair_rounds=1, github_token=None, **kw)
    s.cache_dir.mkdir(parents=True, exist_ok=True)
    return s


def _wire(monkeypatch, store, llm, ids):
    store.set_kv("watch:PyPI", "2026-01-01T00:00:00Z")
    entries = [(f"2026-11-{20 + i}T00:00:00Z", vid) for i, vid in enumerate(ids)]
    monkeypatch.setattr(watch.osv, "modified_since", lambda eco, since: entries)

    def fake_ingest(vid, st, settings):
        adv = Advisory(id=vid, fix_commits=[FixCommit("o", "r", "abc")])
        st.save_advisory(adv)
        return adv

    def fake_hunt(adv, st, settings, llm_):
        llm_.calls += 1
        llm_.total_input_tokens += 900
        llm_.output_tokens += 100
        r = Rule(adv.id, "r", "python", "rules: []", status="validated")
        st.save_rule(r)
        return [r]

    monkeypatch.setattr(watch, "ingest", fake_ingest)
    monkeypatch.setattr(watch, "hunt", fake_hunt)


def test_budget_stops_the_poll_and_keeps_the_cursor(tmp_path, monkeypatch):
    store, llm = Store(tmp_path / "db"), FakeLLM()
    _wire(monkeypatch, store, llm, ["GHSA-a", "GHSA-b", "GHSA-c", "GHSA-d"])
    rep = watch.poll_once(store, _settings(tmp_path, max_daily_cost=2.0), llm, ["PyPI"], [])
    assert llm.calls == 2 and rep.budget_exhausted
    assert rep.spent_usd == pytest.approx(2.0)
    assert store.get_kv("watch:PyPI") == "2026-11-21T00:00:00Z"  # c and d are retried tomorrow
    # Same day, new process: the stored spend still counts.
    rep2 = watch.poll_once(store, _settings(tmp_path, max_daily_cost=2.0), FakeLLM(), ["PyPI"], [])
    assert rep2.advisories_seen == 0 and rep2.budget_exhausted


def test_token_budget_when_price_is_unknown(tmp_path, monkeypatch):
    store, llm = Store(tmp_path / "db"), FakeLLM(priced=False)
    _wire(monkeypatch, store, llm, ["GHSA-a", "GHSA-b", "GHSA-c"])
    rep = watch.poll_once(store, _settings(tmp_path, max_daily_tokens=1500), llm, ["PyPI"], [])
    assert llm.calls == 2 and rep.budget_exhausted and rep.spent_tokens == 2000


def test_zero_means_no_limit(tmp_path, monkeypatch):
    store, llm = Store(tmp_path / "db"), FakeLLM()
    _wire(monkeypatch, store, llm, ["GHSA-a", "GHSA-b", "GHSA-c"])
    rep = watch.poll_once(store, _settings(tmp_path, max_daily_cost=0), llm, ["PyPI"], [])
    assert llm.calls == 3 and not rep.budget_exhausted


def test_notify_posts_slack_text_and_structured_findings(monkeypatch):
    sent = {}

    def fake_post(url, json, timeout):
        sent.update(url=url, body=json)
        return httpx.Response(200, request=httpx.Request("POST", url))

    monkeypatch.setattr(watch.httpx, "post", fake_post)
    rep = watch.WatchReport(advisories_seen=3, rules_validated=1, new_findings=[
        Finding(rule_db_id=1, advisory_id="GHSA-a", target="acme/api", path="app.py", start_line=9, end_line=9, snippet="s")])
    advs = {"GHSA-a": Advisory(id="GHSA-a", package="flask-cors", summary="Path traversal")}
    assert watch.notify("https://hooks.example/T/B/X", rep, advs)
    assert "1 new finding(s)" in sent["body"]["text"]
    assert "GHSA-a (flask-cors: Path traversal) in acme/api at app.py:9" in sent["body"]["text"]
    assert sent["body"]["findings"] == [{"advisory": "GHSA-a", "target": "acme/api", "path": "app.py", "line": 9}]


def test_notify_failure_is_logged_without_the_url(monkeypatch, caplog):
    def boom(url, json, timeout):
        raise httpx.ConnectError("down")
    monkeypatch.setattr(watch.httpx, "post", boom)
    with caplog.at_level("WARNING"):
        assert watch.notify("https://hooks.example/SECRET", watch.WatchReport(), {}) is False
    assert "SECRET" not in caplog.text and "notification failed" in caplog.text


def test_cli_watch_fail_on_new_and_notify(tmp_path, monkeypatch):
    monkeypatch.setenv("AFTERSHOCK_HOME", str(tmp_path / "home"))
    found = Finding(rule_db_id=1, advisory_id="GHSA-a", target="t", path="a.py", start_line=1, end_line=1, snippet="s")
    seen = {}
    monkeypatch.setattr(watch, "poll_once", lambda store, settings, llm, ecos, targets, limit: (
        seen.update(settings=settings), watch.WatchReport(advisories_seen=1, new_findings=[found]))[1])
    monkeypatch.setattr(watch, "notify", lambda url, rep, advs: seen.update(url=url) or True)
    monkeypatch.setattr(cli, "_llm", lambda: FakeLLM())
    res = CliRunner().invoke(cli.app, ["watch", "--fail-on-new", "--max-cost-per-day", "1.5",
                                       "--notify", "https://hooks.example/x"])
    assert res.exit_code == 2, res.output
    assert seen["url"] == "https://hooks.example/x" and seen["settings"].max_daily_cost == 1.5
    assert CliRunner().invoke(cli.app, ["watch", "--notify", "http://insecure"]).exit_code == 2


def test_bad_budget_env_is_a_config_error(tmp_path, monkeypatch):
    monkeypatch.setenv("AFTERSHOCK_HOME", str(tmp_path))
    monkeypatch.setenv("AFTERSHOCK_MAX_DAILY_COST", "lots")
    res = CliRunner().invoke(cli.app, ["rules"])
    assert res.exit_code == 1 and "AFTERSHOCK_MAX_DAILY_COST" in res.output


def test_webhook_env_is_hidden_from_semgrep(monkeypatch):
    from aftershock import semgrep

    monkeypatch.setenv("AFTERSHOCK_NOTIFY_WEBHOOK", "https://hooks.example/secret")
    assert "AFTERSHOCK_NOTIFY_WEBHOOK" not in semgrep._env()


def test_database_uses_wal_and_tolerates_concurrent_writers(tmp_path):
    db = tmp_path / "db"
    Store(db).close()
    assert sqlite3.connect(db).execute("PRAGMA journal_mode").fetchone()[0] == "wal"
    errors = []

    def writer(n):
        try:
            s = Store(db)
            for i in range(50):
                s.set_kv(f"k{n}-{i}", json.dumps(i))
            s.close()
        except Exception as e:  # "database is locked" would land here
            errors.append(e)

    threads = [threading.Thread(target=writer, args=(n,)) for n in range(4)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    assert not errors
    assert Store(db).conn.execute("SELECT count(*) FROM kv").fetchone()[0] == 200


def test_settings_replace_keeps_other_fields(tmp_path):
    s = replace(_settings(tmp_path), max_daily_cost=1.0)
    assert s.max_daily_cost == 1.0 and s.model == "m"


def test_watcher_counts_rules_waiting_for_review(tmp_path, monkeypatch):
    store, llm = Store(tmp_path / "db"), FakeLLM()
    _wire(monkeypatch, store, llm, ["GHSA-a"])

    def hunt_review(adv, st, settings, llm_):
        r = Rule(adv.id, "r", "python", "rules: []", status="review")
        st.save_rule(r)
        return [r]
    monkeypatch.setattr(watch, "hunt", hunt_review)
    rep = watch.poll_once(store, _settings(tmp_path), llm, ["PyPI"], ["some/target"])
    assert rep.rules_review == 1 and rep.rules_validated == 0 and rep.new_findings == []
    sent = {}
    monkeypatch.setattr(watch.httpx, "post", lambda url, json, timeout: (
        sent.update(json), httpx.Response(200, request=httpx.Request("POST", url)))[1])
    watch.notify("https://hooks.example/x", rep, {})
    assert "wait for review" in sent["text"] and sent["rules_review"] == 1
