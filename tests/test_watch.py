from aftershock import watch
from aftershock.config import Settings
from aftershock.db import Store
from aftershock.models import Advisory, FixCommit, Rule


def _settings(tmp_path):
    s = Settings(data_dir=tmp_path, model="m", max_repair_rounds=1, github_token=None)
    s.cache_dir.mkdir(parents=True, exist_ok=True)
    return s


def test_first_run_only_sets_cursor(tmp_path, monkeypatch):
    store = Store(tmp_path / "db")
    monkeypatch.setattr(watch.osv, "modified_since", lambda eco, since: [("2026-11-20T00:00:00Z", "GHSA-a")])
    rep = watch.poll_once(store, _settings(tmp_path), llm=None, ecosystems=["PyPI"], targets=[])
    assert rep.advisories_seen == 0
    assert store.get_kv("watch:PyPI") == "2026-11-20T00:00:00Z"


def test_new_advisory_is_hunted_and_cursor_advances(tmp_path, monkeypatch):
    store = Store(tmp_path / "db")
    store.set_kv("watch:PyPI", "2026-11-01T00:00:00Z")
    entries = [("2026-11-22T00:00:00Z", "GHSA-b"), ("2026-11-21T00:00:00Z", "GHSA-a")]
    monkeypatch.setattr(watch.osv, "modified_since", lambda eco, since: entries)
    hunted = []

    def fake_ingest(vid, st, settings):
        adv = Advisory(id=vid, fix_commits=[FixCommit("o", "r", "abc")])
        st.save_advisory(adv)
        return adv

    def fake_hunt(adv, st, settings, llm):
        hunted.append(adv.id)
        r = Rule(adv.id, "r", "python", "rules: []", status="validated")
        st.save_rule(r)
        return [r]

    monkeypatch.setattr(watch, "ingest", fake_ingest)
    monkeypatch.setattr(watch, "hunt", fake_hunt)
    rep = watch.poll_once(store, _settings(tmp_path), llm=None, ecosystems=["PyPI"], targets=[])
    assert hunted == ["GHSA-a", "GHSA-b"]  # oldest first
    assert rep.rules_validated == 2
    assert store.get_kv("watch:PyPI") == "2026-11-22T00:00:00Z"


def test_load_targets(tmp_path):
    f = tmp_path / "targets.txt"
    f.write_text("# my repos\nacme/api\n\n./local-dir\n", encoding="utf-8")
    assert watch.load_targets(f) == ["acme/api", "./local-dir"]


def test_batches_never_split_a_timestamp_group():
    entries = [("t1", "a"), ("t2", "b"), ("t2", "c"), ("t2", "d"), ("t3", "e")]
    assert watch._batches(entries, limit=2) == [("t1", ["a"])]
    assert watch._batches(entries, limit=4) == [("t1", ["a"]), ("t2", ["b", "c", "d"])]
    assert watch._batches([("t2", "b"), ("t2", "c")], limit=1) == [("t2", ["b", "c"])]  # always progress


def test_transient_llm_error_keeps_cursor(tmp_path, monkeypatch):
    from aftershock.llm import LLMError

    store = Store(tmp_path / "db")
    store.set_kv("watch:PyPI", "t0")
    monkeypatch.setattr(watch.osv, "modified_since", lambda eco, since: [("t1", "GHSA-a")])
    monkeypatch.setattr(watch, "ingest", lambda vid, st, s: Advisory(id=vid, fix_commits=[FixCommit("o", "r", "abc")]))

    def boom(*a):
        raise LLMError("rate limited")

    monkeypatch.setattr(watch, "hunt", boom)
    watch.poll_once(store, _settings(tmp_path), llm=None, ecosystems=["PyPI"], targets=[])
    assert store.get_kv("watch:PyPI") == "t0"  # will be retried


def test_bad_advisory_is_skipped_and_cursor_advances(tmp_path, monkeypatch):
    store = Store(tmp_path / "db")
    store.set_kv("watch:PyPI", "t0")
    monkeypatch.setattr(watch.osv, "modified_since", lambda eco, since: [("t1", "GHSA-a")])

    def broken(*a):
        raise ValueError("weird record")

    monkeypatch.setattr(watch, "ingest", broken)
    watch.poll_once(store, _settings(tmp_path), llm=None, ecosystems=["PyPI"], targets=[])
    assert store.get_kv("watch:PyPI") == "t1"
