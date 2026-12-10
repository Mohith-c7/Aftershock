"""Rule versions: at most one active version per (advisory, rule id), "superseded by" links,
restoring an older version, and replacing a rule that got a different id."""

from __future__ import annotations

import sqlite3

import pytest
import yaml
from typer.testing import CliRunner

from aftershock import cli
from aftershock.db import SCHEMA_VERSION, Store
from aftershock.export import build_rule_pack
from aftershock.models import Rule, ValidationResult

PASSED = ValidationResult(syntax_ok=True, matches_before=1, matches_after=0, matches_mutant=1)
BROAD = ValidationResult(syntax_ok=True, matches_before=1, matches_after=0, matches_mutant=1, fixed_repo_matches=3)
FAILED = ValidationResult(syntax_ok=True, matches_before=0)


def rule_yaml(rid: str, pattern: str = "eval(...)") -> str:
    return f"rules:\n- id: {rid}\n  message: m\n  severity: ERROR\n  languages: [python]\n  pattern: {pattern}\n"


def add(store: Store, rid: str = "x", status: str = "validated", validation=PASSED, adv: str = "GHSA-a") -> int:
    return store.save_rule(Rule(adv, rid, "python", rule_yaml(rid), status=status, validation=validation))


def states(store: Store) -> dict[int, tuple[str, int | None]]:
    return {r.id: (r.status, r.superseded_by) for r in store.list_rules()}


@pytest.fixture()
def store(tmp_path):
    s = Store(tmp_path / "a.db")
    yield s
    s.close()


def test_a_new_validated_version_supersedes_the_old_one(store):
    v1 = add(store)
    v2 = add(store)
    assert states(store) == {v1: ("validated", v2), v2: ("validated", None)}
    assert [r.id for r in store.active_rules()] == [v2]
    assert store.get_rule(v1).state == "superseded" and not store.get_rule(v1).active


def test_older_versions_of_any_status_are_linked_but_a_newer_held_one_waits(store):
    failed = add(store, status="rejected", validation=FAILED)
    held = add(store, status="review", validation=BROAD)
    active = add(store)
    newer_held = add(store, status="review", validation=BROAD)
    assert states(store) == {failed: ("rejected", active), held: ("review", active),
                             active: ("validated", None), newer_held: ("review", None)}


def test_a_held_version_does_not_replace_the_active_one_until_accepted(store):
    v1 = add(store)
    v2 = add(store, status="review", validation=BROAD)
    assert [r.id for r in store.active_rules()] == [v1]
    store.set_rule_status(v2, "validated", "ada")
    assert states(store)[v1] == ("validated", v2)
    assert [r.id for r in store.active_rules()] == [v2]
    assert store.get_rule(v2).reviewed_by == "ada"


def test_restoring_an_older_version_supersedes_the_newer_one(store):
    v1 = add(store)
    v2 = add(store)
    store.set_rule_status(v1, "validated", "ada")  # restore
    assert states(store) == {v1: ("validated", None), v2: ("validated", v1)}
    assert [r.id for r in store.active_rules()] == [v1]
    store.set_rule_status(v2, "validated")  # and back again
    assert [r.id for r in store.active_rules()] == [v2]


def test_restoring_or_re_enabling_keeps_a_newer_held_version_in_review(store):
    v1 = add(store)
    v2 = add(store)
    held = add(store, status="review", validation=BROAD)
    store.set_rule_status(v2, "validated")  # re-accept the active version
    store.set_rule_status(v1, "validated")  # restore an older one
    assert states(store)[held] == ("review", None)  # still waiting for a person
    assert [r.id for r in store.list_rules(status="review") if r.superseded_by is None] == [held]
    store.set_rule_status(held, "validated")  # accepting it replaces the active version
    assert [r.id for r in store.active_rules()] == [held] and states(store)[v1] == ("validated", held)


def test_only_one_version_is_ever_active(store):
    ids = [add(store) for _ in range(4)]
    for rid in (ids[1], ids[3], ids[0], ids[2]):
        store.set_rule_status(rid, "validated")
        assert [r.id for r in store.active_rules()] == [rid]


def test_retiring_the_active_version_leaves_no_active_version(store):
    v1, v2 = add(store), add(store)
    store.set_rule_status(v2, "rejected")
    assert store.active_rules() == []
    assert states(store)[v1] == ("validated", v2)  # still says what replaced it


def test_failed_rules_cannot_be_restored_and_superseded_ones_cannot_go_to_review(store):
    bad = add(store, status="rejected", validation=FAILED)
    add(store)
    with pytest.raises(ValueError, match="passed validation"):
        store.set_rule_status(bad, "validated")
    flagged = add(store, rid="y", status="review", validation=BROAD)
    add(store, rid="y")
    with pytest.raises(ValueError, match="restore it instead"):
        store.set_rule_status(flagged, "review")


def test_versions_of_different_advisories_or_rule_ids_are_independent(store):
    a = add(store, rid="x")
    b = add(store, rid="y")
    c = add(store, rid="x", adv="GHSA-b")
    assert {r.id for r in store.active_rules()} == {a, b, c}


def test_replace_rule_links_rules_with_different_ids(store):
    old = add(store, rid="old-name")
    new = add(store, rid="new-name")
    store.replace_rule(old, new, "ada")
    assert states(store)[old] == ("validated", new)
    assert [r.id for r in store.active_rules()] == [new]
    assert [r.id for r in store.rule_versions(store.get_rule(new))] == [old, new]
    assert [r.id for r in store.rule_versions(store.get_rule(old))] == [old, new]
    store.set_rule_status(old, "validated")  # restoring undoes the replacement
    assert states(store) == {old: ("validated", None), new: ("validated", old)}


def test_replace_rule_refuses_nonsense(store):
    a, b = add(store, rid="a"), add(store, rid="b")
    other_adv = add(store, rid="c", adv="GHSA-b")
    held = add(store, rid="d", status="review", validation=BROAD)
    for old, new, msg in ((a, a, "itself"), (a, other_adv, "only versions of one advisory"),
                          (a, held, "not an active rule"), (a, 999, "no rule"), (999, a, "no rule")):
        with pytest.raises(ValueError, match=msg):
            store.replace_rule(old, new)
    store.replace_rule(a, b)
    with pytest.raises(ValueError, match="already replaced"):
        store.replace_rule(a, b)
    with pytest.raises(ValueError, match="not an active rule"):
        store.replace_rule(b, a)  # a is superseded: no cycles


def test_rule_versions_lists_the_chain_oldest_first(store):
    v1, v2, v3 = add(store), add(store), add(store)
    add(store, rid="unrelated")
    assert [r.id for r in store.rule_versions(store.get_rule(v2))] == [v1, v2, v3]


def test_scans_and_the_rule_pack_ignore_superseded_versions(store, tmp_path):
    from aftershock.scan import scan_path

    v1 = store.save_rule(Rule("GHSA-a", "x", "python", rule_yaml("x", "eval(...)"), status="validated",
                              validation=PASSED))
    store.save_rule(Rule("GHSA-a", "x", "python", rule_yaml("x", "exec(...)"), status="validated",
                         validation=PASSED))
    store.set_rule_status(v1, "validated")  # restore v1: the newer v2 is now the superseded one
    # "newest id wins" alone would pick v2 (exec); the active version is v1 (eval)
    pack = yaml.safe_load(build_rule_pack(store.list_rules(), {}))["rules"]
    assert [r["pattern"] for r in pack] == ["eval(...)"]
    src = tmp_path / "src"
    src.mkdir()
    (src / "a.py").write_text("eval(x)\nexec(y)\n", encoding="utf-8")
    try:
        found = scan_path(src, "src", store.list_rules())  # every version given; superseded ones skipped
    except Exception as e:  # Semgrep not installed in this environment
        pytest.skip(f"semgrep unavailable: {e}")
    assert [(f.path, f.start_line, f.rule_db_id) for f in found] == [("a.py", 1, v1)]


def test_upgrade_to_v6_records_what_newest_wins_used_to_imply(tmp_path):
    path = tmp_path / "v5.db"
    Store(path).close()
    conn = sqlite3.connect(path)
    conn.executescript("ALTER TABLE rules DROP COLUMN superseded_by; ALTER TABLE users DROP COLUMN role;")
    for rid, status in (("x", "validated"), ("x", "rejected"), ("x", "validated"), ("x", "review"),
                        ("y", "review"), ("z", "validated")):
        conn.execute("INSERT INTO rules (advisory_id, rule_id, language, yaml, status) VALUES ('GHSA-a', ?, 'python', '', ?)",
                     (rid, status))
    conn.execute("PRAGMA user_version = 5")
    conn.commit()
    conn.close()
    store = Store(path)
    assert store.conn.execute("PRAGMA user_version").fetchone()[0] == SCHEMA_VERSION
    # x: rows 1-3 lead up to the newest validated (3); the newer held row 4 still waits for review
    assert states(store) == {1: ("validated", 3), 2: ("rejected", 3), 3: ("validated", None),
                             4: ("review", None), 5: ("review", None), 6: ("validated", None)}


# ---- CLI -------------------------------------------------------------------------------------
def test_cli_replace_restore_and_listing(tmp_path, monkeypatch):
    monkeypatch.setenv("AFTERSHOCK_HOME", str(tmp_path))
    store = Store(tmp_path / "aftershock.db")
    old, new = add(store, rid="old-name"), add(store, rid="new-name")
    store.close()
    runner = CliRunner()
    r = runner.invoke(cli.app, ["replace-rule", str(old), "--with", str(new)])
    assert r.exit_code == 0 and f"#{old} is now superseded by #{new}" in r.output
    r = runner.invoke(cli.app, ["rules", "--status", "superseded"])
    assert f"] rule #{old} " in r.output and f"] rule #{new} " not in r.output and "replaced by rule" in r.output
    r = runner.invoke(cli.app, ["replace-rule", str(old), "--with", str(new)])
    assert r.exit_code == 1 and "already replaced" in r.output
    r = runner.invoke(cli.app, ["review-rule", str(old), "accept"])  # restore
    assert r.exit_code == 0
    r = runner.invoke(cli.app, ["rules", "--status", "validated"])
    assert f"] rule #{old} " in r.output and f"] rule #{new} " not in r.output


# ---- dashboard -------------------------------------------------------------------------------
def test_rule_page_shows_versions_and_restore(tmp_path):
    pytest.importorskip("fastapi")
    from fastapi.testclient import TestClient

    from aftershock.web.app import create_app

    path = tmp_path / "a.db"
    store = Store(path)
    v1, v2 = add(store), add(store)
    store.close()
    c = TestClient(create_app(path), base_url="http://127.0.0.1")
    page = c.get(f"/rules/{v1}").text
    assert "A newer version replaced this rule" in page and "Restore this version" in page
    assert "Versions" in page and "v1" in page and "v2" in page and "Superseded" in page
    assert "Restore this version" not in c.get(f"/rules/{v2}").text
    rules_page = c.get("/rules?status=superseded").text
    assert f'href="/rules/{v1}"' in rules_page and f'href="/rules/{v2}"' not in rules_page
    r = c.post(f"/rules/{v1}/status", data={"status": "validated"}, headers={"accept": "application/json"})
    assert r.status_code == 200
    s = Store(path)
    assert [r.id for r in s.active_rules()] == [v1]


def test_every_dashboard_rule_change_can_be_undone_exactly(tmp_path):
    pytest.importorskip("fastapi")
    from fastapi.testclient import TestClient

    from aftershock.web.app import create_app

    path = tmp_path / "a.db"
    store = Store(path)
    v1, v2 = add(store), add(store)
    held = add(store, status="review", validation=BROAD)
    store.close()
    c = TestClient(create_app(path), base_url="http://127.0.0.1")

    def post(rid, status, reactivate=None):
        data = {"status": status, **({"reactivate": str(reactivate)} if reactivate else {})}
        r = c.post(f"/rules/{rid}/status", data=data, headers={"accept": "application/json"})
        assert r.status_code == 200, r.text
        return r.json()

    def snapshot():
        return states(Store(path))

    start = snapshot()
    steps = ((held, "validated", "accepted"), (v1, "validated", "restored"), (v2, "rejected", "retired"),
             (held, "rejected", "rejected"))
    for rid, status, change in steps:
        before = snapshot()
        answer = post(rid, status)
        assert answer["change"] == change and answer["undo"], answer
        post(answer["undo"]["rule"], answer["undo"]["status"], answer["undo"].get("reactivate"))
        assert snapshot() == before, (rid, status)
    # re-enable a retired version while another one is active, then undo (review finding)
    post(v2, "rejected")
    post(v1, "validated")
    before = snapshot()
    answer = post(v2, "validated")
    assert answer["change"] == "re-enabled" and answer["undo"]["reactivate"] == v1
    post(answer["undo"]["rule"], answer["undo"]["status"], answer["undo"]["reactivate"])
    assert snapshot() == before
    post(v2, "validated")
    assert snapshot() == start
    assert post(v2, "validated")["undo"] is None  # no change, nothing to undo
    bad = c.post(f"/rules/{v2}/status", data={"status": "rejected", "reactivate": "1 OR 1=1"},
                 headers={"accept": "application/json"})
    assert bad.status_code == 400


def test_holding_an_active_rule_does_not_bring_back_an_older_unchecked_version(store):
    # noise-check holds a noisy active rule with set_rule_status(..., "review"): the older version
    # it replaced was not checked in that run and must not quietly become active instead.
    v1 = add(store)
    v2 = add(store, validation=BROAD)
    store.set_rule_status(v2, "review")
    assert store.active_rules() == [] and states(store)[v1] == ("validated", v2)
    store.set_rule_status(v2, "validated")
    store.set_rule_status(v2, "review", reactivate=v1)  # the dashboard's undo of an accept
    assert [r.id for r in store.active_rules()] == [v1]


@pytest.mark.parametrize("case", ["restore across a replace", "restore across a chain", "regenerate a replaced id"])
def test_replace_links_count_as_one_rule_for_activation(store, case):
    """Review finding: activating a version must retire every other active member of its group,
    including ones joined by replace_rule, so two versions are never in use together."""
    if case == "restore across a replace":
        h1, h2, h3 = add(store, rid="m"), add(store, rid="m"), add(store, rid="n")
        store.replace_rule(h2, h3)
        store.set_rule_status(h1, "validated")
        assert [r.id for r in store.active_rules()] == [h1]
    elif case == "restore across a chain":
        e1, e2, e3 = add(store, rid="p"), add(store, rid="q"), add(store, rid="r")
        store.replace_rule(e1, e2)
        store.replace_rule(e2, e3)
        store.set_rule_status(e1, "validated")
        assert [r.id for r in store.active_rules()] == [e1]
    else:
        c1, c2 = add(store, rid="old"), add(store, rid="new")
        store.replace_rule(c1, c2)
        c3 = add(store, rid="old")
        assert [r.id for r in store.active_rules()] == [c3]
