"""Dashboard roles: viewer (read, export), triager (+ triage findings), admin (+ rule decisions).
Checked on the server for every change; the page only hides what a role cannot use."""

from __future__ import annotations

import pytest

pytest.importorskip("fastapi")

from fastapi.testclient import TestClient
from typer.testing import CliRunner

from aftershock import auth, cli
from aftershock.db import SCHEMA_VERSION, Store
from aftershock.models import Finding, Rule, ValidationResult
from aftershock.web.app import create_app

PW = "correct horse battery"
RULE_YAML = "rules:\n- id: x\n  message: m\n  severity: ERROR\n  languages: [python]\n  pattern: eval(...)\n"
PASSED = ValidationResult(syntax_ok=True, matches_before=1, matches_after=0, matches_mutant=1)
JSON = {"accept": "application/json"}


@pytest.fixture()
def db(tmp_path):
    path = tmp_path / "a.db"
    store = Store(path)
    for name, role in (("vic", "viewer"), ("tess", "triager"), ("ada", "admin")):
        store.add_user(name, auth.hash_password(PW), role=role)
    rid = store.save_rule(Rule("GHSA-a", "x", "python", RULE_YAML, status="validated", validation=PASSED))
    fid = store.save_finding(Finding(rule_db_id=rid, advisory_id="GHSA-a", target="t", path="a.py",
                                     start_line=1, end_line=1, snippet="eval(x)"))
    store.close()
    return {"path": path, "finding": fid, "rule": rid}


def signed_in(db, name):
    c = TestClient(create_app(db["path"]), base_url="http://127.0.0.1", follow_redirects=False)
    assert c.post("/login", data={"username": name, "password": PW, "next": "/"}).status_code == 303
    return c


def triage(c, db, status="confirmed"):
    return c.post(f"/findings/{db['finding']}/status", data={"status": status}, headers=JSON)


def retire(c, db):
    return c.post(f"/rules/{db['rule']}/status", data={"status": "rejected"}, headers=JSON)


def test_role_order_and_fail_closed():
    assert auth.has_role("admin", "triager") and auth.has_role("triager", "triager")
    assert not auth.has_role("viewer", "triager") and not auth.has_role("triager", "admin")
    for bad in (None, "", "root", "ADMIN"):
        assert not auth.has_role(bad, "viewer")
    assert not auth.has_role("admin", "superuser")


def test_viewer_can_read_and_export_but_not_change_anything(db):
    c = signed_in(db, "vic")
    for page in ("/", "/findings", f"/findings/{db['finding']}", "/rules", f"/rules/{db['rule']}",
                 "/advisories", "/export/rules.yaml", "/export/findings.sarif"):
        assert c.get(page).status_code == 200, page
    r = triage(c, db)
    assert r.status_code == 403 and "triager" in r.json()["error"]
    assert retire(c, db).status_code == 403
    store = Store(db["path"])
    assert store.get_finding(db["finding"]).status == "new" and store.get_rule(db["rule"]).status == "validated"


def test_viewer_pages_have_no_triage_or_rule_controls(db):
    c = signed_in(db, "vic")
    for page in ("/", "/findings", f"/findings/{db['finding']}", "/advisories/GHSA-a"):
        html = c.get(page).text
        assert "data-triage" not in html and 'data-can-triage="no"' in html, page
    assert "data-rule-status" not in c.get(f"/rules/{db['rule']}").text
    assert "Viewer" in c.get("/").text or "viewer" in c.get("/").text  # shown next to the account


def test_triager_can_triage_but_not_decide_rules(db):
    c = signed_in(db, "tess")
    r = triage(c, db)
    assert r.status_code == 200 and r.json()["status"] == "confirmed"
    assert Store(db["path"]).triage_info(db["finding"])[0] == "tess"
    assert "data-triage" in c.get("/findings").text
    r = retire(c, db)
    assert r.status_code == 403 and "admin" in r.json()["error"]
    assert "data-rule-status" not in c.get(f"/rules/{db['rule']}").text


def test_admin_can_do_both(db):
    c = signed_in(db, "ada")
    assert triage(c, db).status_code == 200
    assert retire(c, db).status_code == 200
    assert Store(db["path"]).get_rule(db["rule"]).status == "rejected"


def test_html_form_posts_are_refused_too(db):
    c = signed_in(db, "vic")
    r = c.post(f"/findings/{db['finding']}/status", data={"status": "dismissed"})
    assert r.status_code == 403 and "cannot triage findings" in r.text


def test_role_change_applies_to_an_open_session_at_once(db):
    c = signed_in(db, "tess")
    assert triage(c, db).status_code == 200
    Store(db["path"]).set_role("tess", "viewer")
    assert triage(c, db, "dismissed").status_code == 403  # same cookie, new role
    Store(db["path"]).set_role("tess", "admin")
    assert retire(c, db).status_code == 200


def test_unknown_role_in_the_database_grants_nothing(db):
    store = Store(db["path"])
    store.conn.execute("UPDATE users SET role = 'superuser' WHERE username = 'ada'")
    store.conn.commit()
    c = signed_in(db, "ada")
    assert c.get("/").status_code == 200
    assert triage(c, db).status_code == 403


def test_without_accounts_the_local_user_is_admin(tmp_path):
    path = tmp_path / "solo.db"
    store = Store(path)
    rid = store.save_rule(Rule("GHSA-a", "x", "python", RULE_YAML, status="validated", validation=PASSED))
    fid = store.save_finding(Finding(rule_db_id=rid, advisory_id="GHSA-a", target="t", path="a.py",
                                     start_line=1, end_line=1, snippet="eval(x)"))
    store.close()
    c = TestClient(create_app(path), base_url="http://127.0.0.1")
    assert c.post(f"/findings/{fid}/status", data={"status": "confirmed"}, headers=JSON).status_code == 200
    assert c.post(f"/rules/{rid}/status", data={"status": "rejected"}, headers=JSON).status_code == 200


def test_store_rejects_unknown_roles(tmp_path):
    store = Store(tmp_path / "a.db")
    with pytest.raises(ValueError, match="unknown role"):
        store.add_user("bob", "h", role="root")
    store.add_user("bob", "h")
    assert store.get_user("bob")["role"] == "viewer"  # least privilege by default
    with pytest.raises(ValueError, match="unknown role"):
        store.set_role("bob", "owner")
    assert not store.set_role("nobody", "admin")


def test_accounts_from_before_roles_stay_admins(tmp_path):
    import sqlite3

    path = tmp_path / "v5.db"
    Store(path).close()
    conn = sqlite3.connect(path)  # a v5 database: users without a role column
    conn.executescript("ALTER TABLE users DROP COLUMN role; ALTER TABLE rules DROP COLUMN superseded_by;"
                       "INSERT INTO users (username, password_hash) VALUES ('old', 'h');"
                       "PRAGMA user_version = 5;")
    conn.close()
    store = Store(path)
    assert store.conn.execute("PRAGMA user_version").fetchone()[0] == SCHEMA_VERSION
    assert store.get_user("old")["role"] == "admin"
    store.add_user("new", "h")
    assert store.get_user("new")["role"] == "viewer"


# ---- CLI -------------------------------------------------------------------------------------
def test_cli_first_account_is_admin_then_viewer_by_default(tmp_path, monkeypatch):
    monkeypatch.setenv("AFTERSHOCK_HOME", str(tmp_path))
    runner = CliRunner()
    r = runner.invoke(cli.app, ["user", "add", "first", "--password-stdin"], input=PW + "\n")
    assert r.exit_code == 0 and "(admin)" in r.output
    r = runner.invoke(cli.app, ["user", "add", "second", "--password-stdin"], input=PW + "\n")
    assert r.exit_code == 0 and "(viewer)" in r.output and "aftershock user role second" in r.output
    r = runner.invoke(cli.app, ["user", "add", "third", "--role", "triager", "--password-stdin"], input=PW + "\n")
    assert r.exit_code == 0 and "(triager)" in r.output
    r = runner.invoke(cli.app, ["user", "add", "fourth", "--role", "root", "--password-stdin"], input=PW + "\n")
    assert r.exit_code != 0
    listing = runner.invoke(cli.app, ["user", "list"]).output
    assert "admin" in listing and "viewer" in listing and "triager" in listing


def test_cli_role_command(tmp_path, monkeypatch):
    monkeypatch.setenv("AFTERSHOCK_HOME", str(tmp_path))
    runner = CliRunner()
    runner.invoke(cli.app, ["user", "add", "boss", "--password-stdin"], input=PW + "\n")
    r = runner.invoke(cli.app, ["user", "role", "boss", "viewer"])
    assert r.exit_code == 0 and "boss is now viewer" in r.output and "no admin account will be left" in r.output
    assert runner.invoke(cli.app, ["user", "role", "ghost", "admin"]).exit_code == 1
    assert runner.invoke(cli.app, ["user", "role", "boss", "god"]).exit_code != 0


def test_upgraded_databases_default_new_rows_to_viewer(tmp_path):
    import sqlite3

    path = tmp_path / "v5.db"
    Store(path).close()
    conn = sqlite3.connect(path)
    conn.executescript("ALTER TABLE users DROP COLUMN role; ALTER TABLE rules DROP COLUMN superseded_by;"
                       "INSERT INTO users (username, password_hash) VALUES ('old', 'h'); PRAGMA user_version = 5;")
    conn.close()
    store = Store(path)
    store.conn.execute("INSERT INTO users (username, password_hash) VALUES ('raw', 'h')")  # no role given
    assert store.get_user("old")["role"] == "admin" and store.get_user("raw")["role"] == "viewer"
