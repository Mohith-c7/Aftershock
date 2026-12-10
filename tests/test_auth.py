"""Dashboard accounts: password hashing, sessions, the sign-in gate, the `user` commands."""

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


@pytest.fixture()
def db(tmp_path):
    path = tmp_path / "a.db"
    store = Store(path)
    store.add_user("alice", auth.hash_password(PW), role="admin")
    rid = store.save_rule(Rule("GHSA-a", "x", "python", RULE_YAML, status="validated",
                               validation=ValidationResult(syntax_ok=True, matches_before=1, matches_after=0,
                                                           matches_mutant=1)))
    fid = store.save_finding(Finding(rule_db_id=rid, advisory_id="GHSA-a", target="t", path="a.py",
                                     start_line=1, end_line=1, snippet="eval(x)"))
    store.close()
    return {"path": path, "finding": fid, "rule": rid}


def client(db, **kw):
    return TestClient(create_app(db["path"], **kw), base_url="http://127.0.0.1", follow_redirects=False)


def sign_in(c, username="alice", password=PW, nxt="/"):
    return c.post("/login", data={"username": username, "password": password, "next": nxt})


# ---- hashing ---------------------------------------------------------------------------------
def test_password_hash_roundtrip_and_salt():
    h1, h2 = auth.hash_password(PW), auth.hash_password(PW)
    assert h1 != h2 and h1.startswith("scrypt$")  # random salt per hash
    assert auth.verify_password(PW, h1) and not auth.verify_password(PW + "x", h1)
    assert not auth.verify_password(PW, None)  # unknown user: still hashes, never matches
    assert not auth.verify_password(PW, "garbage") and not auth.verify_password(PW, "md5$1$2$3$4$5")


def test_username_and_password_rules():
    assert auth.check_username(" bob.smith ") == "bob.smith"
    for bad in ("", "-x", "a b", "x" * 65, "ü"):
        with pytest.raises(ValueError):
            auth.check_username(bad)
    with pytest.raises(ValueError, match="at least 15"):
        auth.check_password("fourteen chars")
    auth.check_password("fifteen chars!!")
    for common in ("123456789012345", "Password12345678", "aaaaaaaaaaaaaaaa", "abababababababab",
                   "Correct Horse Battery Staple", "aftershock2024!!"):
        with pytest.raises(ValueError):
            auth.check_password(common)
    with pytest.raises(ValueError, match="username"):
        auth.check_password("hello alice my friend", "Alice")
    assert auth.check_password("aftershock is my favourite scanner")  # the word alone is fine in a long phrase


def test_hash_settings_meet_owasp_and_old_hashes_upgrade(db):
    assert (auth.SCRYPT_N, auth.SCRYPT_R, auth.SCRYPT_P) >= (2**17, 8, 1)
    import base64
    import hashlib
    salt = b"0123456789abcdef"
    weak = "scrypt$16384$8$1${}${}".format(base64.b64encode(salt).decode(), base64.b64encode(
        hashlib.scrypt(PW.encode(), salt=salt, n=2**14, r=8, p=1, dklen=32)).decode())
    assert auth.needs_rehash(weak) and not auth.needs_rehash(auth.hash_password(PW))
    assert auth.verify_password(PW, weak)
    store = Store(db["path"])
    store.update_password_hash(store.get_user("alice")["id"], weak)
    store.close()
    assert sign_in(client(db)).status_code == 303
    store = Store(db["path"])
    upgraded = store.get_user("alice")["password_hash"]
    store.close()
    assert not auth.needs_rehash(upgraded) and auth.verify_password(PW, upgraded)
    assert not auth.verify_password(PW, "scrypt$1073741824$8$1$AAAA$AAAA")  # absurd cost is refused


def test_throttle_blocks_after_repeated_failures():
    t = auth.LoginThrottle(limit=3, window=60)
    for _ in range(3):
        assert t.retry_after("1.2.3.4", "alice") == 0
        t.failed("1.2.3.4", "alice")
    assert t.retry_after("1.2.3.4", "alice") > 0
    assert t.retry_after("1.2.3.4", "ALICE") > 0  # usernames are case-insensitive
    assert t.retry_after("5.6.7.8", "alice") == 0  # other clients are not locked out
    t.succeeded("1.2.3.4", "bob")
    assert t.retry_after("1.2.3.4", "bob") == 0


# ---- the gate --------------------------------------------------------------------------------
def test_no_accounts_means_no_login(tmp_path):
    c = TestClient(create_app(tmp_path / "empty.db"), base_url="http://127.0.0.1", follow_redirects=False)
    assert c.get("/").status_code == 200
    assert c.get("/login").headers["location"] == "/"


def test_pages_redirect_to_sign_in_and_back(db):
    c = client(db)
    r = c.get("/findings?status=new")
    assert r.status_code == 303 and r.headers["location"] == "/login?next=%2Ffindings%3Fstatus%3Dnew"
    assert c.get("/healthz").status_code == 200 and c.get("/static/app.css").status_code == 200
    page = c.get("/login?next=/rules")
    assert page.status_code == 200 and 'name="next" value="/rules"' in page.text
    assert page.headers["content-security-policy"]  # security headers on the sign-in page too
    r = sign_in(c, nxt="/findings?status=new")
    assert r.status_code == 303 and r.headers["location"] == "/findings?status=new"
    cookie = r.headers["set-cookie"].lower()
    assert "httponly" in cookie and "samesite=strict" in cookie and "secure" not in cookie
    assert "max-age" not in cookie and "expires" not in cookie  # ends with the browser session
    home = c.get("/")
    assert home.status_code == 200 and "Signed in as </span>alice" in home.text
    assert c.get("/login").headers["location"] == "/"  # already signed in


def test_wrong_password_and_unknown_user_look_the_same(db):
    c = client(db)
    a, b = sign_in(c, password="wrong password!"), sign_in(c, username="mallory")
    assert a.status_code == b.status_code == 401
    assert "Wrong username or password." in a.text and "Wrong username or password." in b.text
    assert "set-cookie" not in a.headers
    assert c.get("/").status_code == 303


def test_open_redirect_is_refused(db):
    c = client(db)
    for evil in ("https://evil.example/", "//evil.example", "/\\evil.example"):
        assert sign_in(c, nxt=evil).headers["location"] == "/"


def test_cross_site_login_is_refused(db):
    r = client(db).post("/login", data={"username": "alice", "password": PW},
                        headers={"origin": "https://evil.example"})
    assert r.status_code == 403


def test_api_calls_without_a_session_get_401(db):
    c = client(db)
    r = c.post(f"/findings/{db['finding']}/status", data={"status": "confirmed"}, headers={"accept": "application/json"})
    assert r.status_code == 401 and "session" in r.json()["error"]
    assert c.post(f"/findings/{db['finding']}/status", data={"status": "confirmed"}).status_code == 401
    assert c.get("/export/findings.sarif").status_code == 303


def test_triage_records_who(db):
    c = client(db)
    sign_in(c)
    r = c.post(f"/findings/{db['finding']}/status", data={"status": "confirmed"}, headers={"accept": "application/json"})
    assert r.status_code == 200
    store = Store(db["path"])
    who, when = store.triage_info(db["finding"])
    assert who == "alice" and when
    store.close()


def test_logout_ends_the_session_everywhere(db):
    c = client(db)
    sign_in(c)
    token = c.cookies.get(auth.COOKIE)
    assert c.post("/logout").headers["location"] == "/login"
    other = client(db)
    other.cookies.set(auth.COOKIE, token)  # a stolen copy of the old cookie no longer works
    assert other.get("/").status_code == 303


def test_password_change_and_removal_end_sessions(db):
    c = client(db)
    sign_in(c)
    store = Store(db["path"])
    store.set_password("alice", auth.hash_password("another long password"))
    assert c.get("/").status_code == 303
    sign_in(c, password="another long password")
    assert c.get("/").status_code == 200
    store.remove_user("alice")
    store.close()
    assert c.get("/").status_code == 200  # no accounts left: local dashboard is open again
    forced = client(db, require_login=True)  # a network dashboard stays locked
    assert forced.get("/").status_code == 303


@pytest.mark.parametrize("column,age", [("last_seen_at", "-31 minutes"), ("created_at", "-9 hours")])
def test_sessions_expire(db, column, age):
    c = client(db)
    sign_in(c)
    assert c.get("/").status_code == 200
    store = Store(db["path"])
    store.conn.execute(f"UPDATE sessions SET {column} = datetime('now', ?)", (age,))
    store.conn.commit()
    store.close()
    assert c.get("/").status_code == 303


def test_https_cookie_uses_host_prefix(db):
    c = TestClient(create_app(db["path"]), base_url="https://127.0.0.1", follow_redirects=False)
    r = sign_in(c)
    cookie = r.headers["set-cookie"]
    assert cookie.startswith("__Host-aftershock_session=") and "Secure" in cookie and "Path=/" in cookie
    assert "Domain" not in cookie
    assert c.get("/").status_code == 200


def test_signing_in_again_replaces_the_old_session(db):
    c = client(db)
    sign_in(c)
    old = c.cookies.get(auth.COOKIE)
    sign_in(c)
    assert c.cookies.get(auth.COOKIE) != old
    store = Store(db["path"])
    assert store.conn.execute("SELECT count(*) FROM sessions").fetchone()[0] == 1
    store.close()


def test_tokens_are_not_stored(db):
    c = client(db)
    sign_in(c)
    token = c.cookies.get(auth.COOKIE)
    store = Store(db["path"])
    stored = [r[0] for r in store.conn.execute("SELECT token_hash FROM sessions")]
    store.close()
    assert stored == [auth.token_hash(token)] and token not in stored


def test_sign_in_is_throttled(db):
    c = client(db)
    for _ in range(5):
        assert sign_in(c, password="wrong password!").status_code == 401
    r = sign_in(c)  # even the right password waits now
    assert r.status_code == 429 and "Too many attempts" in r.text


# ---- CLI -------------------------------------------------------------------------------------
@pytest.fixture()
def home(tmp_path, monkeypatch):
    monkeypatch.setenv("AFTERSHOCK_HOME", str(tmp_path / "home"))
    return tmp_path


def test_user_commands(home):
    run = CliRunner().invoke
    assert run(cli.app, ["user", "list"]).output.startswith("No accounts")
    r = run(cli.app, ["user", "add", "bob", "--password-stdin"], input=PW + "\n")
    assert r.exit_code == 0 and "Created account bob" in r.output and "now asks for a sign-in" in r.output
    assert run(cli.app, ["user", "add", "BOB", "--password-stdin"], input=PW + "\n").exit_code == 1  # names ignore case
    assert run(cli.app, ["user", "add", "eve", "--password-stdin"], input="short\n").exit_code == 1
    assert run(cli.app, ["user", "add", "bad name", "--password-stdin"], input=PW + "\n").exit_code == 1
    r = run(cli.app, ["user", "add", "carol"], input=f"{PW}\n{PW}x\n")
    assert r.exit_code == 1 and "do not match" in r.output
    assert "bob" in run(cli.app, ["user", "list"]).output
    assert run(cli.app, ["user", "passwd", "bob", "--password-stdin"], input="a new long password\n").exit_code == 0
    store = Store(cli.get_settings().db_path)
    assert auth.verify_password("a new long password", store.get_user("bob")["password_hash"])
    store.close()
    assert run(cli.app, ["user", "remove", "nobody", "-y"]).exit_code == 1
    assert run(cli.app, ["user", "remove", "bob", "-y"]).exit_code == 0
    assert run(cli.app, ["user", "list"]).output.startswith("No accounts")


def test_serve_refuses_network_without_accounts(home):
    r = CliRunner().invoke(cli.app, ["serve", "--host", "0.0.0.0", "--port", "1"])
    assert r.exit_code == 1 and "Refusing to serve" in r.output and "aftershock user add" in r.output


def test_upgrade_from_v4_keeps_data(tmp_path):
    import sqlite3

    path = tmp_path / "old.db"
    Store(path).close()
    conn = sqlite3.connect(path)  # roll back to a v4-shaped database
    conn.executescript("DROP TABLE users; DROP TABLE sessions; ALTER TABLE findings DROP COLUMN triaged_by;"
                       "ALTER TABLE findings DROP COLUMN triaged_at; ALTER TABLE rules DROP COLUMN reviewed_by;"
                       "ALTER TABLE rules DROP COLUMN reviewed_at; ALTER TABLE rules DROP COLUMN superseded_by;"
                       "PRAGMA user_version = 4;")
    conn.close()
    store = Store(path)
    assert store.count_users() == 0
    assert store.conn.execute("PRAGMA user_version").fetchone()[0] == SCHEMA_VERSION
    cols = {r["name"] for r in store.conn.execute("PRAGMA table_info(findings)")}
    assert {"triaged_by", "triaged_at"} <= cols
    store.close()
