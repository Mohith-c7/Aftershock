"""SQLite persistence. Small and explicit: one function per query the app needs."""

from __future__ import annotations

import json
import sqlite3
from dataclasses import asdict
from pathlib import Path

from .models import Advisory, Finding, FixCommit, Rule, ValidationResult

SCHEMA_VERSION = 5
SCHEMA = """
CREATE TABLE IF NOT EXISTS advisories (
    id          TEXT PRIMARY KEY,
    ecosystem   TEXT,
    package     TEXT,
    modified    TEXT,
    data        TEXT NOT NULL            -- full Advisory as JSON
);
CREATE TABLE IF NOT EXISTS rules (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    advisory_id TEXT NOT NULL,
    rule_id     TEXT NOT NULL,
    language    TEXT NOT NULL,
    yaml        TEXT NOT NULL,
    status      TEXT NOT NULL,           -- draft | validated | review | rejected
    rounds      INTEGER NOT NULL DEFAULT 0,
    explanation TEXT NOT NULL DEFAULT '',
    validation  TEXT,                    -- ValidationResult as JSON
    commit_url  TEXT NOT NULL DEFAULT '',  -- fix commit the rule was validated against
    reviewed_by TEXT NOT NULL DEFAULT '',  -- dashboard account that last accepted / retired it
    reviewed_at TEXT NOT NULL DEFAULT '',
    created_at  TEXT NOT NULL DEFAULT (datetime('now'))
);
CREATE INDEX IF NOT EXISTS rules_by_advisory ON rules(advisory_id);
CREATE TABLE IF NOT EXISTS findings (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    rule_db_id  INTEGER NOT NULL REFERENCES rules(id),
    advisory_id TEXT NOT NULL,
    target      TEXT NOT NULL,
    path        TEXT NOT NULL,
    start_line  INTEGER NOT NULL,
    end_line    INTEGER NOT NULL,
    snippet     TEXT NOT NULL DEFAULT '',
    context     TEXT NOT NULL DEFAULT '',     -- JSON: surrounding lines, for the dashboard
    status      TEXT NOT NULL DEFAULT 'new',  -- new | confirmed | dismissed
    triaged_by  TEXT NOT NULL DEFAULT '',     -- dashboard account that last changed the status
    triaged_at  TEXT NOT NULL DEFAULT '',
    created_at  TEXT NOT NULL DEFAULT (datetime('now')),
    UNIQUE (rule_db_id, target, path, start_line)
);
CREATE TABLE IF NOT EXISTS kv (
    key   TEXT PRIMARY KEY,
    value TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS users (
    id            INTEGER PRIMARY KEY AUTOINCREMENT,
    username      TEXT NOT NULL UNIQUE COLLATE NOCASE,
    password_hash TEXT NOT NULL,             -- scrypt, see auth.py
    created_at    TEXT NOT NULL DEFAULT (datetime('now')),
    last_login_at TEXT NOT NULL DEFAULT ''
);
CREATE TABLE IF NOT EXISTS sessions (
    token_hash   TEXT PRIMARY KEY,           -- SHA-256 of the cookie value; the token itself is never stored
    user_id      INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    created_at   TEXT NOT NULL DEFAULT (datetime('now')),
    last_seen_at TEXT NOT NULL DEFAULT (datetime('now'))
);
"""


class Store:
    def __init__(self, path: Path | str):
        # timeout/busy_timeout: wait up to 30 s for another writer (watcher + dashboard + scan
        # share one file) instead of failing with "database is locked". WAL lets readers work
        # while a write is in progress.
        self.conn = sqlite3.connect(str(path), timeout=30)
        self.conn.row_factory = sqlite3.Row
        self.conn.execute("PRAGMA busy_timeout = 30000")
        self.conn.execute("PRAGMA journal_mode = WAL")
        self.conn.execute("PRAGMA foreign_keys = ON")
        version = self.conn.execute("PRAGMA user_version").fetchone()[0]
        if version > SCHEMA_VERSION:
            self.conn.close()
            raise RuntimeError(
                f"{path} was written by a newer Aftershock (schema v{version}, this one knows "
                f"v{SCHEMA_VERSION}); upgrade Aftershock or point AFTERSHOCK_HOME elsewhere"
            )
        self.conn.executescript(SCHEMA)
        if version < SCHEMA_VERSION:
            self._migrate(version)

    def _migrate(self, version: int) -> None:
        """Upgrade an older database in place, one step per schema version."""
        cols = {r["name"] for r in self.conn.execute("PRAGMA table_info(rules)")}
        if version < 2 and "commit_url" not in cols:  # v2: rules remember their fix commit
            self.conn.execute("ALTER TABLE rules ADD COLUMN commit_url TEXT NOT NULL DEFAULT ''")
        fcols = {r["name"] for r in self.conn.execute("PRAGMA table_info(findings)")}
        if version < 3 and "context" not in fcols:  # v3: findings keep the code around the match
            self.conn.execute("ALTER TABLE findings ADD COLUMN context TEXT NOT NULL DEFAULT ''")
        if version < 5:  # v5: who triaged / reviewed what (dashboard accounts)
            for table, cols in (("findings", ("triaged_by", "triaged_at")), ("rules", ("reviewed_by", "reviewed_at"))):
                have = {r["name"] for r in self.conn.execute(f"PRAGMA table_info({table})")}
                for col in cols:
                    if col not in have:
                        self.conn.execute(f"ALTER TABLE {table} ADD COLUMN {col} TEXT NOT NULL DEFAULT ''")
        if version < 4:  # v4: validated rules the breadth check flagged wait for a person to accept them
            self.conn.execute(
                "UPDATE rules SET status = 'review' WHERE status = 'validated' AND validation IS NOT NULL"
                " AND json_valid(validation) AND COALESCE(json_extract(validation, '$.fixed_repo_matches'), -1) > 0"
            )
        self.conn.execute(f"PRAGMA user_version = {SCHEMA_VERSION}")
        self.conn.commit()

    def ping(self) -> bool:
        return self.conn.execute("SELECT 1").fetchone()[0] == 1

    def close(self) -> None:
        self.conn.close()

    # ---- advisories -------------------------------------------------------
    def save_advisory(self, adv: Advisory) -> None:
        self.conn.execute(
            "INSERT OR REPLACE INTO advisories (id, ecosystem, package, modified, data) VALUES (?,?,?,?,?)",
            (adv.id, adv.ecosystem, adv.package, adv.modified, json.dumps(asdict(adv))),
        )
        self.conn.commit()

    def get_advisory(self, adv_id: str) -> Advisory | None:
        """The advisory with this exact id, else the one listing it as an alias (case-insensitive).

        No LIKE: '%' / '_' in an id must not act as wildcards, and an advisory whose text merely
        mentions the id must never be returned instead of the real match.
        """
        row = self.conn.execute("SELECT data FROM advisories WHERE id = ?", (adv_id,)).fetchone()
        if row:
            return _advisory_from_json(row["data"])
        want = adv_id.strip().lower()
        if not want:
            return None
        if want.isascii():
            # instr() is a plain substring prefilter (no wildcards); the JSON compare below decides.
            rows = self.conn.execute(
                "SELECT data FROM advisories WHERE instr(lower(data), ?) > 0 ORDER BY id", (want,)
            ).fetchall()
        else:  # stored JSON escapes non-ASCII, so a substring prefilter could miss
            rows = self.conn.execute("SELECT data FROM advisories ORDER BY id").fetchall()
        for r in rows:
            d = json.loads(r["data"])
            ids = [d.get("id") or "", *(d.get("aliases") or [])]
            if any(isinstance(x, str) and x.lower() == want for x in ids):
                return _advisory_from_json(r["data"])
        return None

    def list_advisories(self) -> list[Advisory]:
        rows = self.conn.execute("SELECT data FROM advisories ORDER BY modified DESC").fetchall()
        return [_advisory_from_json(r["data"]) for r in rows]

    # ---- rules ------------------------------------------------------------
    def save_rule(self, rule: Rule) -> int:
        validation = json.dumps(asdict(rule.validation)) if rule.validation else None
        cur = self.conn.execute(
            "INSERT INTO rules (advisory_id, rule_id, language, yaml, status, rounds, explanation, validation,"
            " commit_url) VALUES (?,?,?,?,?,?,?,?,?)",
            (rule.advisory_id, rule.rule_id, rule.language, rule.yaml, rule.status,
             rule.rounds, rule.explanation, validation, rule.commit_url),
        )
        self.conn.commit()
        rule.id = cur.lastrowid
        return rule.id

    def update_validation(self, rule: Rule) -> None:
        """Store a rule's (extended) validation result after the fact, e.g. the breadth check."""
        validation = json.dumps(asdict(rule.validation)) if rule.validation else None
        self.conn.execute("UPDATE rules SET validation = ? WHERE id = ?", (validation, rule.id))
        self.conn.commit()

    def set_rule_status(self, rule_db_id: int, status: str, actor: str = "") -> bool:
        """Accept or re-enable a rule ("validated"), or retire / reject it ("rejected"). Only a rule
        that passed validation can be validated: a person can switch a rule off, or accept one the
        breadth check flagged ("review"), but never vouch for one that failed."""
        if status not in ("validated", "rejected", "review"):
            raise ValueError(f"invalid rule status: {status}")
        rule = self.get_rule(rule_db_id)
        if rule is None:
            return False
        if status in ("validated", "review") and not (rule.validation and rule.validation.passed):
            raise ValueError("only a rule that passed validation can be validated")
        if status == "review" and not (rule.validation.fixed_repo_matches > 0
                                       or rule.validation.corpus_matches > 0):
            raise ValueError("only a rule the breadth or noise check flagged can go back to review")
        self.conn.execute("UPDATE rules SET status = ?, reviewed_by = ?, reviewed_at = datetime('now') WHERE id = ?",
                          (status, actor, rule_db_id))
        self.conn.commit()
        return True

    def get_rule(self, rule_db_id: int) -> Rule | None:
        row = self.conn.execute("SELECT * FROM rules WHERE id = ?", (rule_db_id,)).fetchone()
        return _rule_from_row(row) if row else None

    def list_rules(self, status: str | None = None, advisory_id: str | None = None) -> list[Rule]:
        sql, args = "SELECT * FROM rules WHERE 1=1", []
        if status:
            sql += " AND status = ?"
            args.append(status)
        if advisory_id:
            sql += " AND advisory_id = ?"
            args.append(advisory_id)
        return [_rule_from_row(r) for r in self.conn.execute(sql + " ORDER BY id", args).fetchall()]

    # ---- findings ---------------------------------------------------------
    def save_finding(self, f: Finding) -> int | None:
        """Insert one finding; returns its id, or None if it was already known (see save_findings)."""
        return self.save_findings([f])[0]

    def save_findings(self, findings: list[Finding]) -> list[int | None]:
        """Store the findings of one scan; returns each one's new id, or None if it was known.

        "Known" means the same advisory flagged the same spot before, under any version of its
        rule. A known finding is not stored again; `f.status` is set to the stored status so a
        dismissed finding stays dismissed when a rule is regenerated.

        The spot is (target, path, line), but lines move when code is edited above a finding. So a
        finding with no row at its line is matched to an older row with the same snippet in the
        same file - as long as that row's line is not itself matched in this scan (two identical
        calls in one file stay two findings) - and the row is moved to the new line.
        """
        here = {(f.advisory_id, f.target, f.path, f.start_line) for f in findings}
        claimed: set[int] = set()
        out: list[int | None] = []
        for f in findings:
            row = self.conn.execute(
                "SELECT id, status FROM findings WHERE advisory_id = ? AND target = ? AND path = ?"
                " AND start_line = ? ORDER BY id LIMIT 1",
                (f.advisory_id, f.target, f.path, f.start_line),
            ).fetchone()
            if row is None and f.snippet.strip():
                candidates = self.conn.execute(
                    "SELECT id, status, start_line, snippet FROM findings WHERE advisory_id = ?"
                    " AND target = ? AND path = ? ORDER BY id",
                    (f.advisory_id, f.target, f.path),
                ).fetchall()
                row = next((c for c in candidates
                            if c["id"] not in claimed
                            and c["snippet"].strip() == f.snippet.strip()
                            and (f.advisory_id, f.target, f.path, c["start_line"]) not in here), None)
                if row is not None:
                    self.conn.execute(
                        "UPDATE findings SET start_line = ?, end_line = ? WHERE id = ?",
                        (f.start_line, f.end_line, row["id"]),
                    )
            if row is not None:
                if f.context:  # keep the surrounding code current for the dashboard
                    self.conn.execute("UPDATE findings SET context = ? WHERE id = ?", (f.context, row["id"]))
                claimed.add(row["id"])
                f.status = row["status"]
                out.append(None)
                continue
            cur = self.conn.execute(
                "INSERT OR IGNORE INTO findings (rule_db_id, advisory_id, target, path, start_line,"
                " end_line, snippet, context) VALUES (?,?,?,?,?,?,?,?)",
                (f.rule_db_id, f.advisory_id, f.target, f.path, f.start_line, f.end_line, f.snippet,
                 f.context),
            )
            if cur.rowcount == 0:
                out.append(None)
                continue
            f.id = cur.lastrowid
            claimed.add(f.id)
            out.append(f.id)
        self.conn.commit()
        return out

    def list_findings(self, status: str | None = None, advisory_id: str | None = None) -> list[Finding]:
        sql, args = "SELECT * FROM findings WHERE 1=1", []
        if status:
            sql += " AND status = ?"
            args.append(status)
        if advisory_id:
            sql += " AND advisory_id = ?"
            args.append(advisory_id)
        rows = self.conn.execute(sql + " ORDER BY id DESC", args).fetchall()
        return [_finding_from_row(r) for r in rows]

    def get_finding(self, finding_id: int) -> Finding | None:
        row = self.conn.execute("SELECT * FROM findings WHERE id = ?", (finding_id,)).fetchone()
        return _finding_from_row(row) if row else None

    def kv_items(self, prefix: str) -> dict[str, str]:
        rows = self.conn.execute("SELECT key, value FROM kv WHERE substr(key, 1, ?) = ?",
                                 (len(prefix), prefix)).fetchall()
        return {r["key"]: r["value"] for r in rows}

    def set_finding_status(self, finding_id: int, status: str, actor: str = "") -> bool:
        if status not in ("new", "confirmed", "dismissed"):
            raise ValueError(f"invalid status: {status}")
        cur = self.conn.execute(
            "UPDATE findings SET status = ?, triaged_by = ?, triaged_at = datetime('now') WHERE id = ?",
            (status, actor, finding_id))
        self.conn.commit()
        return cur.rowcount == 1

    def triage_info(self, finding_id: int) -> tuple[str, str]:
        """(who, when) last changed a finding's status from the dashboard ('' if nobody)."""
        row = self.conn.execute("SELECT triaged_by, triaged_at FROM findings WHERE id = ?", (finding_id,)).fetchone()
        return (row["triaged_by"], row["triaged_at"]) if row else ("", "")

    # ---- dashboard accounts and sessions ----------------------------------
    def count_users(self) -> int:
        return self.conn.execute("SELECT count(*) FROM users").fetchone()[0]

    def add_user(self, username: str, password_hash: str) -> int:
        try:
            cur = self.conn.execute("INSERT INTO users (username, password_hash) VALUES (?, ?)",
                                    (username, password_hash))
        except sqlite3.IntegrityError:
            raise ValueError(f"account {username!r} already exists") from None
        self.conn.commit()
        return cur.lastrowid

    def get_user(self, username: str) -> sqlite3.Row | None:
        return self.conn.execute("SELECT * FROM users WHERE username = ?", (username,)).fetchone()

    def list_users(self) -> list[sqlite3.Row]:
        return self.conn.execute("SELECT id, username, created_at, last_login_at FROM users ORDER BY username").fetchall()

    def update_password_hash(self, user_id: int, password_hash: str) -> None:
        """Store a re-hash with stronger settings (same password, so sessions stay)."""
        self.conn.execute("UPDATE users SET password_hash = ? WHERE id = ?", (password_hash, user_id))
        self.conn.commit()

    def set_password(self, username: str, password_hash: str) -> bool:
        user = self.get_user(username)
        if user is None:
            return False
        self.conn.execute("UPDATE users SET password_hash = ? WHERE id = ?", (password_hash, user["id"]))
        self.conn.execute("DELETE FROM sessions WHERE user_id = ?", (user["id"],))  # sign out everywhere
        self.conn.commit()
        return True

    def remove_user(self, username: str) -> bool:
        cur = self.conn.execute("DELETE FROM users WHERE username = ?", (username,))
        self.conn.commit()
        return cur.rowcount == 1

    def create_session(self, user_id: int, token_hash: str) -> None:
        self.conn.execute("INSERT INTO sessions (token_hash, user_id) VALUES (?, ?)", (token_hash, user_id))
        self.conn.execute("UPDATE users SET last_login_at = datetime('now') WHERE id = ?", (user_id,))
        self.conn.commit()

    def session_user(self, token_hash: str, idle_minutes: int, max_hours: int) -> str | None:
        """Username for a live session (and refresh its idle timer); None if unknown or expired.
        Expired sessions are deleted here, so the limits hold whatever the browser keeps."""
        self.conn.execute(
            "DELETE FROM sessions WHERE last_seen_at < datetime('now', ?) OR created_at < datetime('now', ?)",
            (f"-{idle_minutes} minutes", f"-{max_hours} hours"))
        row = self.conn.execute(
            "SELECT u.username FROM sessions s JOIN users u ON u.id = s.user_id WHERE s.token_hash = ?",
            (token_hash,)).fetchone()
        if row is not None:
            self.conn.execute("UPDATE sessions SET last_seen_at = datetime('now') WHERE token_hash = ?", (token_hash,))
        self.conn.commit()
        return row["username"] if row else None

    def delete_session(self, token_hash: str) -> None:
        self.conn.execute("DELETE FROM sessions WHERE token_hash = ?", (token_hash,))
        self.conn.commit()

    # ---- key/value (watcher cursor etc.) ----------------------------------
    def get_kv(self, key: str) -> str | None:
        row = self.conn.execute("SELECT value FROM kv WHERE key = ?", (key,)).fetchone()
        return row["value"] if row else None

    def set_kv(self, key: str, value: str) -> None:
        self.conn.execute("INSERT OR REPLACE INTO kv (key, value) VALUES (?,?)", (key, value))
        self.conn.commit()


def _advisory_from_json(data: str) -> Advisory:
    d = json.loads(data)
    d["fix_commits"] = [FixCommit(**c) for c in d.get("fix_commits", [])]
    return Advisory(**d)


def _rule_from_row(row: sqlite3.Row) -> Rule:
    validation = ValidationResult(**json.loads(row["validation"])) if row["validation"] else None
    return Rule(
        id=row["id"], advisory_id=row["advisory_id"], rule_id=row["rule_id"], language=row["language"],
        yaml=row["yaml"], status=row["status"], rounds=row["rounds"], explanation=row["explanation"],
        validation=validation, commit_url=row["commit_url"] or "", created_at=row["created_at"] or "",
    )


def _finding_from_row(row: sqlite3.Row) -> Finding:
    return Finding(
        id=row["id"], rule_db_id=row["rule_db_id"], advisory_id=row["advisory_id"], target=row["target"],
        path=row["path"], start_line=row["start_line"], end_line=row["end_line"], snippet=row["snippet"],
        status=row["status"], created_at=row["created_at"] or "", context=row["context"] or "",
    )
