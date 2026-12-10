"""SQLite persistence. Small and explicit: one function per query the app needs."""

from __future__ import annotations

import json
import sqlite3
from dataclasses import asdict
from pathlib import Path

from .auth import ROLES
from .models import Advisory, Finding, FixCommit, Rule, ValidationResult

SCHEMA_VERSION = 6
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
    superseded_by INTEGER,               -- the newer version that replaced this one (NULL: not replaced)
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
CREATE INDEX IF NOT EXISTS findings_by_status ON findings(status);
CREATE INDEX IF NOT EXISTS findings_by_advisory ON findings(advisory_id);
CREATE TABLE IF NOT EXISTS kv (
    key   TEXT PRIMARY KEY,
    value TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS users (
    id            INTEGER PRIMARY KEY AUTOINCREMENT,
    username      TEXT NOT NULL UNIQUE COLLATE NOCASE,
    password_hash TEXT NOT NULL,             -- scrypt, see auth.py
    role          TEXT NOT NULL DEFAULT 'viewer',  -- viewer | triager | admin, see auth.ROLES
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
        self.conn.create_function("pylower", 1, _lower, deterministic=True)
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
        if version < 6:
            # v6: roles. Accounts made before roles existed could do everything: they stay admins.
            if "role" not in {r["name"] for r in self.conn.execute("PRAGMA table_info(users)")}:
                # Same default as a new database (least privilege) for any later insert; only the
                # accounts that exist now are made admins.
                self.conn.execute("ALTER TABLE users ADD COLUMN role TEXT NOT NULL DEFAULT 'viewer'")
                self.conn.execute("UPDATE users SET role = 'admin'")
            # v6: rule versions. Until now the newest validated rule per (advisory, rule id) silently
            # won; record that as "superseded by" so every older version says what replaced it.
            if "superseded_by" not in {r["name"] for r in self.conn.execute("PRAGMA table_info(rules)")}:
                self.conn.execute("ALTER TABLE rules ADD COLUMN superseded_by INTEGER")
            self.conn.execute(
                "UPDATE rules SET superseded_by = (SELECT max(n.id) FROM rules n WHERE n.advisory_id = rules.advisory_id"
                " AND n.rule_id = rules.rule_id AND n.status = 'validated')"
                " WHERE superseded_by IS NULL AND id < (SELECT max(n.id) FROM rules n"
                " WHERE n.advisory_id = rules.advisory_id AND n.rule_id = rules.rule_id AND n.status = 'validated')"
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
        rule.id = cur.lastrowid
        if rule.status == "validated":
            self._make_active(rule.id)
        self.conn.commit()
        return rule.id

    def _make_active(self, rule_db_id: int) -> None:
        """Make this rule the one active version (no commit). Every other version of it - same
        advisory and rule id - that is not yet replaced is now replaced by it: older versions of
        any status, and any other active version. So at most one version per (advisory, rule id)
        is ever active. A *newer* version waiting for review is left alone: it is still a
        candidate a person has to look at, and accepting it later replaces this one. A rule this
        one was replaced by is replaced back (undoing `replace_rule`)."""
        rule = self.get_rule(rule_db_id)
        # The whole version group, read before this rule's own link is cleared: it includes rules
        # with other ids joined by replace_rule, in either direction.
        group = [r.id for r in self.rule_versions(rule) if r.id != rule_db_id]
        self.conn.execute("UPDATE rules SET superseded_by = NULL WHERE id = ?", (rule_db_id,))
        self.conn.execute(
            "UPDATE rules SET superseded_by = ? WHERE advisory_id = ? AND rule_id = ? AND id != ?"
            " AND superseded_by IS NULL AND (id < ? OR status = 'validated')",
            (rule_db_id, rule.advisory_id, rule.rule_id, rule_db_id, rule_db_id))
        for other in group:  # any other active version in the group, whatever its rule id
            self.conn.execute("UPDATE rules SET superseded_by = ? WHERE id = ? AND superseded_by IS NULL"
                              " AND status = 'validated'", (rule_db_id, other))

    def update_validation(self, rule: Rule) -> None:
        """Store a rule's (extended) validation result after the fact, e.g. the breadth check."""
        validation = json.dumps(asdict(rule.validation)) if rule.validation else None
        self.conn.execute("UPDATE rules SET validation = ? WHERE id = ?", (validation, rule.id))
        self.conn.commit()

    def set_rule_status(self, rule_db_id: int, status: str, actor: str = "",
                        reactivate: int | None = None) -> bool:
        """Accept, re-enable or restore a rule ("validated"), or retire / reject it ("rejected").
        Only a rule that passed validation can be validated: a person can switch a rule off, or
        accept one the breadth check flagged ("review"), but never vouch for one that failed.
        Validating a rule makes it the active version: the version it replaces (or that replaced
        it) is marked superseded, see _make_active. `reactivate` (undo only): when this active rule
        is switched off, make that version - one this rule replaced - active again, as it was
        before. Never automatic: when noise-check holds a rule, an older, unchecked version must not
        quietly take its place."""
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
        if status == "review" and rule.superseded_by is not None:
            raise ValueError(f"rule #{rule_db_id} was replaced by #{rule.superseded_by}; restore it instead")
        if reactivate is not None and status != "validated" and rule.active:
            self.conn.execute("UPDATE rules SET superseded_by = NULL WHERE id = ? AND superseded_by = ?"
                              " AND status = 'validated'", (reactivate, rule_db_id))
        self.conn.execute("UPDATE rules SET status = ?, reviewed_by = ?, reviewed_at = datetime('now') WHERE id = ?",
                          (status, actor, rule_db_id))
        if status == "validated":
            self._make_active(rule_db_id)
        self.conn.commit()
        return True

    def replace_rule(self, old_id: int, new_id: int, actor: str = "") -> None:
        """Record that rule `new_id` replaces `old_id` (two rules for one advisory whose rule ids
        differ, e.g. a regenerated rule that got a new name). The old one stops being used. Undo it
        by restoring the old rule (set_rule_status validated)."""
        old, new = self.get_rule(old_id), self.get_rule(new_id)
        if old is None or new is None:
            raise ValueError(f"no rule #{old_id if old is None else new_id}")
        if old_id == new_id:
            raise ValueError("a rule cannot replace itself")
        if old.advisory_id != new.advisory_id:
            raise ValueError(f"#{new_id} is for {new.advisory_id}, #{old_id} for {old.advisory_id}: "
                             "only versions of one advisory's rule can replace each other")
        if not new.active:
            raise ValueError(f"#{new_id} is not an active rule; only an active rule can replace another")
        if old.superseded_by is not None:
            raise ValueError(f"#{old_id} was already replaced by #{old.superseded_by}")
        self.conn.execute("UPDATE rules SET superseded_by = ?, reviewed_by = ?, reviewed_at = datetime('now')"
                          " WHERE id = ?", (new_id, actor, old_id))
        self.conn.commit()

    def rule_versions(self, rule: Rule) -> list[Rule]:
        """Every version of a rule, oldest first: the rules of the same advisory with the same rule
        id, plus any rule linked to one of them by "replaced by" (whatever its rule id)."""
        same = self.list_rules(advisory_id=rule.advisory_id)
        group = {r.id for r in same if r.rule_id == rule.rule_id}
        changed = True
        while changed:  # follow "replaced by" links in both directions; advisories have few rules
            changed = False
            for r in same:
                if r.id not in group and (r.superseded_by in group):
                    group.add(r.id)
                    changed = True
                elif r.id in group and r.superseded_by is not None and r.superseded_by not in group:
                    group.add(r.superseded_by)
                    changed = True
        return [r for r in same if r.id in group]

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

    def active_rules(self, advisory_id: str | None = None) -> list[Rule]:
        """The rules scans, the watcher and the rule pack use: validated and not replaced."""
        return [r for r in self.list_rules(status="validated", advisory_id=advisory_id) if r.active]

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

    # ---- dashboard queries: filter, sort, count and page in SQL ----------
    # The dashboard never loads whole tables into Python: SQLite counts, sorts and returns one page
    # (OWASP API4, unrestricted resource consumption). Search is a plain substring match
    # (instr, never LIKE, so "%" and "_" are literal) on Python-lowercased text.

    def finding_counts(self, advisory_id: str | None = None, q: str = "") -> dict[str, int]:
        """{status: count} of findings: all of them, one advisory's, or the ones a search matches
        (`q` as in query_findings)."""
        where, args = ["1=1"], []
        if advisory_id:
            where.append("f.advisory_id = ?")
            args.append(advisory_id)
        if q.strip():
            where.append(_FINDING_SEARCH)
            args.append(q.strip().lower())
        sql = ("SELECT f.status, count(*) AS n FROM findings f LEFT JOIN advisories a ON a.id = f.advisory_id"
               f" WHERE {' AND '.join(where)} GROUP BY f.status")
        return {r["status"]: r["n"] for r in self.conn.execute(sql, args)}

    def count_targets(self, status: str) -> int:
        """How many scanned projects have a finding with this status."""
        return self.conn.execute("SELECT count(DISTINCT target) FROM findings WHERE status = ?",
                                 (status,)).fetchone()[0]

    def triage_neighbours(self, finding_id: int) -> tuple[int, int, int | None, int | None]:
        """Where a finding sits among the findings to triage, in the Findings page's default order
        (worst severity first, then newest): (position from 1, how many are in that order, the id
        before it, the id after it). A finding that is already triaged is placed where it would
        sit, so "after it" is the next one to triage. (0, 0, None, None) if it does not exist."""
        over = f"OVER (ORDER BY {_SEVERITY_RANK} ASC, f.id DESC)"
        row = self.conn.execute(
            f"SELECT pos, total, before, after FROM (SELECT f.id AS id, row_number() {over} AS pos,"
            f" count(*) OVER () AS total, lag(f.id) {over} AS before, lead(f.id) {over} AS after"
            " FROM findings f LEFT JOIN advisories a ON a.id = f.advisory_id"
            " WHERE f.status = 'new' OR f.id = ?) WHERE id = ?", (finding_id, finding_id)).fetchone()
        return (row["pos"], row["total"], row["before"], row["after"]) if row else (0, 0, None, None)

    def count_findings(self, status: str | None = None, rule_db_id: int | None = None) -> int:
        sql, args = "SELECT count(*) FROM findings WHERE 1=1", []
        if status:
            sql += " AND status = ?"
            args.append(status)
        if rule_db_id is not None:
            sql += " AND rule_db_id = ?"
            args.append(rule_db_id)
        return self.conn.execute(sql, args).fetchone()[0]

    def query_findings(self, status: str | None = None, q: str = "", sort: str = "severity",
                       advisory_id: str | None = None, exclude_id: int | None = None,
                       limit: int = 50, offset: int = 0) -> tuple[list[Finding], int]:
        """One page of findings and the number that match. `q` searches the advisory id, target,
        path, code and the advisory's package and summary; `sort` is severity (worst first, then
        newest), newest or oldest."""
        where, args = ["1=1"], []
        if status:
            where.append("f.status = ?")
            args.append(status)
        if advisory_id:
            where.append("f.advisory_id = ?")
            args.append(advisory_id)
        if exclude_id is not None:
            where.append("f.id != ?")
            args.append(exclude_id)
        if q.strip():
            where.append(_FINDING_SEARCH)
            args.append(q.strip().lower())
        order = {"newest": "f.id DESC", "oldest": "f.id ASC"}.get(sort, f"{_SEVERITY_RANK} ASC, f.id DESC")
        base = f"FROM findings f LEFT JOIN advisories a ON a.id = f.advisory_id WHERE {' AND '.join(where)}"
        total = self.conn.execute(f"SELECT count(*) {base}", args).fetchone()[0]
        rows = self.conn.execute(f"SELECT f.* {base} ORDER BY {order} LIMIT ? OFFSET ?",
                                 [*args, max(0, limit), max(0, offset)]).fetchall()
        return [_finding_from_row(r) for r in rows], total

    def count_advisories(self) -> int:
        return self.conn.execute("SELECT count(*) FROM advisories").fetchone()[0]

    def get_advisories(self, ids: list[str] | set[str]) -> dict[str, Advisory]:
        """The stored advisories with these exact ids (missing ones are left out)."""
        ids = list(dict.fromkeys(i for i in ids if i))
        out: dict[str, Advisory] = {}
        for start in range(0, len(ids), 500):  # stay far below SQLite's bound-parameter limit
            chunk = ids[start:start + 500]
            marks = ",".join("?" * len(chunk))
            for r in self.conn.execute(f"SELECT data FROM advisories WHERE id IN ({marks})", chunk):
                adv = _advisory_from_json(r["data"])
                out[adv.id] = adv
        return out

    def query_advisories(self, q: str = "", limit: int = 50, offset: int = 0) -> tuple[list[Advisory], int]:
        """One page of advisories, worst severity first then by id, and the number that match.
        `q` searches the id, aliases, package and summary."""
        where, args = "", []
        if q.strip():
            where = ("WHERE instr(pylower(id || ' ' || coalesce(json_extract(data, '$.aliases'), '') || ' '"
                     " || coalesce(package, '') || ' ' || coalesce(json_extract(data, '$.summary'), '')), ?) > 0")
            args.append(q.strip().lower())
        total = self.conn.execute(f"SELECT count(*) FROM advisories a {where}", args).fetchone()[0]
        rows = self.conn.execute(f"SELECT data FROM advisories a {where} ORDER BY {_SEVERITY_RANK}, id"
                                 " LIMIT ? OFFSET ?", [*args, max(0, limit), max(0, offset)]).fetchall()
        return [_advisory_from_json(r["data"]) for r in rows], total

    def advisory_rule_states(self, ids: list[str]) -> dict[str, dict[str, int]]:
        """{advisory id: {rule state: count}} for these advisories (state as Rule.state)."""
        out: dict[str, dict[str, int]] = {}
        if not ids:
            return out
        marks = ",".join("?" * len(ids))
        for r in self.conn.execute(f"SELECT advisory_id, {_RULE_STATE} AS state, count(*) AS n FROM rules"
                                   f" WHERE advisory_id IN ({marks}) GROUP BY advisory_id, state", ids):
            out.setdefault(r["advisory_id"], {})[r["state"]] = r["n"]
        return out

    def open_findings_by_advisory(self, ids: list[str]) -> dict[str, int]:
        """{advisory id: findings not dismissed} for these advisories."""
        if not ids:
            return {}
        marks = ",".join("?" * len(ids))
        return {r["advisory_id"]: r["n"] for r in self.conn.execute(
            f"SELECT advisory_id, count(*) AS n FROM findings WHERE status != 'dismissed'"
            f" AND advisory_id IN ({marks}) GROUP BY advisory_id", ids)}

    def rule_state_counts(self, advisory_id: str | None = None) -> dict[str, int]:
        """{state: count} of rules, where state is Rule.state (superseded, or the status)."""
        sql, args = f"SELECT {_RULE_STATE} AS state, count(*) AS n FROM rules", []
        if advisory_id:
            sql += " WHERE advisory_id = ?"
            args.append(advisory_id)
        return {r["state"]: r["n"] for r in self.conn.execute(sql + " GROUP BY state", args)}

    def query_rules(self, state: str | None = None, advisory_id: str | None = None,
                    limit: int = 50, offset: int = 0) -> tuple[list[Rule], int]:
        """One page of rules, newest first, and the number that match. `state` is a status or
        "superseded"; a status means rules with that status that were not replaced."""
        where, args = ["1=1"], []
        if state:
            where.append(f"{_RULE_STATE} = ?")
            args.append(state)
        if advisory_id:
            where.append("advisory_id = ?")
            args.append(advisory_id)
        cond = " AND ".join(where)
        total = self.conn.execute(f"SELECT count(*) FROM rules WHERE {cond}", args).fetchone()[0]
        rows = self.conn.execute(f"SELECT * FROM rules WHERE {cond} ORDER BY id DESC LIMIT ? OFFSET ?",
                                 [*args, max(0, limit), max(0, offset)]).fetchall()
        return [_rule_from_row(r) for r in rows], total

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

    def add_user(self, username: str, password_hash: str, role: str = "viewer") -> int:
        if role not in ROLES:
            raise ValueError(f"unknown role {role!r} (one of: {', '.join(ROLES)})")
        try:
            cur = self.conn.execute("INSERT INTO users (username, password_hash, role) VALUES (?, ?, ?)",
                                    (username, password_hash, role))
        except sqlite3.IntegrityError:
            raise ValueError(f"account {username!r} already exists") from None
        self.conn.commit()
        return cur.lastrowid

    def get_user(self, username: str) -> sqlite3.Row | None:
        return self.conn.execute("SELECT * FROM users WHERE username = ?", (username,)).fetchone()

    def list_users(self) -> list[sqlite3.Row]:
        return self.conn.execute(
            "SELECT id, username, role, created_at, last_login_at FROM users ORDER BY username").fetchall()

    def set_role(self, username: str, role: str) -> bool:
        """Change an account's role. It applies to the account's open sessions at their next
        request (the role is read with the session, never stored in the cookie)."""
        if role not in ROLES:
            raise ValueError(f"unknown role {role!r} (one of: {', '.join(ROLES)})")
        cur = self.conn.execute("UPDATE users SET role = ? WHERE username = ?", (role, username))
        self.conn.commit()
        return cur.rowcount == 1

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
        """Username for a live session (and refresh its idle timer); None if unknown or expired."""
        account = self.session_account(token_hash, idle_minutes, max_hours)
        return account[0] if account else None

    def session_account(self, token_hash: str, idle_minutes: int, max_hours: int) -> tuple[str, str] | None:
        """(username, role) for a live session (and refresh its idle timer); None if unknown or
        expired. Expired sessions are deleted here, so the limits hold whatever the browser keeps."""
        self.conn.execute(
            "DELETE FROM sessions WHERE last_seen_at < datetime('now', ?) OR created_at < datetime('now', ?)",
            (f"-{idle_minutes} minutes", f"-{max_hours} hours"))
        row = self.conn.execute(
            "SELECT u.username, u.role FROM sessions s JOIN users u ON u.id = s.user_id WHERE s.token_hash = ?",
            (token_hash,)).fetchone()
        if row is not None:
            self.conn.execute("UPDATE sessions SET last_seen_at = datetime('now') WHERE token_hash = ?", (token_hash,))
        self.conn.commit()
        return (row["username"], row["role"]) if row else None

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


def _lower(value: object) -> str:
    """SQLite's lower() only folds ASCII; search must match Python's str.lower()."""
    return value.lower() if isinstance(value, str) else ""


# Fixed SQL fragments (no user input). Severity order matches the dashboard: unrated ones last.
_SEVERITY_RANK = ("(CASE upper(trim(coalesce(json_extract(a.data, '$.severity'), '')))"
                  " WHEN 'CRITICAL' THEN 0 WHEN 'HIGH' THEN 1 WHEN 'MODERATE' THEN 2 WHEN 'MEDIUM' THEN 2"
                  " WHEN 'LOW' THEN 3 ELSE 4 END)")
_RULE_STATE = "(CASE WHEN superseded_by IS NOT NULL THEN 'superseded' ELSE status END)"
_FINDING_SEARCH = ("instr(pylower(f.advisory_id || ' ' || f.target || ' ' || f.path || ' ' || f.snippet"
                   " || ' ' || coalesce(a.package, '') || ' ' || coalesce(json_extract(a.data, '$.summary'), '')),"
                   " ?) > 0")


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
        superseded_by=row["superseded_by"], reviewed_by=row["reviewed_by"] or "",
        reviewed_at=row["reviewed_at"] or "",
    )


def _finding_from_row(row: sqlite3.Row) -> Finding:
    return Finding(
        id=row["id"], rule_db_id=row["rule_db_id"], advisory_id=row["advisory_id"], target=row["target"],
        path=row["path"], start_line=row["start_line"], end_line=row["end_line"], snippet=row["snippet"],
        status=row["status"], created_at=row["created_at"] or "", context=row["context"] or "",
    )
