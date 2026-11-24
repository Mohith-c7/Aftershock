"""SQLite persistence. Small and explicit: one function per query the app needs."""

from __future__ import annotations

import json
import sqlite3
from dataclasses import asdict
from pathlib import Path

from .models import Advisory, Finding, FixCommit, Rule, ValidationResult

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
    status      TEXT NOT NULL,           -- draft | validated | rejected
    rounds      INTEGER NOT NULL DEFAULT 0,
    explanation TEXT NOT NULL DEFAULT '',
    validation  TEXT,                    -- ValidationResult as JSON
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
    status      TEXT NOT NULL DEFAULT 'new',  -- new | confirmed | dismissed
    created_at  TEXT NOT NULL DEFAULT (datetime('now')),
    UNIQUE (rule_db_id, target, path, start_line)
);
CREATE TABLE IF NOT EXISTS kv (
    key   TEXT PRIMARY KEY,
    value TEXT NOT NULL
);
"""


class Store:
    def __init__(self, path: Path | str):
        self.conn = sqlite3.connect(str(path))
        self.conn.row_factory = sqlite3.Row
        self.conn.executescript(SCHEMA)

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
        row = self.conn.execute(
            "SELECT data FROM advisories WHERE id = ? OR data LIKE ?",
            (adv_id, f'%"{adv_id}"%'),
        ).fetchone()
        return _advisory_from_json(row["data"]) if row else None

    def list_advisories(self) -> list[Advisory]:
        rows = self.conn.execute("SELECT data FROM advisories ORDER BY modified DESC").fetchall()
        return [_advisory_from_json(r["data"]) for r in rows]

    # ---- rules ------------------------------------------------------------
    def save_rule(self, rule: Rule) -> int:
        validation = json.dumps(asdict(rule.validation)) if rule.validation else None
        cur = self.conn.execute(
            "INSERT INTO rules (advisory_id, rule_id, language, yaml, status, rounds, explanation, validation)"
            " VALUES (?,?,?,?,?,?,?,?)",
            (rule.advisory_id, rule.rule_id, rule.language, rule.yaml, rule.status,
             rule.rounds, rule.explanation, validation),
        )
        self.conn.commit()
        rule.id = cur.lastrowid
        return rule.id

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
        """Insert a finding; returns its id, or None if it was already known.

        "Known" means the same advisory flagged the same spot before, under any version of its
        rule. A known finding is not stored again; `f.status` is set to the stored status so a
        dismissed finding stays dismissed when a rule is regenerated.
        """
        row = self.conn.execute(
            "SELECT status FROM findings WHERE advisory_id = ? AND target = ? AND path = ? AND start_line = ?"
            " ORDER BY id LIMIT 1",
            (f.advisory_id, f.target, f.path, f.start_line),
        ).fetchone()
        if row:
            f.status = row["status"]
            return None
        cur = self.conn.execute(
            "INSERT OR IGNORE INTO findings (rule_db_id, advisory_id, target, path, start_line, end_line, snippet)"
            " VALUES (?,?,?,?,?,?,?)",
            (f.rule_db_id, f.advisory_id, f.target, f.path, f.start_line, f.end_line, f.snippet),
        )
        self.conn.commit()
        if cur.rowcount == 0:
            return None
        f.id = cur.lastrowid
        return f.id

    def list_findings(self, status: str | None = None) -> list[Finding]:
        sql, args = "SELECT * FROM findings", []
        if status:
            sql += " WHERE status = ?"
            args.append(status)
        rows = self.conn.execute(sql + " ORDER BY id DESC", args).fetchall()
        return [_finding_from_row(r) for r in rows]

    def set_finding_status(self, finding_id: int, status: str) -> bool:
        if status not in ("new", "confirmed", "dismissed"):
            raise ValueError(f"invalid status: {status}")
        cur = self.conn.execute("UPDATE findings SET status = ? WHERE id = ?", (status, finding_id))
        self.conn.commit()
        return cur.rowcount == 1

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
        validation=validation,
    )


def _finding_from_row(row: sqlite3.Row) -> Finding:
    return Finding(
        id=row["id"], rule_db_id=row["rule_db_id"], advisory_id=row["advisory_id"], target=row["target"],
        path=row["path"], start_line=row["start_line"], end_line=row["end_line"], snippet=row["snippet"],
        status=row["status"],
    )
