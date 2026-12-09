"""Noise check: run rules over a corpus of popular, well-maintained projects.

A validated rule says "this finds the bug in the project it was learned from". It says nothing
about how often it fires elsewhere. Clean, widely used code is the cheapest stand-in for "places
the bug is not", so matches there are a precision signal: either a real variant in a famous
project (rare, worth reporting) or, much more often, a rule that is too broad.
"""

from __future__ import annotations

import logging
import re
from dataclasses import dataclass, field
from pathlib import Path

from .config import Settings
from .db import Store
from .models import Rule
from .scan import checkout_for_breadth, scan_path

log = logging.getLogger("aftershock")

# Pinned release tags, so results are reproducible. None of these projects is in the benchmark set.
DEFAULT_CORPUS = [
    "psf/requests@v2.32.3",
    "pallets/flask@3.0.3",
    "encode/httpx@0.27.2",
    "pallets/click@8.1.7",
    "axios/axios@v1.7.7",
    "moment/moment@2.30.1",
    "jquery/jquery@3.7.1",
    "colinhacks/zod@v3.23.8",
    "spf13/cobra@v1.8.1",
    "go-chi/chi@v5.1.0",
    "google/gson@gson-parent-2.11.0",
    "apache/commons-lang@rel/commons-lang-3.17.0",
]
MAX_LOCATIONS = 10

# Folders that are not the project's own library code: tests, examples, docs, bundled third-party
# code and build output (a copy of src). Matches there say little about a rule's precision.
DEFAULT_SKIP_DIRS = frozenset({
    "test", "tests", "__tests__", "testing", "spec", "specs", "fixtures",
    "example", "examples", "demo", "demos", "docs", "doc", "benchmark", "benchmarks",
    "external", "vendor", "vendored", "third_party", "thirdparty", "node_modules",
    "dist", "build", "testdata",
})
# Test files that live next to the code they test (Go, Java, JS/TS, Python conventions).
TEST_FILE = re.compile(r"(?:_test\.(?:go|py)|\.(?:test|spec)\.[jt]sx?|[a-z0-9](?:Tests?|IT)\.java)$")


def parse_entry(line: str) -> tuple[str, list[str]]:
    """'owner/repo@tag [exclude=path,path]' -> (target, path prefixes to ignore)."""
    target, *options = line.split()
    excludes: list[str] = []
    for opt in options:
        key, _, value = opt.partition("=")
        if key != "exclude" or not value:
            raise ValueError(f"unknown corpus option {opt!r} (expected exclude=path,path)")
        excludes += [v.strip().strip("/").replace("\\", "/") for v in value.split(",") if v.strip().strip("/")]
    return target, excludes


def ignored(path: str, excludes: list[str], skip_defaults: bool) -> bool:
    """Is this repository-relative path outside the library code we want to measure?"""
    norm = path.replace("\\", "/").strip("/")
    if any(norm == e or norm.startswith(e + "/") for e in excludes):
        return True
    if not skip_defaults:
        return False
    parts = norm.split("/")
    return any(part.lower() in DEFAULT_SKIP_DIRS for part in parts[:-1]) or bool(TEST_FILE.search(parts[-1]))


@dataclass
class NoiseReport:
    matches: dict[int, list[str]] = field(default_factory=dict)  # rule db id -> "repo:path:line"
    scanned: list[str] = field(default_factory=list)
    errors: dict[str, str] = field(default_factory=dict)  # corpus entry -> why it was skipped
    ignored: int = 0  # matches in tests, examples, docs, vendored or built code (not counted)

    def count(self, rule_id: int) -> int:
        return len(self.matches.get(rule_id, []))


def apply_noise(store: Store, rules: list[Rule], report: NoiseReport, hold: bool = True,
                released: list[Rule] | None = None) -> list[Rule]:
    """Record the noise check on each rule and, with `hold`, move active rules that newly fire in
    clean code to "review" (kept out of scans and the rule pack until a person accepts them).

    "Newly": a rule a person already accepted with the same kind of evidence (corpus matches seen
    on an earlier run) is not held again. A rule that was held only for clean-code matches that
    are now gone is put back into use and appended to `released`. Returns the rules held."""
    held = []
    released = released if released is not None else []
    if not report.scanned:
        return held  # nothing was checked: keep what we knew
    for rule in rules:
        v = rule.validation
        if v is None or rule.id is None:
            continue
        before = v.corpus_matches
        v.corpus_matches = report.count(rule.id)
        v.corpus_locations = report.matches.get(rule.id, [])[:MAX_LOCATIONS]
        v.corpus_projects = len(report.scanned)
        store.update_validation(rule)
        if hold and rule.status == "validated" and v.corpus_matches > 0 and before <= 0:
            store.set_rule_status(rule.id, "review")
            rule.status = "review"
            held.append(rule)
        elif (hold and rule.status == "review" and before > 0 and v.corpus_matches == 0
              and v.fixed_repo_matches <= 0):
            # It was held only for clean-code matches, and those are gone (e.g. they were in test
            # code that is now ignored): nothing flags it any more, so it goes back into use.
            store.set_rule_status(rule.id, "validated")
            rule.status = "validated"
            released.append(rule)
    return held


def load_corpus(path: Path | None) -> list[str]:
    if path is None:
        return list(DEFAULT_CORPUS)
    lines = Path(path).read_text(encoding="utf-8").splitlines()
    return [ln.split("#", 1)[0].strip() for ln in lines if ln.split("#", 1)[0].strip()]


def noise_check(rules: list[Rule], corpus: list[str], settings: Settings,
                skip_defaults: bool = True) -> NoiseReport:
    """Run every rule over every corpus project (one sparse checkout per project). Matches in
    test / example / docs / vendored / built code (DEFAULT_SKIP_DIRS, unless skip_defaults is
    False) and under an entry's exclude= paths are not counted, only tallied in `ignored`."""
    report = NoiseReport()
    rules = [r for r in rules if r.id is not None and r.yaml]
    languages = sorted({r.language for r in rules if r.language})
    if not rules or not languages:
        return report
    for line in corpus:
        entry = line.split()[0] if line.split() else line
        try:
            entry, excludes = parse_entry(line)
            slug, _, ref = entry.partition("@")
            owner, _, repo = slug.partition("/")
            if not (owner and repo and ref):
                raise ValueError("expected owner/repo@tag")
            root = checkout_for_breadth(owner, repo, ref, settings.cache_dir, languages)
            found = scan_path(root, entry, rules, store=None, exclude=[root / ".git"])
        except Exception as e:  # one bad project must not stop the others
            report.errors[entry] = str(e)[:200]
            log.warning("noise check skipped %s: %s", entry, e)
            continue
        report.scanned.append(entry)
        for f in found:
            if ignored(f.path, excludes, skip_defaults):
                report.ignored += 1
                continue
            report.matches.setdefault(f.rule_db_id, []).append(f"{entry}:{f.path}:{f.start_line}")
    return report
