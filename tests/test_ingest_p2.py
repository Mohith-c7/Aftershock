"""Regression tests for audit items 16, 17 and 26 (ingest: commit URLs, dedupe, OSV, DB, patches)."""

import logging

import pytest

from aftershock import github
from aftershock.db import Store
from aftershock.models import Advisory, FixCommit
from aftershock.sources import (
    commits_from_urls,
    dedupe_commits,
    nvd,
    osv,
    parse_commit_url,
)

SHA = "0123456789abcdef0123456789abcdef01234567"


# --- 16: fix-commit URL extraction ---------------------------------------------------------


@pytest.mark.parametrize("url", [
    f"https://github.com/o/r/commit/{SHA}",
    f"https://github.com/o/r/commits/{SHA}",
    f"https://github.com/o/r/pull/12/commits/{SHA}",
    f"https://api.github.com/repos/o/r/commits/{SHA}",
    f"https://www.github.com/o/r/commit/{SHA}",
    f"http://github.com/o/r/commit/{SHA}",
    f"https://github.com/o/r/commit/{SHA}/",
    f"https://github.com/o/r/commit/{SHA}.patch",
    f"https://github.com/o/r/commit/{SHA}.diff",
    f"https://github.com/o/r/commit/{SHA}#diff-abc",
    f"https://github.com/o/r/commit/{SHA}?diff=split",
    f"https://github.com/o/r/pull/12/commits/{SHA}#diff-1",
    f"https://GitHub.com/O/R.git/commit/{SHA.upper()}",
    f"  https://github.com/o/r/commit/{SHA}  ",
])
def test_commit_url_accepted(url):
    assert parse_commit_url(url) == ("o", "r", SHA)


@pytest.mark.parametrize("url", [
    f"https://notgithub.com/o/r/commit/{SHA}",
    f"https://github.com.evil.example/o/r/commit/{SHA}",
    f"https://evil.example/github.com/o/r/commit/{SHA}",
    f"https://github.com@evil.example/o/r/commit/{SHA}",
    f"https://evil.example/?u=https://github.com/o/r/commit/{SHA}",
    "https://github.com/o/r/commit/abcdefg123456",  # non-hex
    "https://github.com/o/r/commit/abc12",  # too short
    f"https://github.com/o/r/commit/{SHA}0",  # 41 hex chars
    f"https://github.com/o/r/commit/{SHA}.evil",
    "https://github.com/o/r/pull/12",
    f"https://github.com/o/r/compare/{SHA[:7]}...{SHA[7:14]}",
    f"https://gitlab.gnome.org/o/r/-/commit/{SHA}",  # self-hosted forges are not fetched
    f"https://gitlab.com.evil.example/o/r/-/commit/{SHA}",
    f"https://bitbucket.org.evil.example/o/r/commits/{SHA}",
])
def test_commit_url_rejected(url):
    assert parse_commit_url(url) is None
    assert commits_from_urls([url], "osv") == []


def test_ignored_fix_like_refs_are_logged(caplog):
    urls = [
        f"https://github.com/o/r/compare/{SHA[:7]}...{SHA[7:14]}",
        f"https://gitlab.gnome.org/o/r/-/commit/{SHA}",
        f"https://git.example.org/o/r/commits/{SHA}",
        "https://example.com/advisory",  # not fix-like: not logged
    ]
    with caplog.at_level(logging.DEBUG, logger="aftershock"):
        assert commits_from_urls(urls, "osv") == []
    logged = caplog.text
    assert "compare" in logged and "gitlab.gnome.org" in logged and "git.example.org" in logged
    assert "example.com/advisory" not in logged


def test_nvd_uses_the_same_extraction():
    cve = {"references": [
        {"url": f"https://github.com/o/r/pull/7/commits/{SHA}"},
        {"url": f"https://notgithub.com/x/y/commit/{SHA}"},
    ]}
    assert nvd.commits_from_cve(cve) == [FixCommit("o", "r", SHA, "nvd")]


def test_osv_unsupported_git_range_is_dropped_and_logged(caplog):
    rec = {"id": "OSV-1", "affected": [{"ranges": [
        {"type": "GIT", "repo": "https://gitlab.gnome.org/x/y", "events": [{"fixed": SHA}]},
        {"type": "GIT", "repo": "https://notgithub.com/x/y", "events": [{"fixed": SHA}]},
        {"type": "GIT", "repo": "https://github.com.evil.example/x/y", "events": [{"fixed": SHA}]},
    ]}]}
    with caplog.at_level(logging.DEBUG, logger="aftershock"):
        assert osv.extract_fix_commits(rec) == []
    assert "gitlab.gnome.org/x/y" in caplog.text and "notgithub.com" in caplog.text


def test_osv_git_range_repo_shapes():
    rec = {"affected": [{"ranges": [
        {"type": "GIT", "repo": "git@github.com:A/B.git", "events": [{"fixed": SHA}]},
        {"type": "GIT", "repo": "https://www.github.com/c/d/", "events": [{"fixed": SHA}]},
    ]}]}
    assert [(c.owner, c.repo) for c in osv.extract_fix_commits(rec)] == [("a", "b"), ("c", "d")]


# --- 26: SHA dedupe ------------------------------------------------------------------------


def test_dedupe_keeps_distinct_shas_that_share_a_prefix():
    a, b = FixCommit("o", "r", "abcdef1"), FixCommit("o", "r", "abcdef1999999")
    assert dedupe_commits([a, b]) == [a, b]


def test_dedupe_merges_abbreviation_into_full_sha():
    short, full = FixCommit("o", "r", SHA[:7], "nvd"), FixCommit("o", "r", SHA, "osv")
    assert dedupe_commits([short, full]) == [FixCommit("o", "r", SHA, "nvd")]  # first-seen source
    assert dedupe_commits([full, short]) == [full]


def test_dedupe_does_not_merge_too_short_or_other_repo_or_ambiguous():
    assert len(dedupe_commits([FixCommit("o", "r", SHA[:6]), FixCommit("o", "r", SHA)])) == 2
    assert len(dedupe_commits([FixCommit("o", "x", SHA[:7]), FixCommit("o", "r", SHA)])) == 2
    other = SHA[:7] + "f" * 33  # a second full sha with the same 7-char prefix
    commits = [FixCommit("o", "r", SHA[:7]), FixCommit("o", "r", SHA), FixCommit("o", "r", other)]
    assert [c.sha for c in dedupe_commits(commits)] == [SHA[:7], SHA, other]


def test_dedupe_merges_several_abbreviations_and_exact_duplicates():
    commits = [FixCommit("o", "r", SHA[:7]), FixCommit("o", "r", SHA[:10]),
               FixCommit("o", "r", SHA), FixCommit("o", "r", SHA)]
    assert [c.sha for c in dedupe_commits(commits)] == [SHA]


# --- 26: multi-package OSV advisories ------------------------------------------------------


def test_parse_record_reads_all_affected_entries():
    other = "f" * 40
    rec = {
        "id": "GHSA-aaaa-bbbb-cccc",
        "affected": [
            {"package": {"ecosystem": "PyPI", "name": "first"}},
            {"package": {"ecosystem": "PyPI", "name": "second"},
             "ranges": [{"type": "GIT", "repo": "https://github.com/o/second",
                         "events": [{"introduced": "0"}, {"fixed": SHA}]}]},
            {"package": {"ecosystem": "npm", "name": "third"},
             "ranges": [{"type": "GIT", "repo": "https://github.com/o/third",
                         "events": [{"fixed": other}]}]},
        ],
    }
    adv = osv.parse_record(rec)
    assert (adv.ecosystem, adv.package) == ("PyPI", "first")
    assert [(c.repo, c.sha) for c in adv.fix_commits] == [("second", SHA), ("third", other)]


def test_parse_record_package_skips_entries_without_package():
    rec = {"id": "X", "affected": [
        {"ranges": [{"type": "GIT", "repo": "https://github.com/o/r", "events": [{"fixed": SHA}]}]},
        "garbage",
        {"package": {"ecosystem": "npm", "name": "pkg"}},
    ]}
    adv = osv.parse_record(rec)
    assert (adv.ecosystem, adv.package) == ("npm", "pkg")
    assert [c.sha for c in adv.fix_commits] == [SHA]


# --- 17: Store.get_advisory ----------------------------------------------------------------


def test_get_advisory_prefers_exact_id_over_text_mention(tmp_path):
    s = Store(tmp_path / "t.db")
    # saved first (lower rowid) and mentions the other id inside its text
    s.save_advisory(Advisory(id="GHSA-aaaa", summary='see "CVE-2024-1"', details='"GHSA-zzzz"'))
    s.save_advisory(Advisory(id="GHSA-zzzz", aliases=["CVE-2024-1"]))
    assert s.get_advisory("GHSA-zzzz").id == "GHSA-zzzz"
    assert s.get_advisory("CVE-2024-1").id == "GHSA-zzzz"
    s.close()


def test_get_advisory_has_no_wildcards(tmp_path):
    s = Store(tmp_path / "t.db")
    s.save_advisory(Advisory(id="GHSA-abcd", aliases=["CVE-2024-12345"]))
    for probe in ("%", "_", "GHSA-%", "CVE-2024-1234_", "CVE-2024-%", "", "GHSA"):
        assert s.get_advisory(probe) is None, probe
    s.close()


def test_get_advisory_alias_only_matches_exact_alias(tmp_path):
    s = Store(tmp_path / "t.db")
    s.save_advisory(Advisory(id="GHSA-only", summary="mentions CVE-2024-9 in text",
                             details='quoted "CVE-2024-9" too'))
    assert s.get_advisory("CVE-2024-9") is None
    s.save_advisory(Advisory(id="GHSA-real", aliases=["CVE-2024-9"]))
    assert s.get_advisory("cve-2024-9").id == "GHSA-real"  # case-insensitive alias match
    assert s.get_advisory("ghsa-real").id == "GHSA-real"
    s.close()


# --- 26: git C-quoted paths and RFC 2047 subjects ------------------------------------------


QUOTED_PATCH = r'''From 1111111111111111111111111111111111111111 Mon Sep 17 00:00:00 2001
From: A <a@example.com>
Subject: [PATCH] =?UTF-8?q?Fix=20caf=C3=A9=20handling?=
 =?UTF-8?q?=20=E2=80=94=20na=C3=AFve?=

Body.
---
diff --git "a/caf\303\251.py" "b/caf\303\251.py"
index 1..2 100644
--- "a/caf\303\251.py"
+++ "b/caf\303\251.py"
@@ -1 +1 @@
-x = 1
+x = 2
diff --git a/plain.py "b/new \"q\"\tname.py"
similarity index 90%
rename from plain.py
rename to "new \"q\"\tname.py"
index 1..2 100644
--- a/plain.py
+++ "b/new \"q\"\tname.py"
@@ -1 +1 @@
-y = 1
+y = 2
diff --git "a/\303\274ber/old.py" "b/\303\274ber/neu.py"
similarity index 90%
rename from "\303\274ber/old.py"
rename to "\303\274ber/neu.py"
index 1..2 100644
--- "a/\303\274ber/old.py"
+++ "b/\303\274ber/neu.py"
@@ -1 +1 @@
-z = 1
+z = 2
diff --git "a/gone\\x.py" "b/gone\\x.py"
deleted file mode 100644
index 2..0000000
--- "a/gone\\x.py"
+++ /dev/null
@@ -1 +0,0 @@
-w = 1
'''


def test_parse_patch_unquotes_c_quoted_paths():
    _, diffs = github.parse_patch(QUOTED_PATCH)
    assert set(diffs) == {"café.py", 'new "q"\tname.py', "über/neu.py", "gone\\x.py"}
    metas = {m.path: m for m, _ in github._parse(QUOTED_PATCH)[1]}
    assert metas["über/neu.py"].old_path == "über/old.py"
    assert metas['new "q"\tname.py'].old_path == "plain.py"
    assert metas["gone\\x.py"].deleted


def test_parse_patch_decodes_rfc2047_subject():
    message, _ = github.parse_patch(QUOTED_PATCH)
    assert message == "Fix café handling — naïve\n\nBody."


def test_quoted_header_only_paths_and_newline_escape():
    assert github._header_paths(r'diff --git "a/x\ny.py" "b/x\ny.py"') == ("x\ny.py", "x\ny.py")
    assert github._header_paths("diff --git a/a b.py b/a b.py") == ("a b.py", "a b.py")
    assert github._header_paths(r'diff --git "a/bad\q" b/x') == ("", "")  # invalid escape
    assert github._unquote_path('"unterminated') == '"unterminated'


def test_quoted_traversal_paths_stay_safe():
    patch = r'''diff --git "a/..\057..\057etc/passwd" "b/..\057..\057etc/passwd"
--- "a/..\057..\057etc/passwd"
+++ "b/..\057..\057etc/passwd"
@@ -1 +1 @@
-a
+b
'''
    _, diffs = github.parse_patch(patch)
    (path,) = diffs
    assert path == "../../etc/passwd"
    rel = github._safe_rel("o", "r", "sha", path)
    assert ".." not in rel.parts
    nul = github._safe_rel("o", "r", "sha", github._unquote_path(r'"a\000b:c\n.py"'))
    assert nul.parts[-1] == "a_b_c_.py"
