"""Fix commits on GitLab (gitlab.com) and Bitbucket (bitbucket.org): parsing, downloads, caching,
and the safety rules (fixed hosts, checked names, the GitHub token never leaves GitHub)."""

from __future__ import annotations

import httpx
import pytest

from aftershock import github, scan
from aftershock.models import FixCommit
from aftershock.sources import commits_from_urls, dedupe_commits, osv, parse_fix_url, parse_repo_url

SHA = "0123456789abcdef0123456789abcdef01234567"
PATCH = (f"From {SHA} Mon Sep 17 00:00:00 2001\nFrom: A <a@example.com>\nSubject: [PATCH] Fix it\n\n---\n"
         "diff --git a/app/x.py b/app/x.py\n--- a/app/x.py\n+++ b/app/x.py\n@@ -1 +1 @@\n-eval(q)\n+int(q)\n")


# ---- parsing ---------------------------------------------------------------------------------
@pytest.mark.parametrize("url,expected", [
    (f"https://gitlab.com/grp/proj/-/commit/{SHA}", ("gitlab.com", "grp", "proj", SHA)),
    (f"https://gitlab.com/Grp/Sub/Proj/-/commit/{SHA}.patch", ("gitlab.com", "grp/sub", "proj", SHA)),
    (f"https://gitlab.com/grp/proj/commit/{SHA[:10]}", ("gitlab.com", "grp", "proj", SHA[:10])),
    (f"gitlab.com/grp/proj/-/commit/{SHA}#note_1", ("gitlab.com", "grp", "proj", SHA)),
    (f"https://bitbucket.org/ws/repo/commits/{SHA}", ("bitbucket.org", "ws", "repo", SHA)),
    (f"https://bitbucket.org/ws/repo/commit/{SHA}", ("bitbucket.org", "ws", "repo", SHA)),
    (f"https://bitbucket.org/ws/repo/pull-requests/4/commits/{SHA}", ("bitbucket.org", "ws", "repo", SHA)),
    (f"https://github.com/o/r/commit/{SHA}", ("github.com", "o", "r", SHA)),
])
def test_fix_urls_on_supported_hosts(url, expected):
    assert parse_fix_url(url) == expected


@pytest.mark.parametrize("url", [
    f"https://gitlab.com/grp/-/commit/{SHA}",               # "-" is never a project
    f"https://gitlab.com/grp/../proj/-/commit/{SHA}",       # no dot segments
    f"https://gitlab.com/grp/proj/../-/commit/{SHA}",
    f"https://gitlab.com/a/b/c/d/e/f/g/h/-/commit/{SHA}",   # nested too deeply
    f"https://gitlab.com/grp/p%2f/-/commit/{SHA}",          # no encoded slashes
    f"https://gitlab.com.evil.example/grp/proj/-/commit/{SHA}",
    f"https://evilgitlab.com/grp/proj/-/commit/{SHA}",
    f"https://gitlab.example.org/grp/proj/-/commit/{SHA}",  # self-hosted: never fetched
    f"https://gitlab.com/grp/proj/-/merge_requests/1/diffs?commit_id={SHA}",
    f"https://gitlab.com/grp/proj/-/commit/{SHA}0",         # 41 hex characters
    f"https://bitbucket.org/ws/../commits/{SHA}",
    f"https://bitbucket.org.evil.example/ws/repo/commits/{SHA}",
    f"https://bitbucket.org/ws/repo/commits/{SHA}.evil",
])
def test_unusable_fix_urls_are_rejected(url):
    assert parse_fix_url(url) is None
    assert commits_from_urls([url], "osv") == []


def test_fix_commit_url_round_trips():
    for url in (f"https://gitlab.com/grp/sub/proj/-/commit/{SHA}", f"https://bitbucket.org/ws/repo/commits/{SHA}",
                f"https://github.com/o/r/commit/{SHA}"):
        [fix] = commits_from_urls([url], "manual")
        assert fix.url == url


def test_same_sha_on_different_hosts_is_kept_apart():
    commits = commits_from_urls([f"https://github.com/o/r/commit/{SHA}",
                                 f"https://gitlab.com/o/r/-/commit/{SHA}",
                                 f"https://gitlab.com/o/r/-/commit/{SHA[:8]}"], "osv")
    assert [(c.host, c.sha) for c in commits] == [("github.com", SHA), ("gitlab.com", SHA)]
    assert dedupe_commits(commits) == commits


@pytest.mark.parametrize("url,expected", [
    ("https://gitlab.com/grp/sub/proj.git", ("gitlab.com", "grp/sub", "proj")),
    ("git@gitlab.com:grp/proj.git", ("gitlab.com", "grp", "proj")),
    ("https://bitbucket.org/ws/repo/", ("bitbucket.org", "ws", "repo")),
    ("https://github.com/O/R.git", ("github.com", "o", "r")),
    ("https://gitlab.com/onlyone", None),
    ("https://gitlab.com/grp/..", None),
    ("https://gitlab.example.org/grp/proj", None),
])
def test_osv_git_range_repositories(url, expected):
    assert parse_repo_url(url) == expected


def test_osv_git_ranges_on_gitlab_become_fix_commits():
    rec = {"id": "X", "affected": [{"ranges": [
        {"type": "GIT", "repo": "https://gitlab.com/grp/proj", "events": [{"introduced": "0"}, {"fixed": SHA}]},
        {"type": "GIT", "repo": "https://bitbucket.org/ws/repo.git", "events": [{"fixed": SHA}]},
    ]}]}
    assert osv.extract_fix_commits(rec) == [FixCommit("grp", "proj", SHA, "osv", "gitlab.com"),
                                            FixCommit("ws", "repo", SHA, "osv", "bitbucket.org")]


def test_old_stored_commits_without_a_host_are_github(tmp_path):
    import json

    from aftershock.db import Store

    store = Store(tmp_path / "a.db")
    data = {"id": "GHSA-old", "fix_commits": [{"owner": "o", "repo": "r", "sha": SHA, "source": "osv"}]}
    store.conn.execute("INSERT INTO advisories (id, data) VALUES (?, ?)", ("GHSA-old", json.dumps(data)))
    [fix] = store.get_advisory("GHSA-old").fix_commits
    assert fix.host == "github.com" and fix.url == f"https://github.com/o/r/commit/{SHA}"


# ---- downloads ---------------------------------------------------------------------------------
def _recording_client(files: dict[str, str]):
    """A client answering the patch / file URLs in `files` (anything else 404), recording requests."""
    seen: list[httpx.Request] = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen.append(request)
        body = files.get(str(request.url))
        return httpx.Response(200, text=body) if body is not None else httpx.Response(404)

    return httpx.Client(transport=httpx.MockTransport(handler)), seen


def test_gitlab_commit_download_uses_the_patch_and_files_api(tmp_path):
    fix = FixCommit("grp/sub", "proj", SHA, "osv", "gitlab.com")
    api = "https://gitlab.com/api/v4/projects/grp%2Fsub%2Fproj/repository/files/app%2Fx.py/raw"
    client, seen = _recording_client({
        f"https://gitlab.com/grp/sub/proj/-/commit/{SHA}.patch": PATCH,
        f"{api}?ref={SHA}~1": "eval(q)\n",
        f"{api}?ref={SHA}": "int(q)\n",
    })
    diff = github.fetch_commit_diff(fix, tmp_path, client=client, token="ghp_secret")
    [f] = diff.files
    assert (f.path, f.before, f.after) == ("app/x.py", "eval(q)\n", "int(q)\n")
    assert diff.message == "Fix it"
    assert all(r.url.host == "gitlab.com" for r in seen)
    assert not any("authorization" in r.headers for r in seen)  # the GitHub token stays with GitHub
    # cached in its own place, next to (not inside) the GitHub cache
    assert (tmp_path / "forges" / "gitlab.com" / "patch" / "grp~sub" / "proj" / f"{SHA}.patch").exists()
    assert not (tmp_path / "github").exists()
    offline = httpx.Client(transport=httpx.MockTransport(lambda r: pytest.fail(f"network used: {r.url}")))
    assert github.fetch_commit_diff(fix, tmp_path, client=offline).files[0].before == "eval(q)\n"


def test_bitbucket_commit_download_uses_the_website_not_the_rate_limited_api(tmp_path):
    fix = FixCommit("ws", "repo", SHA, "osv", "bitbucket.org")
    client, seen = _recording_client({
        f"https://bitbucket.org/ws/repo/commits/{SHA}/raw": PATCH,
        f"https://bitbucket.org/ws/repo/raw/{SHA}~1/app/x.py": "eval(q)\n",
        f"https://bitbucket.org/ws/repo/raw/{SHA}/app/x.py": "int(q)\n",
    })
    [f] = github.fetch_commit_diff(fix, tmp_path, client=client, token="ghp_secret").files
    assert (f.before, f.after) == ("eval(q)\n", "int(q)\n")
    assert {r.url.host for r in seen} == {"bitbucket.org"}
    assert not any("authorization" in r.headers for r in seen)


def test_a_page_that_is_not_a_patch_is_refused(tmp_path):
    fix = FixCommit("ws", "repo", SHA, "osv", "bitbucket.org")
    client, _ = _recording_client({f"https://bitbucket.org/ws/repo/commits/{SHA}/raw": "<html>login</html>"})
    with pytest.raises(ValueError, match="did not return a patch"):
        github.fetch_patch(fix, tmp_path, client=client)


@pytest.mark.parametrize("host,owner,repo", [
    ("gitlab.com", "a/b/c/d/e/f/g", "r"),     # too deep
    ("gitlab.com", "a/../b", "r"),
    ("gitlab.com", "a//b", "r"),
    ("bitbucket.org", "a/b", "r"),           # only GitLab has nested groups
    ("bitbucket.org", "ws", ".."),
    ("example.org", "o", "r"),               # not a supported host
])
def test_names_and_hosts_are_checked_before_any_request(host, owner, repo, tmp_path):
    never = httpx.Client(transport=httpx.MockTransport(lambda r: pytest.fail(f"request sent: {r.url}")))
    with pytest.raises(ValueError):
        github.fetch_patch(FixCommit(owner, repo, SHA, "osv", host), tmp_path, client=never)
    with pytest.raises(ValueError):
        github.fetch_file(owner, repo, SHA, "a.py", tmp_path, client=never, host=host)


def test_a_commit_id_must_be_hex(tmp_path):
    never = httpx.Client(transport=httpx.MockTransport(lambda r: pytest.fail("request sent")))
    with pytest.raises(ValueError, match="not a commit id"):
        github.fetch_patch(FixCommit("ws", "repo", "HEAD", "osv", "bitbucket.org"), tmp_path, client=never)


def test_github_downloads_still_use_github_and_its_cache(tmp_path):
    fix = FixCommit("o", "r", SHA)
    client, seen = _recording_client({
        f"https://github.com/o/r/commit/{SHA}.patch": PATCH,
        f"https://raw.githubusercontent.com/o/r/{SHA}~1/app/x.py": "eval(q)\n",
        f"https://raw.githubusercontent.com/o/r/{SHA}/app/x.py": "int(q)\n",
    })
    [f] = github.fetch_commit_diff(fix, tmp_path, client=client).files
    assert f.after == "int(q)\n"
    assert (tmp_path / "github" / f"o__r__{SHA}.patch").exists()


# ---- breadth check clone ---------------------------------------------------------------------
@pytest.mark.parametrize("host,owner,remote,dest", [
    ("gitlab.com", "grp/sub", "https://gitlab.com/grp/sub/proj.git", ("breadth", "gitlab.com", "grp~sub__proj")),
    ("bitbucket.org", "ws", "https://bitbucket.org/ws/proj.git", ("breadth", "bitbucket.org", "ws__proj")),
    ("github.com", "o", "https://github.com/o/proj.git", ("breadth", "o__proj")),
])
def test_breadth_checkout_clones_from_the_commit_host(host, owner, remote, dest, tmp_path, monkeypatch):
    calls: list[tuple] = []

    def fake_git(*args):
        calls.append(args)
        if "ls-tree" in args:
            return "100644 blob abc 10\tapp/x.py\n"
        if args[0] == "init":
            (tmp_path.joinpath(*dest) / ".git").mkdir(parents=True)
        return ""

    monkeypatch.setattr(scan, "_git", fake_git)
    root = scan.checkout_for_breadth(owner, "proj", SHA, tmp_path, ["python"], host=host)
    assert root == tmp_path.joinpath(*dest)
    assert ("-C", str(root), "remote", "add", "origin", remote) in calls


def test_breadth_checkout_refuses_unknown_hosts_and_bad_names(tmp_path):
    for host, owner in (("example.org", "o"), ("gitlab.com", "a/../b"), ("bitbucket.org", "a/b")):
        with pytest.raises(ValueError):
            scan.checkout_for_breadth(owner, "proj", SHA, tmp_path, ["python"], host=host)


@pytest.mark.parametrize("answer", ["redirect", "html"])
def test_a_sign_in_page_is_never_taken_for_source_code(answer, tmp_path):
    """A private repository answers with a sign-in page: it must not be used or cached as a file."""
    def handler(request: httpx.Request) -> httpx.Response:
        if answer == "redirect" and request.url.host == "bitbucket.org":
            return httpx.Response(302, headers={"location": "https://id.atlassian.com/login"})
        return httpx.Response(200, text="<html>Log in</html>", headers={"content-type": "text/html; charset=utf-8"})

    client = httpx.Client(transport=httpx.MockTransport(handler), follow_redirects=True)
    with pytest.raises(ValueError, match="sign-in page or redirect"):
        github.fetch_file("ws", "repo", SHA, "app/x.py", tmp_path, client=client, host="bitbucket.org")
    assert not list(tmp_path.rglob("x.py"))  # nothing cached
