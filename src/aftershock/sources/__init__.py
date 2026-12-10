"""Advisory sources (OSV, NVD) plus the small HTTP helpers shared with github.py."""

from __future__ import annotations

import logging
import re
import time
from collections.abc import Iterator
from contextlib import contextmanager

import httpx

from aftershock.config import Settings
from aftershock.models import FixCommit

TIMEOUT = 30.0
RETRY_STATUSES = {429, 500, 502, 503, 504}

log = logging.getLogger(__name__)

# A GitHub fix-commit URL. The host is anchored (no "notgithub.com", no "github.com.evil.example"):
#   https://github.com/o/r/commit/<sha>   .../commits/<sha>   .../pull/12/commits/<sha>
#   https://api.github.com/repos/o/r/commits/<sha>
# then optional ".patch"/".diff", a trailing "/", and "?query" or "#anchor"; nothing else.
COMMIT_URL_RE = re.compile(
    r"^(?:https?://)?(?:"
    r"(?:www\.)?github\.com/(?P<owner>[A-Za-z0-9_.-]+)/(?P<repo>[A-Za-z0-9_.-]+)/(?:commits?|pull/\d+/commits)/"
    r"|api\.github\.com/repos/(?P<api_owner>[A-Za-z0-9_.-]+)/(?P<api_repo>[A-Za-z0-9_.-]+)/commits/"
    r")(?P<sha>[0-9a-f]{7,40})(?:\.(?:patch|diff))?/?(?:[?#]\S*)?$",
    re.IGNORECASE,
)
# One GitLab / Bitbucket path segment. GitLab paths start with a letter, digit or "_" (so the "-"
# in "/-/commit/" is never taken for a group), and groups nest at most a few levels deep.
_SEG = r"[A-Za-z0-9_][A-Za-z0-9_.-]{0,99}"
_TAIL = r"(?P<sha>[0-9a-f]{7,40})(?:\.(?:patch|diff))?/?(?:[?#]\S*)?$"
# https://gitlab.com/group[/subgroup...]/project/-/commit/<sha>  (also the older form without "/-")
GITLAB_COMMIT_RE = re.compile(
    rf"^(?:https?://)?(?:www\.)?gitlab\.com/(?P<ns>{_SEG}(?:/{_SEG}){{0,5}})/(?P<repo>{_SEG})/(?:-/)?commit/{_TAIL}",
    re.IGNORECASE,
)
# https://bitbucket.org/workspace/repo/commits/<sha>  .../commit/<sha>  .../pull-requests/N/commits/<sha>
BITBUCKET_COMMIT_RE = re.compile(
    rf"^(?:https?://)?(?:www\.)?bitbucket\.org/(?P<owner>{_SEG})/(?P<repo>{_SEG})/"
    rf"(?:commits?|pull-requests/\d+/commits)/{_TAIL}",
    re.IGNORECASE,
)
# References that look like a fix link but that we cannot use (compare ranges, self-hosted forges,
# malformed links). They are logged so dropped refs stay visible.
_FIXLIKE_RE = re.compile(r"/(?:-/)?commits?/|/compare/|/pull-requests?/\d+/commits?/", re.IGNORECASE)
# A GitHub repo URL as used in OSV GIT ranges: https://github.com/o/r(.git), git@github.com:o/r
REPO_URL_RE = re.compile(
    r"^(?:(?:https?|git|ssh)://(?:git@)?|git@)?(?:www\.)?github\.com[/:]"
    r"([^/\s?#]+)/([^/\s#?]+?)(?:\.git)?/?$",
    re.IGNORECASE,
)
# The same for GitLab (nested groups) and Bitbucket.
_GIT_PREFIX = r"^(?:(?:https?|git|ssh)://(?:git@)?|git@)?(?:www\.)?"
_FORGE_REPO_RES = (
    ("gitlab.com", re.compile(
        rf"{_GIT_PREFIX}gitlab\.com[/:](?P<owner>{_SEG}(?:/{_SEG}){{0,5}})/(?P<repo>{_SEG}?)(?:\.git)?/?$",
        re.IGNORECASE)),
    ("bitbucket.org", re.compile(
        rf"{_GIT_PREFIX}bitbucket\.org[/:](?P<owner>{_SEG})/(?P<repo>{_SEG}?)(?:\.git)?/?$",
        re.IGNORECASE)),
)
_FULL_SHA_RE = re.compile(r"[0-9a-f]{40}")
_MIN_ABBREV = 7


def parse_commit_url(url: str) -> tuple[str, str, str] | None:
    """(owner, repo, sha) of a GitHub fix-commit URL, normalized; None if it is not one."""
    m = COMMIT_URL_RE.match((url or "").strip())
    if not m:
        return None
    owner = m.group("owner") or m.group("api_owner")
    repo = m.group("repo") or m.group("api_repo")
    owner, repo = normalize_repo(owner, repo)
    return owner, repo, m.group("sha").lower()


def _dotless(*parts: str) -> bool:
    """No path segment may be "." or ".." (it would walk out of the repository's URL)."""
    return all(set(seg) != {"."} for part in parts for seg in part.split("/"))


def parse_fix_url(url: str) -> tuple[str, str, str, str] | None:
    """(host, owner, repo, sha) of a fix-commit URL on GitHub, GitLab or Bitbucket; else None."""
    url = (url or "").strip()
    gh = parse_commit_url(url)
    if gh:
        return ("github.com", *gh)
    for host, rx, owner_group in (("gitlab.com", GITLAB_COMMIT_RE, "ns"),
                                  ("bitbucket.org", BITBUCKET_COMMIT_RE, "owner")):
        m = rx.match(url)
        if m and _dotless(m.group(owner_group), m.group("repo")):
            owner, repo = normalize_repo(m.group(owner_group), m.group("repo"))
            return host, owner, repo, m.group("sha").lower()
    return None


def parse_repo_url(url: str) -> tuple[str, str, str] | None:
    """(host, owner, repo) of a repository URL on GitHub, GitLab or Bitbucket (OSV GIT ranges)."""
    url = (url or "").strip()
    m = REPO_URL_RE.match(url)
    if m:
        return ("github.com", *normalize_repo(*m.groups()))
    for host, rx in _FORGE_REPO_RES:
        m = rx.match(url)
        if m and m.group("repo") and _dotless(m.group("owner"), m.group("repo")):
            return (host, *normalize_repo(m.group("owner"), m.group("repo")))
    return None


def make_client(headers: dict[str, str] | None = None) -> httpx.Client:
    """A polite httpx client: our User-Agent, 30s timeout, follows redirects."""
    h = {"User-Agent": Settings.user_agent}
    h.update(headers or {})
    return httpx.Client(headers=h, timeout=TIMEOUT, follow_redirects=True)


@contextmanager
def client_scope(client: httpx.Client | None) -> Iterator[httpx.Client]:
    """Use the given client, or create (and afterwards close) a temporary one."""
    if client is not None:
        yield client
        return
    with make_client() as c:
        yield c


def _retry_delay(resp: httpx.Response) -> float:
    try:
        return min(float(resp.headers.get("Retry-After", "3")), 30.0)
    except ValueError:
        return 3.0


def get(client: httpx.Client, url: str, **kwargs) -> httpx.Response:
    """GET with one simple retry on 429/5xx or a transport error."""
    try:
        resp = client.get(url, **kwargs)
    except httpx.TransportError:
        time.sleep(3)
        return client.get(url, **kwargs)
    if resp.status_code in RETRY_STATUSES:
        time.sleep(_retry_delay(resp))
        resp = client.get(url, **kwargs)
    return resp


def normalize_repo(owner: str, repo: str) -> tuple[str, str]:
    """Lowercase owner/repo and strip a trailing '.git'."""
    repo = repo.lower()
    repo = repo.removesuffix(".git")
    return owner.lower(), repo


def commits_from_urls(urls: list[str], source: str) -> list[FixCommit]:
    """Every GitHub, GitLab or Bitbucket commit URL in `urls`, as FixCommits (deduped).

    Links that look like fixes but are not usable commit URLs (compare ranges, self-hosted forges,
    look-alike hosts) are skipped and logged.
    """
    out = []
    for url in urls:
        parsed = parse_fix_url(url)
        if parsed:
            host, owner, repo, sha = parsed
            out.append(FixCommit(owner, repo, sha, source, host))
        elif url and _FIXLIKE_RE.search(url):
            log.info("ignoring reference that looks like a fix link but is not a usable commit: %s", url)
    return dedupe_commits(out)


def _is_abbrev_of(short: str, full: str) -> bool:
    """True if `short` is a plausible abbreviation of the full 40-hex sha `full`."""
    return (
        len(short) >= _MIN_ABBREV
        and len(short) < len(full)
        and _FULL_SHA_RE.fullmatch(full) is not None
        and full.startswith(short)
    )


def dedupe_commits(commits: list[FixCommit]) -> list[FixCommit]:
    """Drop duplicate commits per (host, owner, repo), first-seen order and source.

    An abbreviated sha (>= 7 chars) is merged into the full 40-hex sha it abbreviates, and the
    full sha is kept. Two different shas where one merely prefixes the other (e.g. 'abcdef1' and
    'abcdef1999999') are both kept, and so is an abbreviation that matches several full shas.
    """
    full: dict[tuple[str, str, str], set[str]] = {}
    for c in commits:
        sha = c.sha.lower()
        if _FULL_SHA_RE.fullmatch(sha):
            full.setdefault((c.host, c.owner, c.repo), set()).add(sha)

    def canonical(c: FixCommit) -> str:
        sha = c.sha.lower()
        matches = [f for f in full.get((c.host, c.owner, c.repo), ()) if _is_abbrev_of(sha, f)]
        return matches[0] if len(matches) == 1 else sha

    out: dict[tuple[str, str, str, str], FixCommit] = {}
    for c in commits:
        sha = canonical(c)
        key = (c.host, c.owner, c.repo, sha)
        if key not in out:
            out[key] = c if c.sha == sha else FixCommit(c.owner, c.repo, sha, c.source, c.host)
    return list(out.values())
