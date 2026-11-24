"""Advisory sources (OSV, NVD) plus the small HTTP helpers shared with github.py."""

from __future__ import annotations

import re
import time
from collections.abc import Iterator
from contextlib import contextmanager

import httpx

from aftershock.config import Settings
from aftershock.models import FixCommit

TIMEOUT = 30.0
RETRY_STATUSES = {429, 500, 502, 503, 504}

# github.com/{owner}/{repo}/commit/{sha}; ".patch" / "#..." suffixes fall outside the hex group.
COMMIT_URL_RE = re.compile(
    r"github\.com/([^/\s]+)/([^/\s]+)/commit/([0-9a-f]{7,40})(?![0-9a-z])", re.IGNORECASE
)
# A GitHub repo URL as used in OSV GIT ranges: https://github.com/o/r(.git)
REPO_URL_RE = re.compile(r"github\.com[/:]([^/\s]+)/([^/\s#?]+?)(?:\.git)?/?$", re.IGNORECASE)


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
    if repo.endswith(".git"):
        repo = repo[:-4]
    return owner.lower(), repo


def commits_from_urls(urls: list[str], source: str) -> list[FixCommit]:
    """Every GitHub commit URL in `urls`, as FixCommits (deduped)."""
    out = []
    for url in urls:
        for owner, repo, sha in COMMIT_URL_RE.findall(url or ""):
            owner, repo = normalize_repo(owner, repo)
            out.append(FixCommit(owner, repo, sha.lower(), source))
    return dedupe_commits(out)


def dedupe_commits(commits: list[FixCommit]) -> list[FixCommit]:
    """Drop duplicates by (owner, repo, sha prefix); keeps the longest sha, first-seen order."""
    out: list[FixCommit] = []
    for c in commits:
        for i, seen in enumerate(out):
            if (seen.owner, seen.repo) != (c.owner, c.repo):
                continue
            if seen.sha.startswith(c.sha) or c.sha.startswith(seen.sha):
                if len(c.sha) > len(seen.sha):
                    out[i] = FixCommit(c.owner, c.repo, c.sha, seen.source)
                break
        else:
            out.append(c)
    return out
