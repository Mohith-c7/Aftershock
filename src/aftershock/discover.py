"""Wider scanning: find the projects that depend on a (vulnerable) package.

A variant of a bug often lives in the code that *uses* the vulnerable library: projects that
copied its pattern or call it the same unsafe way. `aftershock discover` lists the GitHub
repositories of packages that depend on a given package, most used first, as a targets file
for `aftershock scan --targets`.

Data: the open ecosyste.ms package index (no API key). Everything it returns is treated as
untrusted: only real GitHub owner/repo names are kept, responses are size-limited, and nothing
from it is ever put into a URL or command without that check.
"""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
from urllib.parse import quote

import httpx

from .github import TooLarge, _check_repo, _check_size
from .sources import REPO_URL_RE, client_scope, get, normalize_repo

API_URL = "https://packages.ecosyste.ms/api/v1/registries/{registry}/packages/{name}/dependent_packages"
REGISTRIES = {"pypi": "pypi.org", "npm": "npmjs.org", "go": "proxy.golang.org", "maven": "repo1.maven.org"}
PER_PAGE = 100
MAX_PAGES = 10
MAX_RESPONSE = 10_000_000
MAX_LIMIT = 500


@dataclass
class Dependent:
    repo: str  # owner/repo on GitHub
    package: str  # the dependent package (the first one seen from this repository)
    downloads: int
    dependents: int  # how many packages depend on *it*


def registry_for(ecosystem: str) -> str:
    try:
        return REGISTRIES[ecosystem.strip().lower()]
    except KeyError:
        raise ValueError(f"unsupported ecosystem {ecosystem!r}; choose from PyPI, npm, Go, Maven") from None


def github_repo(url: str | None) -> str | None:
    """'owner/repo' for a GitHub repository URL, else None (other hosts are not scannable)."""
    m = REPO_URL_RE.match((url or "").strip())
    if not m:
        return None
    owner, repo = normalize_repo(m.group(1), m.group(2))
    try:
        _check_repo(owner, repo)
    except ValueError:
        return None
    return f"{owner}/{repo}"


def find_dependents(package: str, ecosystem: str, limit: int = 50, client: httpx.Client | None = None,
                    exclude: set[str] | None = None) -> list[Dependent]:
    """Up to `limit` GitHub repositories of packages that depend on `package`, most used first.
    Repositories in `exclude` (e.g. the vulnerable package's own) are left out."""
    if not package or len(package) > 300:
        raise ValueError("package name missing or too long")
    limit = max(1, min(limit, MAX_LIMIT))
    url = API_URL.format(registry=registry_for(ecosystem), name=quote(package, safe=""))
    skip = {r.lower() for r in exclude or set()}
    found: dict[str, Dependent] = {}
    with client_scope(client) as c:
        for page in range(1, MAX_PAGES + 1):
            resp = get(c, url, params={"per_page": PER_PAGE, "page": page, "sort": "downloads", "order": "desc"})
            if resp.status_code == 404:
                if page == 1:
                    raise ValueError(f"{ecosystem} package {package!r} is not in the ecosyste.ms index")
                break
            resp.raise_for_status()
            _check_size(resp, MAX_RESPONSE, "dependents list")
            items = resp.json()
            if not isinstance(items, list):
                raise ValueError("unexpected answer from ecosyste.ms")
            for item in items:
                if not isinstance(item, dict):
                    continue
                repo = github_repo(item.get("repository_url"))
                if repo is None or repo in skip or repo in found:
                    continue
                found[repo] = Dependent(repo=repo, package=str(item.get("name") or "")[:200],
                                        downloads=_int(item.get("downloads")),
                                        dependents=_int(item.get("dependent_packages_count")))
            # enough candidates to rank, or the last page
            if len(items) < PER_PAGE or len(found) >= limit * 2:
                break
    ranked = sorted(found.values(), key=lambda d: (d.downloads, d.dependents), reverse=True)
    return ranked[:limit]


def _int(value: object) -> int:
    try:
        return max(0, int(value))  # type: ignore[arg-type]
    except (TypeError, ValueError):
        return 0


def write_targets(deps: list[Dependent], path: Path, header: str) -> None:
    """A targets file for `aftershock scan --targets` / `watch --targets`: one owner/repo per
    line, with what it is as a comment above it."""
    lines = [f"# {line}" for line in header.splitlines()]
    for d in deps:
        info = f"{d.package}" + (f", {d.downloads:,} downloads" if d.downloads else "") + \
               (f", {d.dependents:,} dependent packages" if d.dependents else "")
        lines += [f"# {info}", d.repo]
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")


__all__ = ["Dependent", "TooLarge", "find_dependents", "github_repo", "registry_for", "write_targets"]
