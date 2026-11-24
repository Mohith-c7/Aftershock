"""OSV.dev: fetch advisories, merge aliases, extract fix commits, read the bulk dumps."""

from __future__ import annotations

import json
import re
import zipfile
from collections.abc import Iterator
from pathlib import Path

import httpx

from aftershock.models import Advisory, FixCommit
from aftershock.sources import (
    REPO_URL_RE,
    client_scope,
    commits_from_urls,
    dedupe_commits,
    get,
    normalize_repo,
)

API_URL = "https://api.osv.dev/v1/vulns/{id}"
BUCKET_URL = "https://osv-vulnerabilities.storage.googleapis.com/{eco}/{name}"


def _skip_id(vuln_id: str) -> bool:
    """Malicious-package reports (MAL-*) have no fix commits; we never process them."""
    return vuln_id.startswith("MAL-")


# --- parsing -------------------------------------------------------------------------------


_HEX_SHA = re.compile(r"[0-9a-f]{7,40}")


def extract_fix_commits(record: dict) -> list[FixCommit]:
    """GitHub fix commits from all reference URLs (any type) plus GIT-range `fixed` SHAs."""
    urls = [r.get("url", "") for r in record.get("references") or []]
    commits = commits_from_urls(urls, source="osv")
    for affected in record.get("affected") or []:
        for rng in affected.get("ranges") or []:
            if rng.get("type") != "GIT":
                continue
            m = REPO_URL_RE.search(rng.get("repo") or "")
            if not m:
                continue
            owner, repo = normalize_repo(*m.groups())
            for event in rng.get("events") or []:
                sha = (event.get("fixed") or "").lower()
                if _HEX_SHA.fullmatch(sha):  # untrusted data: only real commit ids
                    commits.append(FixCommit(owner, repo, sha, "osv"))
    return dedupe_commits(commits)


def _severity(record: dict) -> str:
    sev = (record.get("database_specific") or {}).get("severity")
    if sev:
        return str(sev)
    for s in record.get("severity") or []:
        if s.get("score"):
            return str(s["score"])
    return ""


def parse_record(record: dict) -> Advisory:
    """Turn one raw OSV record into an Advisory (not yet merged with its aliases)."""
    affected = (record.get("affected") or [{}])[0]
    pkg = affected.get("package") or {}
    db = record.get("database_specific") or {}
    return Advisory(
        id=record["id"],
        aliases=list(record.get("aliases") or []),
        summary=record.get("summary") or "",
        details=record.get("details") or "",
        ecosystem=pkg.get("ecosystem") or "",
        package=pkg.get("name") or "",
        cwe_ids=list(db.get("cwe_ids") or []),
        severity=_severity(record),
        published=record.get("published") or "",
        modified=record.get("modified") or "",
        fix_commits=extract_fix_commits(record),
    )


def _unique(items) -> list:
    seen: dict = {}
    for x in items:
        seen.setdefault(x, None)
    return list(seen)


def merge_advisories(advs: list[Advisory]) -> Advisory:
    """Merge alias twins (GHSA / PYSEC / CVE ...) into one Advisory, preferring a GHSA-* id."""
    if not advs:
        raise ValueError("merge_advisories needs at least one advisory")
    primary = next((a.id for a in advs if a.id.startswith("GHSA-")), advs[0].id)
    ordered = sorted(advs, key=lambda a: a.id != primary)  # primary record's fields win

    def first(attr: str) -> str:
        return next((getattr(a, attr) for a in ordered if getattr(a, attr)), "")

    ids = [x for a in ordered for x in (a.id, *a.aliases)]
    return Advisory(
        id=primary,
        aliases=[x for x in _unique(ids) if x != primary],
        summary=first("summary"),
        details=first("details"),
        ecosystem=first("ecosystem"),
        package=first("package"),
        cwe_ids=_unique(c for a in ordered for c in a.cwe_ids),
        severity=first("severity"),
        published=first("published"),
        modified=max((a.modified for a in advs), default=""),
        fix_commits=dedupe_commits([c for a in ordered for c in a.fix_commits]),
    )


# --- live API ------------------------------------------------------------------------------


def fetch_record(vuln_id: str, client: httpx.Client | None = None) -> dict | None:
    """One raw OSV record, or None if OSV does not know the id."""
    with client_scope(client) as c:
        resp = get(c, API_URL.format(id=vuln_id))
    if resp.status_code == 404:
        return None
    resp.raise_for_status()
    data = resp.json()
    return data if "id" in data else None


def fetch_advisory(
    vuln_id: str, client: httpx.Client | None = None, follow_aliases: bool = True
) -> Advisory | None:
    """Fetch an advisory and (optionally) its aliases from OSV and merge them into one."""
    with client_scope(client) as c:
        record = fetch_record(vuln_id, c)
        if record is None:
            return None
        advs = [parse_record(record)]
        if follow_aliases:
            for alias in advs[0].aliases:
                if _skip_id(alias):
                    continue
                twin = fetch_record(alias, c)  # CVE-* ids usually 404 on OSV; that's fine
                if twin is not None:
                    advs.append(parse_record(twin))
    return merge_advisories(advs)


# --- bulk dumps ----------------------------------------------------------------------------


def _download(url: str, dest: Path) -> None:
    """Stream a (large) file to disk atomically."""
    dest.parent.mkdir(parents=True, exist_ok=True)
    tmp = dest.with_suffix(dest.suffix + ".part")
    with client_scope(None) as c, c.stream("GET", url, timeout=300.0) as resp:
        resp.raise_for_status()
        with tmp.open("wb") as fh:
            for chunk in resp.iter_bytes(1 << 20):
                fh.write(chunk)
    tmp.replace(dest)


def iter_dump(ecosystem: str, cache_dir: Path, refresh: bool = False) -> Iterator[dict]:
    """Yield every record of an ecosystem's all.zip (cached), skipping MAL-* and withdrawn."""
    path = Path(cache_dir) / "osv" / f"{ecosystem}-all.zip"
    if refresh or not path.exists():
        _download(BUCKET_URL.format(eco=ecosystem, name="all.zip"), path)
    with zipfile.ZipFile(path) as zf:
        for name in zf.namelist():
            if not name.endswith(".json") or _skip_id(Path(name).name):
                continue
            record = json.loads(zf.read(name))
            if record.get("withdrawn") or _skip_id(record.get("id", "")):
                continue
            yield record


def modified_since(
    ecosystem: str, since: str | None, client: httpx.Client | None = None
) -> list[tuple[str, str]]:
    """(timestamp, id) pairs modified after `since` (newest first); the newest 50 if since is None."""
    url = BUCKET_URL.format(eco=ecosystem, name="modified_id.csv")
    out: list[tuple[str, str]] = []
    with client_scope(client) as c, c.stream("GET", url) as resp:
        resp.raise_for_status()
        for line in resp.iter_lines():
            ts, _, vuln_id = line.strip().partition(",")
            if not vuln_id:
                continue
            if since is not None and ts <= since:
                break  # file is sorted newest first
            if _skip_id(vuln_id):
                continue
            out.append((ts, vuln_id))
            if since is None and len(out) >= 50:
                break
    return out
