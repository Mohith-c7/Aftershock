"""OSV.dev: fetch advisories, merge aliases, extract fix commits, read the bulk dumps."""

from __future__ import annotations

import logging
import re
from datetime import UTC, datetime

import httpx

from aftershock.models import Advisory, FixCommit
from aftershock.sources import (
    client_scope,
    commits_from_urls,
    dedupe_commits,
    get,
    parse_repo_url,
)

API_URL = "https://api.osv.dev/v1/vulns/{id}"
BUCKET_URL = "https://osv-vulnerabilities.storage.googleapis.com/{eco}/{name}"

log = logging.getLogger(__name__)


def _skip_id(vuln_id: str) -> bool:
    """Malicious-package reports (MAL-*) have no fix commits; we never process them."""
    return vuln_id.startswith("MAL-")


# --- parsing -------------------------------------------------------------------------------


_HEX_SHA = re.compile(r"[0-9a-f]{7,40}")


def _affected(record: dict) -> list[dict]:
    """Every `affected[]` entry (multi-package advisories have several); non-dicts dropped."""
    return [a for a in record.get("affected") or [] if isinstance(a, dict)]


def extract_fix_commits(record: dict) -> list[FixCommit]:
    """GitHub / GitLab / Bitbucket fix commits from all reference URLs (any type) plus GIT-range
    `fixed` SHAs.

    GIT ranges are read from every `affected[]` entry, not just the first package.
    """
    urls = [r.get("url", "") for r in record.get("references") or []]
    commits = commits_from_urls(urls, source="osv")
    for affected in _affected(record):
        for rng in affected.get("ranges") or []:
            if rng.get("type") != "GIT":
                continue
            parsed = parse_repo_url(rng.get("repo") or "")
            if not parsed:
                log.info("%s: ignoring GIT range on a repository outside GitHub, GitLab and Bitbucket: %s",
                         record.get("id", "?"), rng.get("repo"))
                continue
            host, owner, repo = parsed
            for event in rng.get("events") or []:
                sha = (event.get("fixed") or "").lower()
                if _HEX_SHA.fullmatch(sha):  # untrusted data: only real commit ids
                    commits.append(FixCommit(owner, repo, sha, "osv", host))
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
    # Advisory has one package/ecosystem: the first affected entry that names one. Fix commits
    # still come from all affected entries (see extract_fix_commits).
    pkg = next((a["package"] for a in _affected(record) if isinstance(a.get("package"), dict)), {})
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


# --- watcher feed --------------------------------------------------------------------------


def ts_key(ts: str):
    """Sort/compare key for OSV timestamps. Plain string comparison breaks when fractional
    seconds differ in length ("...05Z" sorts after "...05.5Z"), so parse when possible."""
    try:
        dt = datetime.fromisoformat(ts.strip())  # 3.11+ accepts "Z"
    except ValueError:
        return (1, ts)  # unparseable: keep a deterministic order after real timestamps
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=UTC)
    return (0, dt.astimezone(UTC).isoformat())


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
            if since is not None and ts_key(ts) <= ts_key(since):
                break  # file is sorted newest first
            if _skip_id(vuln_id):
                continue
            out.append((ts, vuln_id))
            if since is None and len(out) >= 50:
                break
    return out
