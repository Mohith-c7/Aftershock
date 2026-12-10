"""NVD 2.0 fallback: fix commits (GitHub, GitLab, Bitbucket) and CWE ids for a CVE.

Without an API key NVD allows 5 requests / 30 s; set NVD_API_KEY to raise that.
"""

from __future__ import annotations

import os

import httpx

from aftershock.models import FixCommit
from aftershock.sources import client_scope, commits_from_urls, get

API_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"


def fetch_cve(cve_id: str, client: httpx.Client | None = None) -> dict | None:
    """The NVD `cve` object for a CVE id, or None if NVD does not know it."""
    headers = {"apiKey": os.environ["NVD_API_KEY"]} if os.environ.get("NVD_API_KEY") else {}
    with client_scope(client) as c:
        resp = get(c, API_URL, params={"cveId": cve_id}, headers=headers)
    if resp.status_code == 404:
        return None
    resp.raise_for_status()
    vulns = resp.json().get("vulnerabilities") or []
    return vulns[0].get("cve") if vulns else None


def commits_from_cve(cve: dict) -> list[FixCommit]:
    """Commit URLs among a CVE's references (the 'Patch' tag is too noisy to rely on)."""
    return commits_from_urls([r.get("url", "") for r in cve.get("references") or []], "nvd")


def cwes_from_cve(cve: dict) -> list[str]:
    """CWE-* ids from a CVE's weaknesses (drops NVD-CWE-Other / NVD-CWE-noinfo)."""
    out: list[str] = []
    for w in cve.get("weaknesses") or []:
        for d in w.get("description") or []:
            value = d.get("value", "")
            if value.startswith("CWE-") and value not in out:
                out.append(value)
    return out


def fix_commits_for_cve(cve_id: str, client: httpx.Client | None = None) -> list[FixCommit]:
    """Fix commits that NVD lists for a CVE (source='nvd')."""
    cve = fetch_cve(cve_id, client)
    return commits_from_cve(cve) if cve else []


def cwe_ids_for_cve(cve_id: str, client: httpx.Client | None = None) -> list[str]:
    """CWE ids that NVD assigns to a CVE."""
    cve = fetch_cve(cve_id, client)
    return cwes_from_cve(cve) if cve else []
