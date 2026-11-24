import json
from pathlib import Path

import httpx
import pytest

from aftershock.sources import nvd

FIX = Path(__file__).parent / "fixtures"


def _client(payload: dict) -> httpx.Client:
    return httpx.Client(transport=httpx.MockTransport(lambda req: httpx.Response(200, json=payload)))


def test_cwe_from_fixture():
    payload = json.loads((FIX / "nvd_CVE-2020-25032.json").read_text(encoding="utf-8"))
    assert nvd.cwe_ids_for_cve("CVE-2020-25032", _client(payload)) == ["CWE-22"]
    # this CVE's NVD references hold no commit URL (only the release tag)
    assert nvd.fix_commits_for_cve("CVE-2020-25032", _client(payload)) == []


def test_commits_from_references():
    cve = {
        "references": [
            {"url": "https://github.com/django/django/commit/5b6b257fa7ec37ff27965358800c67e2dd11c924",
             "tags": ["Patch"]},
            {"url": "https://github.com/lodash/lodash/blob/ddfd9b11a0/lodash.js", "tags": ["Patch"]},
        ],
        "weaknesses": [{"description": [{"value": "NVD-CWE-Other"}, {"value": "CWE-1333"}]}],
    }
    payload = {"totalResults": 1, "vulnerabilities": [{"cve": cve}]}
    commits = nvd.fix_commits_for_cve("CVE-2022-41323", _client(payload))
    assert [(c.repo_slug, c.source) for c in commits] == [("django/django", "nvd")]
    assert nvd.cwe_ids_for_cve("CVE-2022-41323", _client(payload)) == ["CWE-1333"]


def test_unknown_cve():
    payload = {"totalResults": 0, "vulnerabilities": []}
    assert nvd.fix_commits_for_cve("CVE-1999-0000", _client(payload)) == []


@pytest.mark.network
def test_live_cwe():
    assert "CWE-22" in nvd.cwe_ids_for_cve("CVE-2020-25032")
