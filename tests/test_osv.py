import json
from pathlib import Path

import httpx
import pytest

from aftershock.models import Advisory, FixCommit
from aftershock.sources import osv

FIX = Path(__file__).parent / "fixtures"
FLASK_SHA = "67c4b2cc98ae87cf1fa7df4f97fd81b40c79b895"


def load(name: str) -> dict:
    return json.loads((FIX / name).read_text(encoding="utf-8"))


def test_extract_from_web_reference():
    commits = osv.extract_fix_commits(load("osv_GHSA-xc3p-ff3m-f46v.json"))
    assert commits == [FixCommit("corydolphin", "flask-cors", FLASK_SHA, "osv")]


def test_pysec_twin_has_no_commit():
    assert osv.extract_fix_commits(load("osv_PYSEC-2020-43.json")) == []


def test_extract_from_git_range_and_fix_ref_dedupes():
    commits = osv.extract_fix_commits(load("osv_PYSEC-2022-304.json"))
    assert commits == [
        FixCommit("django", "django", "5b6b257fa7ec37ff27965358800c67e2dd11c924", "osv")
    ]


def test_extract_normalizes_and_handles_suffixes():
    record = {
        "id": "X",
        "references": [
            {"type": "FIX", "url": "https://github.com/Owner/Repo.git/commit/ABCDEF1.patch"},
            {"type": "WEB", "url": "https://github.com/owner/repo/commit/"
                                   "abcdef1234567890abcdef1234567890abcdef12#diff-1"},
            {"type": "WEB", "url": "https://github.com/owner/repo/pull/12"},
            {"type": "WEB", "url": "https://gitlab.com/o/r/commit/abcdef1234"},
        ],
        "affected": [{"ranges": [
            {"type": "GIT", "repo": "https://github.com/Other/Lib.git",
             "events": [{"introduced": "0"}, {"fixed": "1234567890"}]},
            {"type": "GIT", "repo": "https://gitlab.com/x/y", "events": [{"fixed": "aaaaaaa"}]},
        ]}],
    }
    commits = osv.extract_fix_commits(record)
    assert [(c.host, c.owner, c.repo, c.sha) for c in commits] == [
        # the full 40-hex sha replaces its 7-char abbreviation (audit #26)
        ("github.com", "owner", "repo", "abcdef1234567890abcdef1234567890abcdef12"),
        ("gitlab.com", "o", "r", "abcdef1234"),
        ("github.com", "other", "lib", "1234567890"),
        ("gitlab.com", "x", "y", "aaaaaaa"),
    ]


def test_parse_record_fields():
    adv = osv.parse_record(load("osv_GHSA-xc3p-ff3m-f46v.json"))
    assert adv.id == "GHSA-xc3p-ff3m-f46v"
    assert adv.ecosystem == "PyPI" and adv.package == "flask-cors"
    assert adv.cwe_ids == ["CWE-22"]
    assert adv.severity == "HIGH"
    assert "PYSEC-2020-43" in adv.aliases
    assert adv.fix_commits[0].sha == FLASK_SHA


def test_parse_record_severity_fallback():
    adv = osv.parse_record({"id": "X", "severity": [{"type": "CVSS_V3", "score": "CVSS:3.1/AV:N"}]})
    assert adv.severity == "CVSS:3.1/AV:N"
    assert adv.ecosystem == "" and adv.fix_commits == []


def test_merge_prefers_ghsa_and_unions():
    pysec = osv.parse_record(load("osv_PYSEC-2022-304.json"))
    ghsa = Advisory(id="GHSA-qrw5-5h28-6cmg", aliases=["CVE-2022-41323", "PYSEC-2022-304"],
                    summary="ReDoS", cwe_ids=["CWE-1333"],
                    fix_commits=[FixCommit("django", "django", "5b6b257f")])
    merged = osv.merge_advisories([pysec, ghsa])
    assert merged.id == "GHSA-qrw5-5h28-6cmg"
    assert merged.summary == "ReDoS"
    assert "PYSEC-2022-304" in merged.aliases and "CVE-2022-41323" in merged.aliases
    assert merged.id not in merged.aliases
    assert merged.package == "django"
    assert merged.cwe_ids == ["CWE-1333"]
    assert [c.sha for c in merged.fix_commits] == ["5b6b257fa7ec37ff27965358800c67e2dd11c924"]


def test_merge_flask_cors_twins():
    advs = [osv.parse_record(load(n)) for n in
            ("osv_PYSEC-2020-43.json", "osv_GHSA-xc3p-ff3m-f46v.json")]
    merged = osv.merge_advisories(advs)
    assert merged.id == "GHSA-xc3p-ff3m-f46v"
    assert sorted(merged.aliases) == ["CVE-2020-25032", "PYSEC-2020-43"]
    assert len(merged.fix_commits) == 1


def _mock_client(handler) -> httpx.Client:
    return httpx.Client(transport=httpx.MockTransport(handler))


def test_fetch_advisory_merges_aliases_and_ignores_404():
    records = {r["id"]: r for r in (load("osv_PYSEC-2020-43.json"),
                                    load("osv_GHSA-xc3p-ff3m-f46v.json"))}
    seen = []

    def handler(req: httpx.Request) -> httpx.Response:
        vid = req.url.path.rsplit("/", 1)[-1]
        seen.append(vid)
        if vid in records:
            return httpx.Response(200, json=records[vid])
        return httpx.Response(404, json={"code": 5, "message": "Bug not found."})

    adv = osv.fetch_advisory("PYSEC-2020-43", client=_mock_client(handler))
    assert adv.id == "GHSA-xc3p-ff3m-f46v"
    assert adv.fix_commits[0].sha == FLASK_SHA
    assert "CVE-2020-25032" in seen
    assert osv.fetch_advisory("GHSA-nope", client=_mock_client(handler)) is None


def test_modified_since():
    csv = ("2026-11-23T00:00:03Z,MAL-2026-1\n2026-11-23T00:00:02Z,GHSA-a\n"
           "2026-11-22T00:00:00Z,PYSEC-b\n2026-11-21T00:00:00Z,GHSA-c\n")
    client = _mock_client(lambda req: httpx.Response(200, text=csv))
    assert osv.modified_since("PyPI", "2026-11-21T12:00:00Z", client) == [
        ("2026-11-23T00:00:02Z", "GHSA-a"), ("2026-11-22T00:00:00Z", "PYSEC-b")]
    assert len(osv.modified_since("PyPI", None, client)) == 3


def test_modified_since_compares_timestamps_not_strings():
    # "...05.5Z" is newer than "...05Z" but sorts before it as a string.
    csv = "2026-11-23T00:00:05.5Z,GHSA-new\n2026-11-23T00:00:05Z,GHSA-old\n"
    client = _mock_client(lambda req: httpx.Response(200, text=csv))
    assert osv.modified_since("PyPI", "2026-11-23T00:00:05Z", client) == [
        ("2026-11-23T00:00:05.5Z", "GHSA-new")]
    assert osv.ts_key("2026-11-23T00:00:05.5Z") > osv.ts_key("2026-11-23T00:00:05Z")


@pytest.mark.network
def test_live_fetch_advisory():
    adv = osv.fetch_advisory("GHSA-xc3p-ff3m-f46v")
    assert adv is not None and adv.id == "GHSA-xc3p-ff3m-f46v"
    assert any(c.repo_slug == "corydolphin/flask-cors" and c.sha == FLASK_SHA
               for c in adv.fix_commits)


@pytest.mark.network
def test_live_fetch_unknown_and_modified():
    assert osv.fetch_record("GHSA-0000-0000-0000") is None
    rows = osv.modified_since("PyPI", None)
    assert 0 < len(rows) <= 50 and not any(i.startswith("MAL-") for _, i in rows)


def test_git_range_fixed_must_be_hex_sha():
    from aftershock.sources.osv import extract_fix_commits

    rec = {"affected": [{"ranges": [{"type": "GIT", "repo": "https://github.com/o/r",
                                      "events": [{"fixed": "x/../../../evil"}, {"fixed": "abcdef1"}]}]}]}
    assert [c.sha for c in extract_fix_commits(rec)] == ["abcdef1"]
