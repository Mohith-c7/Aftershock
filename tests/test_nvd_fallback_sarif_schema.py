"""The NVD fallback in `ingest`, end to end over a fake HTTP server, and SARIF output checked
against the official OASIS SARIF 2.1.0 JSON schema (tests/fixtures/sarif-schema-2.1.0.json,
from https://github.com/oasis-tcs/sarif-spec, sarif-2.1/schema)."""

from __future__ import annotations

import json
from pathlib import Path

import httpx
import pytest

from aftershock import pipeline, sources
from aftershock.config import Settings
from aftershock.db import Store
from aftershock.export import findings_to_sarif
from aftershock.models import Advisory, Finding, FixCommit, Rule, ValidationResult

SHA = "0123456789abcdef0123456789abcdef01234567"
NVD = "services.nvd.nist.gov"


def _settings(tmp_path: Path) -> Settings:
    return Settings(data_dir=tmp_path, model="m", max_repair_rounds=1, github_token=None)


def _osv(vuln_id: str, aliases=(), refs=()) -> dict:
    return {"id": vuln_id, "aliases": list(aliases), "summary": "s", "modified": "2026-01-01T00:00:00Z",
            "references": [{"type": "WEB", "url": u} for u in refs],
            "affected": [{"package": {"ecosystem": "PyPI", "name": "pkg"}}]}


def _nvd(cve: str, urls=(), cwes=()) -> dict:
    return {"vulnerabilities": [{"cve": {
        "id": cve,
        "references": [{"url": u, "tags": ["Patch"]} for u in urls],
        "weaknesses": [{"description": [{"lang": "en", "value": c} for c in cwes]}],
    }}]}


def _serve(monkeypatch, osv_records: dict, nvd_answers: dict) -> list[str]:
    """Route pipeline's HTTP client to fake OSV / NVD answers; returns the URLs requested."""
    seen: list[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen.append(str(request.url))
        if request.url.host == "api.osv.dev":
            rec = osv_records.get(request.url.path.rsplit("/", 1)[-1])
            return httpx.Response(200, json=rec) if rec else httpx.Response(404, json={})
        if request.url.host == NVD:
            answer = nvd_answers.get(request.url.params.get("cveId"))
            if isinstance(answer, int):
                return httpx.Response(answer, json={})
            return httpx.Response(200, json=answer or {"vulnerabilities": []})
        return httpx.Response(599)

    monkeypatch.setattr(pipeline, "_client", lambda settings: httpx.Client(transport=httpx.MockTransport(handler)))
    monkeypatch.setattr(sources.time, "sleep", lambda s: None)  # the one retry on 5xx must not slow tests
    return seen


def test_nvd_supplies_fix_commits_when_osv_has_none(tmp_path, monkeypatch):
    seen = _serve(monkeypatch,
                  {"GHSA-x": _osv("GHSA-x", aliases=["CVE-2026-1"])},
                  {"CVE-2026-1": _nvd("CVE-2026-1", [f"https://github.com/o/r/commit/{SHA}"])})
    store = Store(tmp_path / "a.db")
    adv = pipeline.ingest("GHSA-x", store, _settings(tmp_path))
    assert adv.fix_commits == [FixCommit("o", "r", SHA, "nvd")]
    assert store.get_advisory("GHSA-x").fix_commits == adv.fix_commits  # stored with the commits
    assert any(NVD in u and "cveId=CVE-2026-1" in u for u in seen)


def test_nvd_fallback_accepts_gitlab_and_bitbucket_fixes(tmp_path, monkeypatch):
    _serve(monkeypatch, {"GHSA-x": _osv("GHSA-x", aliases=["CVE-2026-1"])},
           {"CVE-2026-1": _nvd("CVE-2026-1", [f"https://gitlab.com/grp/sub/proj/-/commit/{SHA}",
                                              f"https://bitbucket.org/ws/repo/commits/{SHA}"])})
    adv = pipeline.ingest("GHSA-x", Store(tmp_path / "a.db"), _settings(tmp_path))
    assert [(c.host, c.owner, c.repo) for c in adv.fix_commits] == [
        ("gitlab.com", "grp/sub", "proj"), ("bitbucket.org", "ws", "repo")]


def test_osv_fix_commits_mean_nvd_is_not_asked(tmp_path, monkeypatch):
    seen = _serve(monkeypatch,
                  {"GHSA-x": _osv("GHSA-x", aliases=["CVE-2026-1"], refs=[f"https://github.com/o/r/commit/{SHA}"])},
                  {})
    adv = pipeline.ingest("GHSA-x", Store(tmp_path / "a.db"), _settings(tmp_path))
    assert adv.fix_commits[0].source == "osv"
    assert not any(NVD in u for u in seen)


def test_cve_unknown_to_osv_is_looked_up_in_nvd(tmp_path, monkeypatch):
    _serve(monkeypatch, {}, {"CVE-2026-2": _nvd("CVE-2026-2", [f"https://github.com/o/r/commit/{SHA}"])})
    adv = pipeline.ingest("cve-2026-2", Store(tmp_path / "a.db"), _settings(tmp_path))
    assert adv.id == "CVE-2026-2" and adv.fix_commits == [FixCommit("o", "r", SHA, "nvd")]


def test_unknown_non_cve_id_is_none(tmp_path, monkeypatch):
    seen = _serve(monkeypatch, {}, {})
    assert pipeline.ingest("GHSA-none", Store(tmp_path / "a.db"), _settings(tmp_path)) is None
    assert not any(NVD in u for u in seen)


def test_nvd_client_error_on_one_alias_moves_on_to_the_next(tmp_path, monkeypatch):
    _serve(monkeypatch, {"GHSA-x": _osv("GHSA-x", aliases=["CVE-2026-1", "CVE-2026-3"])},
           {"CVE-2026-1": 403, "CVE-2026-3": _nvd("CVE-2026-3", [f"https://github.com/o/r/commit/{SHA}"])})
    adv = pipeline.ingest("GHSA-x", Store(tmp_path / "a.db"), _settings(tmp_path))
    assert adv.fix_commits == [FixCommit("o", "r", SHA, "nvd")]


def test_nvd_outage_is_raised_so_the_watcher_retries_later(tmp_path, monkeypatch):
    _serve(monkeypatch, {"GHSA-x": _osv("GHSA-x", aliases=["CVE-2026-1"])}, {"CVE-2026-1": 503})
    with pytest.raises(httpx.HTTPStatusError) as err:
        pipeline.ingest("GHSA-x", Store(tmp_path / "a.db"), _settings(tmp_path))
    assert pipeline.is_transient(err.value)


def test_nvd_without_commits_stores_the_advisory_without_fixes(tmp_path, monkeypatch):
    _serve(monkeypatch, {"GHSA-x": _osv("GHSA-x", aliases=["CVE-2026-1"])},
           {"CVE-2026-1": _nvd("CVE-2026-1", ["https://example.com/advisory"])})
    store = Store(tmp_path / "a.db")
    adv = pipeline.ingest("GHSA-x", store, _settings(tmp_path))
    assert adv.fix_commits == [] and store.get_advisory("GHSA-x") is not None


# ---- SARIF against the official schema --------------------------------------------------------
jsonschema = pytest.importorskip("jsonschema")
SCHEMA = json.loads((Path(__file__).parent / "fixtures" / "sarif-schema-2.1.0.json").read_text(encoding="utf-8"))
RULE_YAML = ("rules:\n- id: {rid}\n  languages: [python]\n  severity: ERROR\n  message: bad\n"
             "  pattern: eval(...)\n  metadata:\n    cwe: ['CWE-95: Eval Injection']\n")


def _validate(sarif: dict) -> None:
    validator = jsonschema.Draft4Validator(SCHEMA)  # the schema declares draft-04
    errors = sorted(validator.iter_errors(sarif), key=lambda e: list(e.path))
    assert not errors, "\n".join(f"{list(e.path)}: {e.message}" for e in errors[:10])


def _sample() -> tuple[list[Finding], dict[int, Rule], dict[str, Advisory]]:
    vr = ValidationResult(syntax_ok=True, matches_before=1, matches_after=0, matches_mutant=1)
    rules = {
        1: Rule("GHSA-aaaa-bbbb-cccc", "eval-input", "python", RULE_YAML.format(rid="eval-input"),
                status="validated", validation=vr, id=1, commit_url=f"https://github.com/o/r/commit/{SHA}"),
        2: Rule("CVE-2026-9", "other", "python", RULE_YAML.format(rid="other"), status="validated",
                validation=vr, id=2),
    }
    advisories = {
        "GHSA-aaaa-bbbb-cccc": Advisory(id="GHSA-aaaa-bbbb-cccc", aliases=["CVE-2026-8"], summary="Eval of input",
                                        package="pkg", ecosystem="PyPI", cwe_ids=["CWE-95"], severity="CRITICAL",
                                        fix_commits=[FixCommit("o", "r", SHA)]),
    }  # CVE-2026-9 has no stored advisory: the export must still be valid
    findings = [
        Finding(rule_db_id=1, advisory_id="GHSA-aaaa-bbbb-cccc", target="acme/app", path="src/a.py",
                start_line=3, end_line=4, snippet="eval(request.args['x'])\n", status="new", id=10),
        Finding(rule_db_id=1, advisory_id="GHSA-aaaa-bbbb-cccc", target="./local dir", path="ü/b c.py",
                start_line=1, end_line=1, snippet="", status="confirmed", id=11),
        Finding(rule_db_id=2, advisory_id="CVE-2026-9", target="acme/app", path="x.py",
                start_line=7, end_line=7, snippet="eval(y)", status="new", id=12),
        Finding(rule_db_id=2, advisory_id="CVE-2026-9", target="acme/app", path="gone.py",
                start_line=1, end_line=1, snippet="eval(z)", status="dismissed", id=13),
    ]
    return findings, rules, advisories


def test_sarif_export_is_valid_against_the_sarif_2_1_0_schema():
    findings, rules, advisories = _sample()
    sarif = findings_to_sarif(findings, rules, advisories)
    _validate(sarif)
    assert sarif["version"] == "2.1.0"
    assert len(sarif["runs"][0]["results"]) == 3  # the dismissed finding is left out


def test_empty_sarif_is_valid_against_the_schema():
    _validate(findings_to_sarif([], {}, {}))


def test_single_target_sarif_is_valid_against_the_schema():
    findings, rules, advisories = _sample()
    _validate(findings_to_sarif([f for f in findings if f.target == "acme/app"], rules, advisories))


def test_the_schema_check_really_rejects_broken_sarif():
    findings, rules, advisories = _sample()
    broken = findings_to_sarif(findings, rules, advisories)
    broken["runs"][0]["results"][0]["level"] = "fatal"  # not a SARIF level
    with pytest.raises(AssertionError):
        _validate(broken)
