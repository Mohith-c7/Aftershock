"""Tests for the triage dashboard."""

from __future__ import annotations

import json
from pathlib import Path

import pytest
import yaml

pytest.importorskip("fastapi")
pytest.importorskip("jinja2")

from fastapi.testclient import TestClient

from aftershock.db import Store
from aftershock.models import Advisory, Finding, FixCommit, Rule, ValidationResult
from aftershock.web.app import create_app

ADV_ID = "GHSA-xc3p-ff3m-f46v"
SHA = "67c4b2cc98ae87cf1fa7df4f97fd81b40c79b895"
RULE_YAML = """\
rules:
  - id: flask-cors-path-traversal
    languages: [python]
    severity: ERROR
    message: unsanitized path
    pattern: os.path.join($A, $B)
"""
SNIPPET = 'if x < 1 && y > 2: render("<script>alert(1)</script>")'


@pytest.fixture()
def db(tmp_path: Path) -> dict:
    path = tmp_path / "ph.db"
    store = Store(path)
    store.save_advisory(
        Advisory(
            id=ADV_ID,
            aliases=["CVE-2020-25032", "PYSEC-2020-43"],
            summary="Directory traversal in Flask-CORS",
            ecosystem="PyPI",
            package="flask-cors",
            cwe_ids=["CWE-22"],
            severity="HIGH",
            modified="2024-01-01T00:00:00Z",
            fix_commits=[FixCommit(owner="corydolphin", repo="flask-cors", sha=SHA)],
        )
    )
    rule_id = store.save_rule(
        Rule(
            advisory_id=ADV_ID,
            rule_id="flask-cors-path-traversal",
            language="python",
            yaml=RULE_YAML,
            status="validated",
            rounds=2,
            explanation="Request path is joined without normalisation.",
            validation=ValidationResult(syntax_ok=True, matches_before=2, matches_after=0, matches_mutant=1),
        )
    )
    finding_id = store.save_finding(
        Finding(
            rule_db_id=rule_id,
            advisory_id=ADV_ID,
            target="acme/webapp",
            path="app/views.py",
            start_line=42,
            end_line=43,
            snippet=SNIPPET,
        )
    )
    store.close()
    return {"path": path, "rule_id": rule_id, "finding_id": finding_id}


@pytest.fixture()
def client(db: dict) -> TestClient:
    return TestClient(create_app(db["path"]), base_url="http://127.0.0.1")


def test_overview(client: TestClient):
    r = client.get("/")
    assert r.status_code == 200
    assert "Overview" in r.text
    assert "Directory traversal in Flask-CORS" in r.text and "Triage queue" in r.text
    assert "app/views.py:42" in r.text


def test_advisories(client: TestClient):
    r = client.get("/advisories")
    assert r.status_code == 200
    assert ADV_ID in r.text
    assert "flask-cors" in r.text
    assert "CWE-22" in r.text
    assert f"https://github.com/corydolphin/flask-cors/commit/{SHA}" in r.text
    assert "1 active" in r.text


def test_rules_list_and_filter(client: TestClient, db: dict):
    r = client.get("/rules")
    assert r.status_code == 200
    assert f'href="/rules/{db["rule_id"]}"' in r.text
    r = client.get("/rules?status=validated")
    assert "flask-cors-path-traversal" in r.text
    r = client.get("/rules?status=rejected")
    assert r.status_code == 200
    assert f'href="/rules/{db["rule_id"]}"' not in r.text
    r = client.get(f"/rules?advisory={ADV_ID}")
    assert f'href="/rules/{db["rule_id"]}"' in r.text


def test_rule_detail(client: TestClient, db: dict):
    r = client.get(f"/rules/{db['rule_id']}")
    assert r.status_code == 200
    assert "os.path.join($A, $B)" in r.text
    assert "Request path is joined without normalisation." in r.text
    assert f'href="/advisories/{ADV_ID}"' in r.text
    assert f"https://github.com/corydolphin/flask-cors/commit/{SHA}" in r.text
    assert "Retire this rule" in r.text
    assert "st-pass" in r.text and "st-fail" not in r.text


def test_rule_not_found(client: TestClient):
    r = client.get("/rules/9999")
    assert r.status_code == 404 and "Rule #9999 does not exist." in r.text and "<html" in r.text
    r = client.get("/rules/not-a-number")
    assert r.status_code == 404 and "<html" in r.text and "{" not in r.text.split('id="content" tabindex="-1">')[1][:300]


def test_findings_escaped(client: TestClient):
    r = client.get("/findings")
    assert r.status_code == 200
    assert "acme/webapp" in r.text
    assert "app/views.py:42-43" in r.text
    assert "<script>alert(1)</script>" not in r.text
    assert "&lt;script&gt;alert(1)&lt;/script&gt;" in r.text
    assert "x &lt; 1 &amp;&amp; y &gt; 2" in r.text


def test_set_finding_status(client: TestClient, db: dict):
    fid = db["finding_id"]
    r = client.post(
        f"/findings/{fid}/status",
        data={"status": "confirmed", "next": "/findings?status=new"},
        follow_redirects=False,
    )
    assert r.status_code == 303
    assert r.headers["location"] == "/findings?status=new"
    assert "acme/webapp" not in client.get("/findings?status=new").text
    assert "acme/webapp" in client.get("/findings?status=confirmed").text

    # off-site redirect targets are refused
    r = client.post(
        f"/findings/{fid}/status",
        data={"status": "dismissed", "next": "//evil.example/"},
        follow_redirects=False,
    )
    assert r.status_code == 303
    assert r.headers["location"] == "/findings"
    store = Store(db["path"])
    try:
        assert store.list_findings()[0].status == "dismissed"
    finally:
        store.close()


def test_set_finding_status_referer_fallback(client: TestClient, db: dict):
    r = client.post(
        f"/findings/{db['finding_id']}/status",
        data={"status": "confirmed"},
        headers={"referer": "http://127.0.0.1/findings?status=confirmed"},
        follow_redirects=False,
    )
    assert r.status_code == 303
    assert r.headers["location"] == "/findings?status=confirmed"


def test_findings_page_has_triage_forms(client: TestClient, db: dict):
    text = client.get("/findings").text
    assert f'action="/findings/{db["finding_id"]}/status"' in text
    assert 'method="post"' in text
    assert 'value="confirmed"' in text and 'value="dismissed"' in text


def test_set_finding_status_errors(client: TestClient, db: dict):
    fid = db["finding_id"]
    assert client.post(f"/findings/{fid}/status", data={"status": "bogus"}).status_code == 400
    assert client.post("/findings/9999/status", data={"status": "confirmed"}).status_code == 404
    assert client.get(f"/findings/{fid}/status").status_code == 405


def test_export_rules(client: TestClient):
    r = client.get("/export/rules.yaml")
    assert r.status_code == 200
    assert r.headers["content-type"].startswith("text/yaml")
    assert "attachment" in r.headers["content-disposition"]
    pack = yaml.safe_load(r.text)
    assert [x["id"] for x in pack["rules"]] == [f"aftershock.{ADV_ID.lower()}.flask-cors-path-traversal"]


def test_export_sarif(client: TestClient, db: dict):
    r = client.get("/export/findings.sarif")
    assert r.status_code == 200
    assert r.headers["content-type"].startswith("application/json")
    sarif = json.loads(r.text)
    assert sarif["version"] == "2.1.0"
    assert len(sarif["runs"][0]["results"]) == 1

    client.post(f"/findings/{db['finding_id']}/status", data={"status": "dismissed"})
    sarif = json.loads(client.get("/export/findings.sarif").text)
    assert sarif["runs"][0]["results"] == []


def test_empty_db(tmp_path: Path):
    c = TestClient(create_app(tmp_path / "empty.db"), base_url="http://127.0.0.1")
    for url in ("/", "/advisories", "/rules", "/findings"):
        assert c.get(url).status_code == 200
    assert yaml.safe_load(c.get("/export/rules.yaml").text) == {"rules": []}
    assert json.loads(c.get("/export/findings.sarif").text)["runs"][0]["results"] == []


def test_cross_site_post_is_refused(client: TestClient, db: dict):
    url = f"/findings/{db['finding_id']}/status"
    for headers in ({"origin": "https://evil.example"}, {"referer": "https://evil.example/x"}, {"origin": "null"}):
        r = client.post(url, data={"status": "dismissed"}, headers=headers, follow_redirects=False)
        assert r.status_code == 403
    store = Store(db["path"])
    try:
        assert store.list_findings()[0].status == "new"
    finally:
        store.close()
    same = client.post(url, data={"status": "confirmed"}, headers={"origin": "http://127.0.0.1"},
                       follow_redirects=False)
    assert same.status_code == 303


def test_dns_rebinding_host_is_refused(db: dict):
    rebind = TestClient(create_app(db["path"]), base_url="http://attacker-rebind.example")
    assert rebind.get("/findings").status_code == 400


# ---- QA fixes ----------------------------------------------------------------------------

def test_security_headers_on_every_response(client: TestClient):
    for r in (client.get("/"), client.get("/nope"), client.post("/findings/1/status", data={"status": "x"})):
        assert r.headers["x-frame-options"] == "DENY"
        assert "frame-ancestors 'none'" in r.headers["content-security-policy"]
        assert r.headers["x-content-type-options"] == "nosniff"


def test_error_pages_are_html(client: TestClient):
    r = client.get("/definitely-missing")
    assert r.status_code == 404 and "This page does not exist." in r.text and "Aftershock" in r.text


def test_head_and_healthz(client: TestClient):
    assert client.head("/").status_code == 200
    assert client.head("/findings").status_code == 200
    r = client.get("/healthz")
    assert r.status_code == 200 and r.text == "ok"


def test_big_form_is_refused(client: TestClient):
    r = client.post("/findings/1/status", content=b"status=new&x=" + b"a" * 10_000,
                    headers={"content-type": "application/x-www-form-urlencoded"})
    assert r.status_code == 413


def test_advisory_page(client: TestClient, db: dict):
    r = client.get(f"/advisories/{ADV_ID}")
    assert r.status_code == 200 and ADV_ID in r.text and "Rules (1)" in r.text
    assert f"https://osv.dev/vulnerability/{ADV_ID}" in r.text
    assert client.get("/advisories/GHSA-none").status_code == 404


def test_rule_can_be_retired_and_reenabled(client: TestClient, db: dict):
    rid = db["rule_id"]
    r = client.post(f"/rules/{rid}/status", data={"status": "rejected"}, follow_redirects=False)
    assert r.status_code == 303
    assert "Re-enable this rule" in client.get(f"/rules/{rid}").text
    assert client.post(f"/rules/{rid}/status", data={"status": "validated"}).status_code == 200
    assert client.post(f"/rules/{rid}/status", data={"status": "draft"}).status_code == 400
    assert client.post("/rules/9999/status", data={"status": "rejected"}).status_code == 404


def test_overview_counts_are_inside_links(client: TestClient, db: dict):
    page = client.get("/").text
    assert '<a href="/rules?status=validated">1 active</a>' in page
    assert '<a href="/findings?status=confirmed"><span data-count="confirmed">0</span> confirmed</a>' in page


# ---- redesigned dashboard ---------------------------------------------------------------------

def test_stylesheet_is_served_locally(client: TestClient):
    page = client.get("/").text
    assert '<link rel="stylesheet" href="/static/app.css">' in page
    css = client.get("/static/app.css")
    assert css.status_code == 200 and "--accent" in css.text
    assert "https://" not in page.split("<body>")[0]  # nothing loaded from the network


def test_finding_detail_page(client: TestClient, db: dict):
    fid = db["finding_id"]
    r = client.get(f"/findings/{fid}")
    assert r.status_code == 200
    assert "app/views.py:42-43" in r.text and "acme/webapp" in r.text
    assert "&lt;script&gt;alert(1)&lt;/script&gt;" in r.text and "<script>alert(1)" not in r.text
    assert f'action="/findings/{fid}/status"' in r.text and "Why this was flagged" in r.text
    assert client.get("/findings/9999").status_code == 404


def test_findings_search_sort_and_counts(client: TestClient):
    assert "acme/webapp" in client.get("/findings?q=views.py").text
    assert "acme/webapp" in client.get("/findings?q=FLASK-CORS").text  # package, case-insensitive
    miss = client.get("/findings?q=nothing-like-this")
    assert "No findings match" in miss.text and "acme/webapp" not in miss.text
    assert client.get("/findings?sort=oldest&page=99").status_code == 200  # clamps to the last page
    assert 'data-count="new">1<' in client.get("/findings").text  # needs-triage counter


def test_sidebar_shows_open_count(client: TestClient):
    assert 'aria-label="1 need triage"' in client.get("/rules").text


def test_advisories_search(client: TestClient):
    assert ADV_ID in client.get("/advisories?q=cors").text
    assert "No advisories match" in client.get("/advisories?q=zzz").text


def test_empty_database_shows_getting_started(tmp_path):
    c = TestClient(create_app(tmp_path / "empty.db"), base_url="http://127.0.0.1")
    assert "aftershock scan" in c.get("/").text
    assert "aftershock ingest" in c.get("/advisories").text
    assert "aftershock hunt" in c.get("/rules").text


# ---- micro-interactions (JSON triage for the dashboard script) ------------------------------

def test_triage_returns_json_with_counts_for_the_script(client: TestClient, db: dict):
    fid = db["finding_id"]
    r = client.post(f"/findings/{fid}/status", data={"status": "dismissed"}, headers={"Accept": "application/json"})
    assert r.status_code == 200
    body = r.json()
    assert body == {"id": fid, "status": "dismissed", "previous": "new",
                    "counts": {"new": 0, "confirmed": 0, "dismissed": 1}}
    undo = client.post(f"/findings/{fid}/status", data={"status": "new"}, headers={"Accept": "application/json"})
    assert undo.json()["previous"] == "dismissed" and undo.json()["counts"]["new"] == 1
    missing = client.post("/findings/9999/status", data={"status": "new"}, headers={"Accept": "application/json"})
    assert missing.status_code == 404 and missing.json() == {"error": "Finding #9999 does not exist."}


def test_rule_status_json_and_errors(client: TestClient, db: dict):
    rid = db["rule_id"]
    r = client.post(f"/rules/{rid}/status", data={"status": "rejected"}, headers={"Accept": "application/json"})
    assert r.json() == {"id": rid, "status": "rejected", "previous": "validated", "change": "retired",
                        "undo": {"rule": rid, "status": "validated"}}


def test_scripts_are_served_and_csp_allows_them(client: TestClient):
    page = client.get("/")
    assert '<script src="/static/app.js" defer></script>' in page.text
    assert "script-src" not in page.headers["content-security-policy"]  # default-src 'self' covers them
    assert client.get("/static/app.js").status_code == 200
    assert client.get("/static/theme.js").status_code == 200


def test_code_context_and_explanation_render(tmp_path):
    import json as _json
    path = tmp_path / "ctx.db"
    store = Store(path)
    store.save_advisory(Advisory(id=ADV_ID, summary="Traversal", package="flask-cors"))
    rid = store.save_rule(Rule(ADV_ID, "r", "python", RULE_YAML, status="validated",
                               explanation="Path bypass (CWE-22): source=request.path; sink=try_match; fix=unquote first",
                               validation=ValidationResult(syntax_ok=True, matches_before=1)))
    ctx = _json.dumps({"start": 6, "lines": ["def check(x):", "    if try_match(request.path, x):", "        return True"]})
    fid = store.save_finding(Finding(rule_db_id=rid, advisory_id=ADV_ID, target="t", path="a.py", start_line=7,
                                     end_line=7, snippet="if try_match(request.path, x):", context=ctx))
    store.close()
    c = TestClient(create_app(path), base_url="http://127.0.0.1")
    page = c.get(f"/findings/{fid}").text
    assert '<span class="ln hit"><span class="no">7</span>' in page and '<span class="no">6</span>' in page
    assert "Untrusted input</dt><dd>request.path" in page and "Reaches</dt><dd>try_match" in page
    assert "source=" not in page


def test_explain_parts():
    from aftershock.web.app import explain_parts

    assert explain_parts("hand-written") == {}
    assert explain_parts("Plain words") == {"summary": "Plain words"}
    assert explain_parts("Bug: source=a; sink=b; fix=c") == {"summary": "Bug", "source": "a", "sink": "b", "fix": "c"}


def test_review_rule_page_and_accept(tmp_path):
    path = tmp_path / "review.db"
    store = Store(path)
    v = ValidationResult(syntax_ok=True, matches_before=1, matches_after=0, matches_mutant=1,
                         fixed_repo_matches=2, fixed_repo_locations=["lib/a.py:3", "lib/b.py:9"])
    rid = store.save_rule(Rule(ADV_ID, "broad-rule", "python", RULE_YAML, status="review", validation=v))
    store.close()
    c = TestClient(create_app(path), base_url="http://127.0.0.1")
    page = c.get(f"/rules/{rid}").text
    assert "Needs review" in page and "This rule needs your review." in page and "lib/b.py:9" in page
    assert "Accept rule" in page and 'value="rejected"' in page
    assert 'aria-label="1 rules need review"' in page
    assert "Needs review" in c.get("/rules?status=review").text
    assert "1 to review" in c.get("/").text
    r = c.post(f"/rules/{rid}/status", data={"status": "validated"}, headers={"Accept": "application/json"})
    assert r.json() == {"id": rid, "status": "validated", "previous": "review", "change": "accepted",
                        "undo": {"rule": rid, "status": "review"}}
    assert "Retire this rule" in c.get(f"/rules/{rid}").text
    undo = c.post(f"/rules/{rid}/status", data={"status": "review"}, headers={"Accept": "application/json"})
    assert undo.json()["status"] == "review" and "Accept rule" in c.get(f"/rules/{rid}").text


def test_static_files_can_be_kept_but_pages_cannot(client):
    """Fonts, the stylesheet and the script are public: the browser may keep them and revalidate.
    Pages hold findings, so they are never stored."""
    font = client.get("/static/Geist-Variable.woff2")
    assert font.status_code == 200 and font.headers["cache-control"] == "no-cache"
    again = client.get("/static/Geist-Variable.woff2", headers={"If-None-Match": font.headers["etag"]})
    assert again.status_code == 304
    assert client.get("/").headers["cache-control"] == "no-store"
