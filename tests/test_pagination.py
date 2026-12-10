"""Dashboard lists are filtered, sorted, counted and paged in SQL (QA S-07 / OWASP API4): no page
loads a whole table, and the SQL gives the same answers the old in-memory code did."""

from __future__ import annotations

import pytest

pytest.importorskip("fastapi")

from fastapi.testclient import TestClient

from aftershock.db import Store
from aftershock.models import Advisory, Finding, Rule, ValidationResult
from aftershock.web.app import PAGE_SIZE, create_app

PASSED = ValidationResult(syntax_ok=True, matches_before=1, matches_after=0, matches_mutant=1)
SEVERITIES = ["CRITICAL", "HIGH", "MODERATE", "LOW", "", "CVSS:3.1/AV:N", "medium", " high "]
RANK = {"CRITICAL": 0, "HIGH": 1, "MODERATE": 2, "MEDIUM": 2, "LOW": 3}
RULE_YAML = "rules:\n- id: x\n  message: m\n  severity: ERROR\n  languages: [python]\n  pattern: eval(...)\n"


def _rank(adv: Advisory | None) -> int:
    return RANK.get((adv.severity if adv else "").strip().upper(), 4)


@pytest.fixture()
def big(tmp_path):
    """130 findings over 8 advisories (one finding's advisory is not stored), 120 advisories, 60 rules."""
    path = tmp_path / "a.db"
    store = Store(path)
    for i, sev in enumerate(SEVERITIES):
        store.save_advisory(Advisory(id=f"GHSA-{i}", severity=sev, package=f"pkg{i}",
                                     summary=f"Summary {i} Äpfel 100%_done" if i == 3 else f"Summary {i}"))
    for i in range(112):
        store.save_advisory(Advisory(id=f"PYSEC-{i:03d}", package=f"lib{i}", severity="LOW" if i % 2 else "HIGH"))
    rid = store.save_rule(Rule("GHSA-0", "x", "python", RULE_YAML, status="validated", validation=PASSED))
    for n in range(130):
        adv = f"GHSA-{n % 8}" if n != 129 else "GHSA-missing"
        store.save_finding(Finding(rule_db_id=rid, advisory_id=adv, target="acme/app", path=f"src/f{n}.py",
                                   start_line=n + 1, end_line=n + 1, snippet=f"eval(v{n})"))
    for n in range(0, 130, 3):
        store.set_finding_status(n + 1, "dismissed" if n % 2 else "confirmed")
    for n in range(59):
        store.save_rule(Rule(f"PYSEC-{n:03d}", f"r{n}", "python", RULE_YAML,
                             status="review" if n % 4 == 0 else "validated", validation=PASSED))
    store.close()
    return path


def reference(store: Store, status=None, q="", sort="severity", advisory=None):
    """The old in-memory filter / sort, kept here as the specification."""
    advs = {a.id: a for a in store.list_advisories()}
    items = [f for f in store.list_findings() if (not status or f.status == status)
             and (not advisory or f.advisory_id == advisory)]
    if q.strip():
        needle = q.strip().lower()

        def hay(f):
            a = advs.get(f.advisory_id)
            return " ".join([f.advisory_id, f.target, f.path, f.snippet, a.package if a else "",
                             a.summary if a else ""]).lower()
        items = [f for f in items if needle in hay(f)]
    if sort == "severity":
        items.sort(key=lambda f: (_rank(advs.get(f.advisory_id)), -(f.id or 0)))
    else:
        items.sort(key=lambda f: f.id or 0, reverse=sort == "newest")
    return [f.id for f in items]


@pytest.mark.parametrize("status", [None, "new", "confirmed", "dismissed"])
@pytest.mark.parametrize("sort", ["severity", "newest", "oldest"])
@pytest.mark.parametrize("q", ["", "f1", "PKG3", "äpfel", "100%_", "%", "_", "acme/app", "missing", "nothing-matches"])
def test_sql_matches_the_in_memory_reference(big, status, sort, q):
    store = Store(big)
    want = reference(store, status, q, sort)
    got, total = store.query_findings(status=status, q=q, sort=sort, limit=1000)
    assert [f.id for f in got] == want and total == len(want)


def test_paging_and_advisory_filter(big):
    store = Store(big)
    want = reference(store, sort="severity", advisory="GHSA-3")
    page1, total = store.query_findings(advisory_id="GHSA-3", limit=5)
    page2, _ = store.query_findings(advisory_id="GHSA-3", limit=5, offset=5)
    assert total == len(want) and [f.id for f in page1 + page2] == want[:10]
    assert store.query_findings(exclude_id=1, limit=1000)[1] == 129


def test_like_wildcards_are_literal(big):
    store = Store(big)
    assert store.query_findings(q="100%_done", limit=1000)[1] == len(reference(store, q="100%_done"))
    assert store.query_findings(q="%", limit=1000)[1] == len(reference(store, q="%")) > 0  # only "100%"
    assert store.query_findings(q="1_0", limit=1000)[1] == 0


def test_counts(big):
    store = Store(big)
    every = store.list_findings()
    assert store.finding_counts() == {s: sum(f.status == s for f in every) for s in {f.status for f in every}}
    assert store.count_findings(status="new") == sum(f.status == "new" for f in every)
    assert store.count_advisories() == 120
    assert store.rule_state_counts() == {"validated": 45, "review": 15}


def test_advisory_query_matches_reference(big):
    store = Store(big)
    advs = store.list_advisories()
    for q in ("", "pysec-01", "Äpfel", "LIB1", "%"):
        needle = q.strip().lower()
        want = sorted((a for a in advs if needle in " ".join([a.id, *a.aliases, a.package, a.summary]).lower()),
                      key=lambda a: (_rank(a), a.id))
        got, total = store.query_advisories(q, limit=1000)
        assert [a.id for a in got] == [a.id for a in want] and total == len(want), q


# ---- pages -----------------------------------------------------------------------------------
def test_pages_never_load_whole_tables(big, monkeypatch):
    def refuse(name):
        def _refuse(self, *args, **kwargs):
            if not kwargs.get("advisory_id") and not args:
                raise AssertionError(f"{name}() loaded a whole table")
            return original[name](self, *args, **kwargs)
        return _refuse

    original = {n: getattr(Store, n) for n in ("list_findings", "list_rules", "list_advisories")}
    for name in original:
        monkeypatch.setattr(Store, name, refuse(name))
    c = TestClient(create_app(big), base_url="http://127.0.0.1")
    for page in ("/", "/findings", "/findings?status=new&q=eval&sort=oldest&page=2", "/findings?advisory=GHSA-1",
                 "/findings/5", "/advisories", "/advisories?q=pysec&page=2", "/advisories/GHSA-1",
                 "/rules", "/rules?status=review", "/rules?advisory=PYSEC-001", "/rules/1"):
        assert c.get(page).status_code == 200, page
    r = c.post("/findings/5/status", data={"status": "dismissed"}, headers={"accept": "application/json"})
    assert r.status_code == 200 and sum(r.json()["counts"].values()) == 130


def test_findings_pages(big):
    c = TestClient(create_app(big), base_url="http://127.0.0.1")
    store = Store(big)
    want = reference(store, sort="newest")
    p2 = c.get("/findings?sort=newest&page=2").text
    shown = [int(x.split('"')[0]) for x in p2.split('data-finding="')[1:]]
    assert shown == want[PAGE_SIZE:2 * PAGE_SIZE]
    assert f"{PAGE_SIZE + 1}–" in p2 and 'rel="prev"' in p2 and 'rel="next"' in p2
    last = c.get("/findings?sort=newest&page=999").text  # clamped to the last page
    assert [int(x.split('"')[0]) for x in last.split('data-finding="')[1:]] == want[2 * PAGE_SIZE:]
    assert 'rel="next"' not in last


def test_findings_filtered_by_advisory_keep_the_filter_in_links(big):
    c = TestClient(create_app(big), base_url="http://127.0.0.1")
    html = c.get("/findings?advisory=GHSA-2").text
    assert "for <a" in html and 'name="advisory" value="GHSA-2"' in html
    assert "status=new&amp;advisory=GHSA-2" in html or "advisory=GHSA-2&amp;status=new" in html


def test_advisory_and_rule_lists_are_paged(big):
    c = TestClient(create_app(big), base_url="http://127.0.0.1")
    first = c.get("/advisories").text
    assert first.count('class="title break" href="/advisories/') == PAGE_SIZE and "1–" in first and "of <span data-range-total>120" in first
    third = c.get("/advisories?page=3").text
    assert third.count('class="title break" href="/advisories/') == 120 - 2 * PAGE_SIZE
    rules = c.get("/rules").text
    assert rules.count('class="title break" href="/rules/') == PAGE_SIZE
    assert c.get("/rules?page=2").text.count('class="title break" href="/rules/') == 60 - PAGE_SIZE
    review = c.get("/rules?status=review").text
    assert review.count('class="title break" href="/rules/') == 15


def test_advisory_page_links_to_all_its_findings(big):
    store = Store(big)
    for n in range(60):  # give GHSA-4 more findings than one page
        store.save_finding(Finding(rule_db_id=1, advisory_id="GHSA-4", target="t", path=f"x{n}.py",
                                   start_line=1, end_line=1, snippet="eval(z)"))
    total = store.query_findings(advisory_id="GHSA-4", limit=0)[1]
    html = TestClient(create_app(big), base_url="http://127.0.0.1").get("/advisories/GHSA-4").text
    assert f"Findings ({total})" in html and f"View all {total}" in html and "/findings?advisory=GHSA-4" in html


@pytest.mark.parametrize("url", ["/findings?page=0", "/findings?page=-1", "/findings?page=x", "/rules?page=0"])
def test_bad_page_numbers_are_rejected(big, url):
    assert TestClient(create_app(big), base_url="http://127.0.0.1").get(url).status_code == 404
