"""The triage flow of the redesigned dashboard: grouped lists and moving from finding to finding."""

from __future__ import annotations

import importlib.util
import re
from pathlib import Path

import pytest

pytest.importorskip("fastapi")
pytest.importorskip("jinja2")

from fastapi.testclient import TestClient

from aftershock.models import Finding
from aftershock.web.app import advisory_runs, create_app

ROOT = Path(__file__).resolve().parents[1]


def _seed_module():
    spec = importlib.util.spec_from_file_location("seed_design_demo", ROOT / "scripts" / "seed_design_demo.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


@pytest.fixture()
def client(tmp_path: Path) -> TestClient:
    _seed_module().seed(tmp_path)
    return TestClient(create_app(tmp_path / "aftershock.db", require_login=False), base_url="http://127.0.0.1")


def _finding(advisory_id: str, n: int) -> Finding:
    return Finding(rule_db_id=1, advisory_id=advisory_id, target="t", path=f"f{n}.py", start_line=1, end_line=1, snippet="")


def test_advisory_runs_group_neighbours_and_keep_the_order():
    items = [_finding("A", 1), _finding("A", 2), _finding("B", 3), _finding("A", 4)]
    runs = advisory_runs(items)
    assert [(adv, [f.path for f in group]) for adv, group in runs] == [
        ("A", ["f1.py", "f2.py"]), ("B", ["f3.py"]), ("A", ["f4.py"])]
    assert advisory_runs([]) == []


def test_findings_list_names_each_advisory_once(client: TestClient):
    page = client.get("/findings?status=new").text
    assert page.count('class="group-row"') == 3  # three advisories have findings to triage
    assert page.count(">Directory traversal in Flask-CORS</a>") == 1
    assert len(re.findall(r"<tr data-finding=", page)) == 23
    assert "<th scope=\"col\">Status</th>" not in page  # a filtered list has one status: no column for it
    assert "<th scope=\"col\">Status</th>" in client.get("/findings").text


def test_finding_page_walks_the_triage_queue(client: TestClient):
    queue = re.findall(r'<tr data-finding="(\d+)"', client.get("/findings?status=new").text)
    first, second = queue[0], queue[1]
    page = client.get(f"/findings/{first}").text
    assert f"1 of {len(queue)} to triage" in page
    assert f'href="/findings/{second}" rel="next" data-pager="next"' in page
    assert 'data-pager="prev"' not in page  # nothing before the first one
    page = client.get(f"/findings/{second}").text
    assert f"2 of {len(queue)} to triage" in page and f'href="/findings/{first}" rel="prev"' in page


def test_a_decided_finding_points_at_the_next_one_to_triage(client: TestClient):
    queue = re.findall(r'<tr data-finding="(\d+)"', client.get("/findings?status=new").text)
    first, second = queue[0], queue[1]
    r = client.post(f"/findings/{first}/status", data={"status": "confirmed", "next": f"/findings/{first}"},
                    follow_redirects=True)
    assert r.status_code == 200 and "Next to triage" in r.text
    assert f'href="/findings/{second}" rel="next" data-pager="next"' in r.text
    assert "of 22 to triage" not in r.text  # a decided finding has no place in the queue
    assert r.text.count("btn-primary") == 1  # one primary action: move on


def test_last_decision_leaves_a_way_out(tmp_path: Path):
    _seed_module().seed(tmp_path)
    client = TestClient(create_app(tmp_path / "aftershock.db", require_login=False), base_url="http://127.0.0.1")
    for finding_id in re.findall(r'<tr data-finding="(\d+)"', client.get("/findings?status=new").text):
        client.post(f"/findings/{finding_id}/status", data={"status": "dismissed"})
    page = client.get("/findings/1").text
    assert "Next to triage" not in page and ">All findings</a>" in page
    assert "all caught up" in client.get("/findings?status=new").text
    assert "all caught up" in client.get("/").text


def test_empty_dashboard_says_what_to_do_first(tmp_path: Path):
    _seed_module().seed(tmp_path, empty=True)
    client = TestClient(create_app(tmp_path / "aftershock.db", require_login=False), base_url="http://127.0.0.1")
    for path in ("/findings", "/findings?status=new", "/findings?status=confirmed"):
        page = client.get(path).text
        assert "No findings yet" in page and "aftershock scan ./my-service" in page, path
    assert "aftershock hunt GHSA-xxxx-xxxx-xxxx" in client.get("/rules").text
    assert "aftershock ingest GHSA-xxxx-xxxx-xxxx" in client.get("/advisories").text


def test_tabs_keep_the_search_and_sort_and_count_the_matches(client: TestClient):
    page = client.get("/findings?status=confirmed&q=webapp&sort=newest").text
    for href in ("/findings?status=new&amp;q=webapp&amp;sort=newest", "/findings?q=webapp&amp;sort=newest"):
        assert f'href="{href}"' in page, href
    everything = len(re.findall(r"<tr data-finding=", client.get("/findings").text))
    matches = len(re.findall(r"<tr data-finding=", client.get("/findings?q=webapp").text))
    assert 0 < matches < everything
    assert re.search(rf'All <span class="count">{matches}</span>', page)  # the tab counts what it would list
    plain = client.get("/findings?status=confirmed").text
    assert 'href="/findings"' in plain and re.search(rf'data-count="all">{everything}</span>', plain)
