from aftershock.db import Store
from aftershock.models import Advisory, Finding, FixCommit, Rule, ValidationResult


def test_roundtrip(tmp_path):
    s = Store(tmp_path / "t.db")
    adv = Advisory(id="GHSA-xxxx", aliases=["CVE-2020-1"], ecosystem="PyPI", package="p",
                   fix_commits=[FixCommit("o", "r", "abc")])
    s.save_advisory(adv)
    assert s.get_advisory("CVE-2020-1").fix_commits[0].sha == "abc"

    rid = s.save_rule(Rule("GHSA-xxxx", "r1", "python", "rules: []", status="validated",
                           validation=ValidationResult(True, 1, 0, 1)))
    assert s.get_rule(rid).validation.passed
    assert len(s.list_rules(status="validated")) == 1

    f = Finding(rid, "GHSA-xxxx", "local", "a.py", 3, 3, "x")
    assert s.save_finding(f) is not None
    assert s.save_finding(Finding(rid, "GHSA-xxxx", "local", "a.py", 3, 3, "x")) is None  # dedup
    assert s.set_finding_status(f.id, "confirmed")
    assert s.list_findings("confirmed")[0].path == "a.py"
