"""Tests for rule-pack and SARIF export."""

from __future__ import annotations

import json
from pathlib import Path

import yaml

from aftershock.export import (
    build_rule_pack,
    findings_to_sarif,
    write_rule_pack,
    write_sarif,
)
from aftershock.models import Advisory, Finding, FixCommit, Rule, ValidationResult

RULE_YAML = """\
rules:
  - id: {rid}
    languages: [python]
    severity: ERROR
    message: bad
    pattern: os.path.join($A, $B)
    metadata:
      author: someone
"""


def _advisories() -> dict[str, Advisory]:
    return {
        "GHSA-aaaa-bbbb-cccc": Advisory(
            id="GHSA-aaaa-bbbb-cccc",
            aliases=["CVE-2024-0001"],
            summary="Path traversal in foo",
            ecosystem="PyPI",
            package="foo",
            cwe_ids=["CWE-22"],
            severity="HIGH",
            fix_commits=[FixCommit("acme", "foo", "abc123")],
        ),
        "GHSA-dddd-eeee-ffff": Advisory(
            id="GHSA-dddd-eeee-ffff",
            summary="Minor issue in bar",
            package="bar",
            cwe_ids=["79"],
            severity="LOW",
        ),
    }


def _rules() -> list[Rule]:
    vr = ValidationResult(syntax_ok=True, matches_before=2, matches_after=0, matches_mutant=1)
    return [
        Rule("GHSA-dddd-eeee-ffff", "xss", "python", RULE_YAML.format(rid="xss"),
             status="validated", explanation="Unescaped output", validation=vr, id=3),
        Rule("GHSA-aaaa-bbbb-cccc", "traversal", "python", RULE_YAML.format(rid="traversal"),
             status="validated", explanation="Joins user input", validation=vr, id=1),
        Rule("GHSA-aaaa-bbbb-cccc", "draft-rule", "python", RULE_YAML.format(rid="draft-rule"),
             status="draft", id=2),
        Rule("GHSA-aaaa-bbbb-cccc", "rejected-rule", "python",
             RULE_YAML.format(rid="rejected-rule"), status="rejected", id=4),
    ]


def test_rule_pack_only_validated_and_sorted():
    pack = yaml.safe_load(build_rule_pack(_rules(), _advisories()))
    ids = [r["id"] for r in pack["rules"]]
    assert ids == [
        "aftershock.ghsa-aaaa-bbbb-cccc.traversal",
        "aftershock.ghsa-dddd-eeee-ffff.xss",
    ]
    assert len(set(ids)) == len(ids)


def test_rule_pack_metadata():
    pack = yaml.safe_load(build_rule_pack(_rules(), _advisories()))
    meta = pack["rules"][0]["metadata"]
    assert meta["author"] == "someone"  # existing keys kept
    ph = meta["aftershock"]
    assert ph["advisory"] == "GHSA-aaaa-bbbb-cccc"
    assert ph["aliases"] == ["CVE-2024-0001"]
    assert ph["package"] == "foo" and ph["ecosystem"] == "PyPI"
    assert ph["fix_commits"] == ["https://github.com/acme/foo/commit/abc123"]
    assert ph["validation"] == {"before": 2, "after": 0, "mutant": 1}
    assert meta["cwe"] == ["CWE-22"]
    assert meta["references"][0] == "https://osv.dev/vulnerability/GHSA-aaaa-bbbb-cccc"
    assert "https://github.com/acme/foo/commit/abc123" in meta["references"]
    assert meta["confidence"] == "MEDIUM" and meta["category"] == "security"
    assert pack["rules"][1]["metadata"]["cwe"] == ["CWE-79"]
    # the rule body is preserved
    assert pack["rules"][0]["pattern"] == "os.path.join($A, $B)"


def test_rule_pack_deterministic_and_empty():
    assert build_rule_pack(_rules(), _advisories()) == build_rule_pack(
        list(reversed(_rules())), _advisories()
    )
    assert yaml.safe_load(build_rule_pack([], {})) == {"rules": []}


def test_write_rule_pack(tmp_path: Path):
    out = tmp_path / "sub" / "pack.yml"
    assert write_rule_pack(_rules(), _advisories(), out) == 2
    assert "rules" in yaml.safe_load(out.read_text(encoding="utf-8"))


def _findings() -> list[Finding]:
    return [
        Finding(1, "GHSA-aaaa-bbbb-cccc", "acme/x", "src\\a.py", 10, 12, "os.path.join(a, b)"),
        Finding(1, "GHSA-aaaa-bbbb-cccc", "acme/x", "src/b.py", 3, 3, "os.path.join(c, d)"),
        Finding(3, "GHSA-dddd-eeee-ffff", "acme/x", "src/c.py", 5, 5, "x", status="confirmed"),
        Finding(1, "GHSA-aaaa-bbbb-cccc", "acme/x", "src/d.py", 1, 1, "y", status="dismissed"),
    ]


def test_sarif_structure():
    rules = {r.id: r for r in _rules()}
    sarif = findings_to_sarif(_findings(), rules, _advisories())
    assert sarif["version"] == "2.1.0"
    assert sarif["$schema"] == "https://json.schemastore.org/sarif-2.1.0.json"
    assert len(sarif["runs"]) == 1
    run = sarif["runs"][0]
    driver = run["tool"]["driver"]
    assert driver["name"] == "Aftershock" and driver["version"]
    descriptors = driver["rules"]
    assert [d["id"] for d in descriptors] == [
        "aftershock.ghsa-aaaa-bbbb-cccc.traversal",
        "aftershock.ghsa-dddd-eeee-ffff.xss",
    ]
    assert descriptors[0]["defaultConfiguration"]["level"] == "error"
    assert descriptors[0]["properties"]["tags"] == ["security", "CWE-22"]
    assert descriptors[0]["helpUri"] == "https://osv.dev/vulnerability/GHSA-aaaa-bbbb-cccc"
    assert descriptors[0]["fullDescription"]["text"] == "Joins user input"
    assert descriptors[1]["defaultConfiguration"]["level"] == "note"

    results = run["results"]
    assert len(results) == 3  # dismissed skipped
    for res in results:
        assert descriptors[res["ruleIndex"]]["id"] == res["ruleId"]
        assert res["level"] in {"error", "warning", "note"}
        loc = res["locations"][0]["physicalLocation"]
        assert "\\" not in loc["artifactLocation"]["uri"]
        assert loc["region"]["startLine"] <= loc["region"]["endLine"]
        assert len(res["partialFingerprints"]["aftershock/v1"]) == 64
    assert results[0]["locations"][0]["physicalLocation"]["artifactLocation"]["uri"] == "src/a.py"
    assert results[0]["message"]["text"].startswith("Variant of GHSA-aaaa-bbbb-cccc (foo): ")
    assert results[2]["level"] == "note"
    fps = {r["partialFingerprints"]["aftershock/v1"] for r in results}
    assert len(fps) == 3


def test_sarif_severity_mapping_and_write(tmp_path: Path):
    advs = _advisories()
    advs["GHSA-aaaa-bbbb-cccc"].severity = "MODERATE"
    sarif = findings_to_sarif(_findings()[:1], {r.id: r for r in _rules()}, advs)
    assert sarif["runs"][0]["results"][0]["level"] == "warning"
    out = tmp_path / "out.sarif"
    write_sarif(sarif, out)
    assert json.loads(out.read_text(encoding="utf-8")) == sarif


def test_sarif_empty():
    sarif = findings_to_sarif([], {}, {})
    assert sarif["runs"][0]["results"] == []
    assert sarif["runs"][0]["tool"]["driver"]["rules"] == []


def test_action_yml_is_valid_and_safe():
    action = yaml.safe_load((Path(__file__).parents[1] / "action.yml").read_text(encoding="utf-8"))
    assert action["runs"]["using"] == "composite"
    assert set(action["inputs"]) == {"rules", "paths", "sarif-file", "upload", "fail-on-findings"}
    for step in action["runs"]["steps"]:
        assert "${{" not in step.get("run", "")  # no script injection via inputs


def test_pack_prefers_newest_rule_with_same_id():
    import yaml as _yaml

    from aftershock.export import build_rule_pack
    from aftershock.models import Rule as _Rule

    def r(i, msg):
        return _Rule("GHSA-z", "x-python", "python", f"rules:\n- id: x-python\n  pattern: f()\n  message: {msg}\n"
                     "  severity: ERROR\n  languages: [python]\n", status="validated", id=i)

    pack = _yaml.safe_load(build_rule_pack([r(1, "old"), r(2, "new")], {}))
    assert [x["message"] for x in pack["rules"]] == ["new"]
