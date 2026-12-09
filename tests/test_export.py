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
    assert set(action["inputs"]) == {"rules", "paths", "sarif-file", "upload", "fail-on-findings", "new-only"}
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


# --- rule feed: merged packs, held rules, the published pack and the workflows ----------------

REPO = Path(__file__).parents[1]


def _rule(adv: str, rid: str, status: str = "validated", rule_id: int = 1, msg: str = "bad") -> Rule:
    return Rule(adv, rid, "python", f"rules:\n- id: {rid}\n  pattern: f()\n  message: {msg}\n"
                "  severity: ERROR\n  languages: [python]\n", status=status, id=rule_id)


def test_merge_keeps_published_rules_and_adds_new_ones(tmp_path: Path):
    from aftershock.export import load_rule_pack

    out = tmp_path / "pack.yaml"
    assert write_rule_pack([_rule("GHSA-b", "two")], {}, out) == 1
    # Next run: a fresh database (e.g. the CI cache was evicted) with one new rule.
    assert write_rule_pack([_rule("GHSA-a", "one")], {}, out, merge=True) == 2
    assert [r["id"] for r in load_rule_pack(out)] == ["aftershock.ghsa-a.one", "aftershock.ghsa-b.two"]
    # An empty database changes nothing.
    before = out.read_text(encoding="utf-8")
    write_rule_pack([], {}, out, merge=True)
    assert out.read_text(encoding="utf-8") == before


def test_merge_replaces_a_rule_with_the_same_id(tmp_path: Path):
    from aftershock.export import load_rule_pack

    out = tmp_path / "pack.yaml"
    write_rule_pack([_rule("GHSA-a", "one", msg="old")], {}, out)
    write_rule_pack([_rule("GHSA-a", "one", msg="new")], {}, out, merge=True)
    assert [r["message"] for r in load_rule_pack(out)] == ["new"]


def test_merge_drops_published_rules_that_break_the_policy(tmp_path: Path):
    from aftershock.export import load_rule_pack

    out = tmp_path / "pack.yaml"
    out.write_text("rules:\n- id: evil\n  pattern: f()\n  message: x\n  severity: ERROR\n"
                   "  languages: [generic]\n", encoding="utf-8")
    write_rule_pack([_rule("GHSA-a", "one")], {}, out, merge=True)
    assert [r["id"] for r in load_rule_pack(out)] == ["aftershock.ghsa-a.one"]


def test_merge_refuses_a_file_that_is_not_a_pack(tmp_path: Path):
    import pytest

    out = tmp_path / "pack.yaml"
    out.write_text("just: text\n", encoding="utf-8")
    with pytest.raises(ValueError, match="not a Semgrep rule pack"):
        write_rule_pack([_rule("GHSA-a", "one")], {}, out, merge=True)


def test_held_rules_are_kept_apart_and_dropped_once_published(tmp_path: Path):
    from aftershock.export import load_rule_pack, write_held_pack

    pack, held = tmp_path / "pack.yaml", tmp_path / "held.yaml"
    rules = [_rule("GHSA-a", "one"), _rule("GHSA-b", "broad", status="review", rule_id=2)]
    write_rule_pack(rules, {}, pack)
    assert write_held_pack(rules, {}, held, published=pack) == 1
    assert [r["id"] for r in load_rule_pack(pack)] == ["aftershock.ghsa-a.one"]
    assert [r["id"] for r in load_rule_pack(held)] == ["aftershock.ghsa-b.broad"]
    # A later run with an empty database keeps the held rule ...
    assert write_held_pack([], {}, held, published=pack) == 1
    # ... until a maintainer moves it into the published pack.
    pack.write_text(pack.read_text(encoding="utf-8") + held.read_text(encoding="utf-8")
                    .removeprefix("rules:\n"), encoding="utf-8")
    assert write_held_pack([], {}, held, published=pack) == 0


def test_no_held_file_is_created_when_nothing_is_held(tmp_path: Path):
    from aftershock.export import write_held_pack

    held = tmp_path / "held.yaml"
    assert write_held_pack([_rule("GHSA-a", "one")], {}, held) == 0
    assert not held.exists()


def test_published_pack_is_a_valid_policy_clean_pack():
    from aftershock.export import load_rule_pack
    from aftershock.semgrep import check_rule_policy

    rules = load_rule_pack(REPO / "rules" / "aftershock-rules.yaml")
    assert rules, "the Action falls back to this pack, so it must never be empty"
    for r in rules:
        check_rule_policy(r)
        assert r["id"].startswith("aftershock.")
        assert r["metadata"]["aftershock"]["validation"]["after"] == 0


def test_action_defaults_to_the_rule_feed():
    action = yaml.safe_load((REPO / "action.yml").read_text(encoding="utf-8"))
    rules = action["inputs"]["rules"]
    assert rules["default"] == "latest" and rules["required"] is False
    run = next(s for s in action["runs"]["steps"] if s.get("name") == "Run Aftershock rule pack")
    assert run["env"]["FEED_URL"].startswith("https://raw.githubusercontent.com/Mohith-c7/Aftershock/main/rules/")
    assert run["env"]["BUNDLED"].endswith("/rules/aftershock-rules.yaml")


def test_rule_feed_workflow_is_hardened():
    import re

    wf = yaml.safe_load((REPO / ".github" / "workflows" / "rule-feed.yml").read_text(encoding="utf-8"))
    assert wf["permissions"] == {"contents": "read"}
    steps = wf["jobs"]["feed"]["steps"]
    for step in steps:
        assert "${{" not in step.get("run", "")  # values reach scripts through env only
        if "uses" in step:
            assert re.fullmatch(r"[\w.-]+/[\w./-]+@[0-9a-f]{40}", step["uses"]), step["uses"]
    checkout = next(s for s in steps if s.get("uses", "").startswith("actions/checkout@"))
    assert checkout["with"]["persist-credentials"] is False
    watch = next(s for s in steps if "aftershock watch" in s.get("run", ""))
    assert "GH_TOKEN" not in watch.get("env", {}) and "GITHUB_TOKEN" not in watch.get("env", {})


def test_published_pack_is_not_git_ignored():
    # A bare `aftershock-rules.yaml` pattern would also hide rules/aftershock-rules.yaml, and the
    # feed's `git add rules/` would then silently publish nothing.
    lines = (REPO / ".gitignore").read_text(encoding="utf-8").splitlines()
    assert "aftershock-rules.yaml" not in [ln.strip() for ln in lines]


def test_seen_rules_are_not_proposed_again(tmp_path: Path):
    from aftershock.export import load_rule_pack, load_seen, write_seen

    pack, seen = tmp_path / "pack.yaml", tmp_path / "seen.txt"
    db = [_rule("GHSA-a", "one"), _rule("GHSA-b", "two", rule_id=2)]
    write_rule_pack(db, {}, pack, merge=True, skip=load_seen(seen))
    write_seen(seen, {str(r["id"]) for r in load_rule_pack(pack)})
    # Reviewers delete both rules; the next run has the same database.
    pack.write_text("rules: []\n", encoding="utf-8")
    write_rule_pack(db, {}, pack, merge=True, skip=load_seen(seen))
    assert load_rule_pack(pack) == []
    assert load_seen(seen) == {"aftershock.ghsa-a.one", "aftershock.ghsa-b.two"}
    # A new rule is still added.
    write_rule_pack([*db, _rule("GHSA-c", "three", rule_id=3)], {}, pack, merge=True, skip=load_seen(seen))
    assert [r["id"] for r in load_rule_pack(pack)] == ["aftershock.ghsa-c.three"]


def test_seen_held_rules_are_not_proposed_again(tmp_path: Path):
    from aftershock.export import load_rule_pack, write_held_pack

    held = tmp_path / "held.yaml"
    db = [_rule("GHSA-a", "broad", status="review")]
    write_held_pack(db, {}, held, skip={"aftershock.ghsa-a.broad"})
    assert not held.exists()
    write_held_pack(db, {}, held)
    held.write_text("rules: []\n", encoding="utf-8")  # a reviewer deletes it
    write_held_pack(db, {}, held, skip={"aftershock.ghsa-a.broad"})
    assert load_rule_pack(held) == []


def test_seen_file_round_trip(tmp_path: Path):
    from aftershock.export import load_seen, write_seen

    seen = tmp_path / "seen.txt"
    assert load_seen(seen) == set()
    write_seen(seen, {"b", "a"})
    text = seen.read_text(encoding="utf-8")
    assert text.startswith("#") and text.endswith("a\nb\n")
    assert load_seen(seen) == {"a", "b"}


def test_feed_pr_body_lists_new_changed_and_held_rules():
    from aftershock.feed import diff_packs, pr_body

    old = "rules:\n- id: keep\n  message: same\n- id: edit\n  message: old\n"
    new = "rules:\n- id: keep\n  message: same\n- id: edit\n  message: new\n- id: fresh\n  message: x\n"
    assert diff_packs(old, new) == (["fresh"], ["edit"])
    body = pr_body(old, new, "", "rules:\n- id: broad\n  message: x\n")
    assert "- `fresh`" in body and "- `edit`" in body and "- `broad`" in body
    assert "- `keep`" not in body
    assert pr_body(old, old, "", "").count("_none_") == 3


def test_feed_workflow_keeps_reviewer_edits_and_rejections():
    wf = yaml.safe_load((REPO / ".github" / "workflows" / "rule-feed.yml").read_text(encoding="utf-8"))
    steps = {s.get("name"): s for s in wf["jobs"]["feed"]["steps"]}
    assert "--seen rules/feed-seen.txt" in steps["Update the rule pack"]["run"]
    base = steps["Start from the open rule-feed pull request, if there is one"]["run"]
    assert "git switch --quiet -C \"$BRANCH\" FETCH_HEAD" in base
    pr = steps["Open or update the rule-feed pull request"]["run"]
    push = pr.split("git commit", 1)[1].split('if [ "$OPEN" = "true" ]; then', 1)[1]
    when_open, _, when_new = push.partition("else")
    assert "git push --quiet origin" in when_open and "--force" not in when_open
    assert "git push --quiet --force origin" in when_new.split("fi", 1)[0]
    assert "python -I -m aftershock.feed" in pr


def test_action_falls_back_when_the_feed_cannot_be_loaded():
    action = yaml.safe_load((REPO / "action.yml").read_text(encoding="utf-8"))
    run = next(s for s in action["runs"]["steps"] if s.get("name") == "Run Aftershock rule pack")["run"]
    assert "semgrep scan --validate" in run  # a feed newer than this Action falls back too
    assert '--exclude "$PACK"' in run  # the temporary pack copy is never scanned itself
    assert "[[:space:]]*- id:" in run
