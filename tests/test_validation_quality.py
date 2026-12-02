"""Regression tests for the P1 audit findings: validation that is neither too lenient nor
blames the LLM for problems in the target code (docs/AUDIT.md)."""

import json

import pytest

from aftershock.generate import generate_rule, repair_feedback, select_files
from aftershock.llm import LLMFormatError
from aftershock.models import (
    Advisory,
    CommitDiff,
    FileChange,
    FixCommit,
    ValidationResult,
)
from aftershock.validate import (
    changed_lines,
    format_ranges,
    is_near_fix,
    mutate_identifiers,
    parseable_files,
    validate_rule,
)

GOOD = """rules:
- id: cmd
  mode: taint
  pattern-sources:
  - patterns:
    - pattern-inside: |
        def $F(..., $P, ...):
          ...
    - pattern: $P
  pattern-sinks:
  - pattern: os.system(...)
  pattern-sanitizers:
  - pattern: shlex.quote(...)
  message: user input reaches os.system
  severity: ERROR
  languages: [python]
"""
BEFORE = "import os\n\n\ndef run(cmd):\n    os.system(cmd)\n"
AFTER = "import os\nimport shlex\n\n\ndef run(cmd):\n    os.system(shlex.quote(cmd))\n"


def _fc(before, after, path="pkg/a.py", language="python"):
    return FileChange(path=path, language=language, before=before, after=after, diff="-x\n+y")


class FakeLLM:
    def __init__(self, answers):
        self.answers, self.calls = list(answers), []

    def chat_json(self, system, messages, schema):
        self.calls.append(messages[-1]["content"])
        answer = self.answers.pop(0)
        if isinstance(answer, Exception):
            raise answer
        data = {"vulnerability": {"bug_class": "cmdi", "source": "p", "sink": "s", "fix": "f"},
                "rule_yaml": answer}
        return data, json.dumps(data)


ADV = Advisory(id="GHSA-test-0002", summary="cmd injection", package="demo", ecosystem="PyPI")


# ---- where the fix is ------------------------------------------------------------------------

def test_changed_lines():
    assert changed_lines("a\nb\nc\n", "a\nB\nc\n") == {2}
    assert changed_lines("a\nb\n", "a\nx\nb\n") == {1, 2}  # pure insertion marks its neighbours
    assert changed_lines("a\nb\n", None) == {1, 2}  # deleted file
    assert changed_lines(None, "a\n") == set()  # added file
    assert format_ranges({1, 2, 3, 7, 9, 10}) == "1-3, 7, 9-10"


def test_near_fix_uses_distance_or_enclosing_function():
    assert is_near_fix(12, {5}, [])
    assert not is_near_fix(40, {5}, [])
    assert is_near_fix(40, {5}, [(3, 50)])  # same function as the change
    assert not is_near_fix(40, {5}, [(3, 20), (30, 50)])


def test_match_far_from_the_fix_is_not_enough():
    # The fix removes `import pickle` at line 1; the rule's only match is 30 lines away at module
    # level, so the rule did not capture what the fix changed.
    rule = """rules:
- id: far
  patterns:
  - pattern-inside: |
      import pickle
      ...
  - pattern: $X.loads(...)
  message: m
  severity: ERROR
  languages: [python]
"""
    filler = "".join(f"v{i} = {i}\n" for i in range(30))
    before = "import pickle\nimport json\n" + filler + "json.loads(data)\n"
    after = "import json\n" + filler + "json.loads(data)\n"
    res = validate_rule(rule, [_fc(before, after)])
    assert res.matches_before == 1 and res.matches_after == 0
    assert res.near_fix == 0 and not res.passed
    assert "far away" in res.explain()


def test_rename_check_requires_the_same_location():
    # Matches two places; after renaming, only the eval() one survives. The old "any mutant
    # match" check passed this overfitted rule.
    rule = """rules:
- id: two
  pattern-either:
  - pattern: os.system(cmd)
  - pattern: eval($X)
  message: m
  severity: ERROR
  languages: [python]
"""
    before = "import os\n\n\ndef run(cmd, data):\n    os.system(cmd)\n    eval(data)\n"
    after = "import os\n\n\ndef run(cmd, data):\n    pass\n"
    res = validate_rule(rule, [_fc(before, after)])
    assert res.matches_before == 2 and res.matches_mutant == 1
    assert res.mutant_missed == ["pkg/a.py:5"] and not res.passed
    assert "lost at pkg/a.py:5" in res.explain()


# ---- target problems are not the rule's fault -------------------------------------------------

def test_parseable_files_drops_broken_targets():
    broken = _fc("def f(a)\n    return (((\n", "def f():\n    pass\n", path="pkg/broken.py")
    ok, problems = parseable_files([_fc(BEFORE, AFTER), broken])
    assert [f.path for f in ok] == ["pkg/a.py"]
    assert len(problems) == 1 and "pkg/broken.py (before the fix)" in problems[0]


def test_no_llm_call_when_nothing_parses():
    llm = FakeLLM([])  # any call would fail: no answers left
    diff = CommitDiff(FixCommit("o", "r", "abc"), "fix", [_fc("def f(a)\n    return (((\n", "x = 1\n")])
    res = generate_rule(llm, ADV, diff, select_files(diff), "python")
    assert res.rule.status == "rejected" and not llm.calls
    assert "could not be analysed" in res.rule.validation.explain()


def test_unusable_llm_answer_costs_a_round_not_the_advisory():
    llm = FakeLLM([LLMFormatError("invalid JSON (Expecting value)"), GOOD])
    diff = CommitDiff(FixCommit("o", "r", "abc"), "fix", [_fc(BEFORE, AFTER)])
    res = generate_rule(llm, ADV, diff, select_files(diff), "python", max_repairs=1)
    assert res.rule.status == "validated" and res.rule.rounds == 2
    assert "previous answer was unusable" in llm.calls[1]


# ---- added / deleted files ---------------------------------------------------------------------

def test_deleted_file_is_prefix_evidence():
    gone = _fc(BEFORE, None, path="pkg/old.py")
    new = _fc(None, AFTER, path="pkg/new.py")
    diff = CommitDiff(FixCommit("o", "r", "abc"), "move + fix", [gone, new])
    files = select_files(diff)
    assert {f.path for f in files} == {"pkg/old.py", "pkg/new.py"}
    res = validate_rule(GOOD, files)
    assert res.passed, res.explain()


# ---- feedback ----------------------------------------------------------------------------------

def test_feedback_shows_changed_lines_and_renamed_code():
    files = [_fc(BEFORE, AFTER)]
    miss = ValidationResult(True, matches_before=0, matches_after=0, near_fix=0)
    text = repair_feedback(miss, "rules: []", files)
    assert "The fix changed: pkg/a.py lines" in text
    lost = ValidationResult(True, 1, 0, 0, near_fix=1, mutant_missed=["pkg/a.py:5"])
    text = repair_feedback(lost, "rules: []", files)
    assert "os.system(ph_v1)" in text and "renamed version" in text


# ---- JS renamer --------------------------------------------------------------------------------

@pytest.mark.parametrize("src, expected", [
    ("function run(path){ cp.exec(`ls ${path}`) }", "function run(ph_v1){ cp.exec(`ls ${ph_v1}`) }"),
    ("function f(name){ const re = /[\"']/g; return name.replace(re, ''); }",
     "function f(ph_v1){ const ph_v2 = /[\"']/g; return ph_v1.replace(ph_v2, ''); }"),
    ("function f(name){ const re = /`/; return name + re; }",
     "function f(ph_v1){ const ph_v2 = /`/; return ph_v1 + ph_v2; }"),
    ("function C(name){ return <p>Don't {name}</p> }", "function C(ph_v1){ return <p>Don't {ph_v1}</p> }"),
    ("function f(a, b){ return a / b / 2; }", "function f(ph_v1, ph_v2){ return ph_v1 / ph_v2 / 2; }"),
    ("const h = (req) => { const q = req.q; return { q }; }",
     "const h = (ph_v1) => { const ph_v2 = ph_v1.q; return { q: ph_v2 }; }"),
    ("const x = 1; export { x };", "const ph_v1 = 1; export { ph_v1 as x };"),
])
def test_js_renamer(src, expected):
    assert mutate_identifiers(src, "javascript") == expected
