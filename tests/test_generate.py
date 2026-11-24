"""Core loop tests with a scripted fake LLM (no API key needed; Semgrep required)."""

import json

from aftershock.db import Store
from aftershock.generate import generate_rule, select_files
from aftershock.models import Advisory, CommitDiff, FileChange, FixCommit
from aftershock.scan import scan_path

BEFORE = '''import os


def send_file(base, filename):
    full = os.path.join(base, filename)
    return open(full).read()
'''

AFTER = '''import os
from werkzeug.security import safe_join


def send_file(base, filename):
    full = safe_join(base, filename)
    if full is None:
        raise ValueError("bad path")
    return open(full).read()
'''

# Overfitted: only matches the literal local name `filename`.
OVERFIT = """rules:
- id: path-traversal
  patterns:
  - pattern: os.path.join($BASE, filename)
  message: user path joined without safe_join
  severity: ERROR
  languages: [python]
"""

# General: any function parameter flowing into os.path.join -> open, sanitized by safe_join.
GOOD = """rules:
- id: path-traversal
  mode: taint
  pattern-sources:
  - patterns:
    - pattern-inside: |
        def $F(..., $P, ...):
          ...
    - pattern: $P
  pattern-sinks:
  - pattern: open(...)
  pattern-sanitizers:
  - pattern: safe_join(...)
  message: user-controlled path reaches open() without safe_join
  severity: ERROR
  languages: [python]
"""


class FakeLLM:
    def __init__(self, answers):
        self.answers = list(answers)
        self.calls = []
        self.input_tokens = self.output_tokens = 0

    def chat_json(self, system, messages, schema):
        self.calls.append(messages[-1]["content"])
        rule = self.answers.pop(0)
        data = {"vulnerability": {"bug_class": "path traversal", "source": "filename param",
                                  "sink": "open", "fix": "safe_join"}, "rule_yaml": rule}
        return data, json.dumps(data)


def _fixture():
    adv = Advisory(id="GHSA-test-0001", summary="Path traversal in send_file", package="demo", ecosystem="PyPI")
    fc = FileChange(path="demo/files.py", language="python", before=BEFORE, after=AFTER, diff="-x\n+y")
    test_fc = FileChange(path="tests/test_files.py", language="python", before="x=1\n", after="x=2\n", diff="-")
    diff = CommitDiff(FixCommit("o", "r", "abc"), "fix traversal", [fc, test_fc])
    return adv, diff


def test_select_files_skips_tests():
    _, diff = _fixture()
    assert [f.path for f in select_files(diff)] == ["demo/files.py"]


def test_repair_loop_fixes_overfitted_rule():
    adv, diff = _fixture()
    llm = FakeLLM([OVERFIT, GOOD])
    res = generate_rule(llm, adv, diff, select_files(diff), "python", max_repairs=2)
    assert res.rule.status == "validated", [a.explain() for a in res.attempts]
    assert res.rule.rounds == 2
    assert "renamed" in llm.calls[1]  # the feedback told the LLM why it failed
    assert not res.attempts[0].passed and res.attempts[1].passed


def test_gives_up_after_max_repairs():
    adv, diff = _fixture()
    res = generate_rule(FakeLLM([OVERFIT] * 3), adv, diff, select_files(diff), "python", max_repairs=2)
    assert res.rule.status == "rejected"
    assert len(res.attempts) == 3


def test_invalid_yaml_is_fed_back():
    adv, diff = _fixture()
    llm = FakeLLM(["rules: [unclosed", GOOD])
    res = generate_rule(llm, adv, diff, select_files(diff), "python", max_repairs=1)
    assert res.rule.status == "validated"
    assert "FAILED" in llm.calls[1]


def test_scan_finds_variant(tmp_path):
    adv, diff = _fixture()
    res = generate_rule(FakeLLM([GOOD]), adv, diff, select_files(diff), "python")
    store = Store(tmp_path / "db.sqlite")
    store.save_rule(res.rule)
    proj = tmp_path / "proj"
    (proj / "pkg").mkdir(parents=True)
    # A variant: different names, same mistake.
    (proj / "pkg" / "dl.py").write_text(
        "import os\n\n\ndef download(root, user_path):\n    p = os.path.join(root, user_path)\n"
        "    with open(p) as fh:\n        return fh.read()\n", encoding="utf-8")
    (proj / "pkg" / "safe.py").write_text(AFTER, encoding="utf-8")
    found = scan_path(proj, "proj", [res.rule], store)
    assert [(f.path, f.start_line) for f in found] == [("pkg/dl.py", 6)]
    assert store.list_findings()[0].advisory_id == "GHSA-test-0001"


def test_malformed_rule_entry_is_fed_back_not_crash():
    adv, diff = _fixture()
    llm = FakeLLM(["rules:\n- foo\n", GOOD])
    res = generate_rule(llm, adv, diff, select_files(diff), "python", max_repairs=1)
    assert res.rule.status == "validated"
    assert "mapping" in llm.calls[1]


def test_llm_errors_propagate_instead_of_rejecting():
    import pytest

    from aftershock.llm import LLMError

    class Down:
        def chat_json(self, *a):
            raise LLMError("overloaded")

    adv, diff = _fixture()
    with pytest.raises(LLMError):
        generate_rule(Down(), adv, diff, select_files(diff), "python")


def test_rule_ids_are_language_qualified():
    from aftershock.generate import _normalise_rule

    assert _normalise_rule(GOOD, "GHSA-x", "python")[1] == "path-traversal-python"
    assert _normalise_rule(GOOD, "GHSA-x", "")[1] == "path-traversal"
