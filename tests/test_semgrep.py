import os
import shutil

import pytest

from aftershock.semgrep import (
    SemgrepError,
    check_rule,
    rule_ids,
    run_semgrep,
    run_semgrep_detailed,
)

HAVE_SEMGREP = bool(os.environ.get("AFTERSHOCK_SEMGREP") or shutil.which("semgrep"))
needs_semgrep = pytest.mark.skipif(not HAVE_SEMGREP, reason="semgrep not installed")

PY_RULE = """
rules:
  - id: os-system-input
    languages: [python]
    severity: ERROR
    message: command injection
    mode: taint
    pattern-sources:
      - pattern: input(...)
    pattern-sinks:
      - pattern: os.system(...)
"""

JS_RULE = """
rules:
  - id: js-exec
    languages: [javascript]
    severity: ERROR
    message: exec with request data
    mode: taint
    pattern-sources:
      - pattern: $REQ.query
    pattern-sinks:
      - pattern: child_process.exec(...)
"""

BAD_PATTERN = """
rules:
  - id: broken
    languages: [python]
    severity: ERROR
    message: x
    pattern: os.system(
"""


def test_rule_ids():
    assert rule_ids(PY_RULE) == ["os-system-input"]
    assert rule_ids("not: [valid") == []


@pytest.mark.parametrize("text,needle", [
    ("rules: [unclosed", "YAML"),
    ("foo: bar", "rules"),
    ("rules:\n  - id: x\n    languages: [python]\n    pattern: f()\n", "message"),
])
def test_check_rule_prechecks(text, needle):
    err = check_rule(text)
    assert err and needle in err and len(err) < 600


@needs_semgrep
def test_check_rule_valid_and_invalid():
    assert check_rule(PY_RULE) is None
    err = check_rule(BAD_PATTERN)
    assert err and "os.system(" in err and len(err) < 600


@needs_semgrep
def test_run_semgrep_python(tmp_path):
    f = tmp_path / "app.py"
    f.write_text("import os\n\ndef run():\n    cmd = input()\n    os.system(cmd)\n", encoding="utf-8")
    matches = run_semgrep(PY_RULE, [f])
    assert len(matches) == 1
    m = matches[0]
    assert m.rule_id == "os-system-input"
    assert m.start_line == 5 and m.snippet.strip() == "os.system(cmd)"
    assert os.path.isabs(m.path)


@needs_semgrep
def test_run_semgrep_js(tmp_path):
    f = tmp_path / "server.js"
    f.write_text(
        "const child_process = require('child_process');\n"
        "app.get('/', (req, res) => {\n"
        "  child_process.exec('ls ' + req.query.dir);\n"
        "});\n",
        encoding="utf-8",
    )
    matches = run_semgrep(JS_RULE, [tmp_path])
    assert [(m.rule_id, m.start_line) for m in matches] == [("js-exec", 3)]


@needs_semgrep
def test_run_semgrep_rule_error(tmp_path):
    f = tmp_path / "a.py"
    f.write_text("x = 1\n", encoding="utf-8")
    with pytest.raises(SemgrepError):
        run_semgrep(BAD_PATTERN, [f])


@needs_semgrep
def test_run_semgrep_detailed_reports_target_parse_errors(tmp_path):
    good = tmp_path / "good.py"
    good.write_text("import os\n\ndef run():\n    os.system(input())\n", encoding="utf-8")
    bad = tmp_path / "bad.py"
    # must mention input/os.system, otherwise semgrep's prefilter skips the file unparsed
    bad.write_text("import os\n\ndef run():\n    os.system(input())\n\nx = (\n", encoding="utf-8")
    matches, errors = run_semgrep_detailed(PY_RULE, [good, bad])
    assert errors and all(os.path.basename(e.path) == "bad.py" for e in errors)
    assert errors[0].message
    _, clean = run_semgrep_detailed(PY_RULE, [good])
    assert clean == []
    assert len(run_semgrep(PY_RULE, [good, bad])) == len(matches)  # old API unchanged
