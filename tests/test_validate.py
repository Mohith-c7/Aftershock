import ast
import os
import shutil

import pytest

from aftershock.models import FileChange
from aftershock.validate import mutate_identifiers, validate_rule

HAVE_SEMGREP = bool(os.environ.get("AFTERSHOCK_SEMGREP") or shutil.which("semgrep"))
needs_semgrep = pytest.mark.skipif(not HAVE_SEMGREP, reason="semgrep not installed")

PY_BEFORE = '''import os
import shlex

LOG = "x"


def convert(filename, quality=90):
    """Run the converter."""
    out = filename + ".png"
    cmd = "convert %s %s" % (filename, out)
    os.system(cmd)
    print(LOG, sep=" ")
    return out


def main():
    convert(input(), quality=80)
'''

PY_AFTER = PY_BEFORE.replace(
    'cmd = "convert %s %s" % (filename, out)',
    'cmd = "convert %s %s" % (shlex.quote(filename), shlex.quote(out))',
)

GOOD_RULE = """
rules:
  - id: cmd-injection
    languages: [python]
    severity: ERROR
    message: tainted data reaches os.system
    mode: taint
    pattern-sources:
      - patterns:
          - pattern-inside: |
              def $F($P, ...):
                ...
          - pattern: $P
    pattern-sinks:
      - pattern: os.system(...)
    pattern-sanitizers:
      - pattern: shlex.quote(...)
"""

OVERFIT_RULE = """
rules:
  - id: overfit
    languages: [python]
    severity: ERROR
    message: hard-codes the variable name
    patterns:
      - pattern: os.system(cmd)
"""

BROAD_RULE = """
rules:
  - id: too-broad
    languages: [python]
    severity: ERROR
    message: any os.system call
    pattern: os.system(...)
"""


def test_mutate_python_renames_locals_only():
    out = mutate_identifiers(PY_BEFORE, "python")
    assert "filename" not in out and "cmd" not in out.replace("cmd-", "")
    assert "def convert(ph_v1, ph_v2=90):" in out
    assert "os.system(ph_v4)" in out
    # kept: imports, attributes, function names, kwargs in calls, builtins, globals, docstrings
    assert "import os" in out and "import shlex" in out
    assert "print(LOG, sep=\" \")" in out
    assert "convert(input(), quality=80)" in out
    assert '"""Run the converter."""' in out
    assert mutate_identifiers(PY_BEFORE, "python") == out  # deterministic


def test_mutate_python_keeps_self_and_attributes():
    code = "class A:\n    def m(self, path):\n        self.path = path\n        return self.path\n"
    out = mutate_identifiers(code, "python")
    assert out == "class A:\n    def m(self, ph_v1):\n        self.path = ph_v1\n        return self.path\n"


def test_mutate_python_syntax_error_unchanged():
    assert mutate_identifiers("def f(:\n", "python") == "def f(:\n"


def test_mutate_js():
    code = (
        "import fs from 'fs';\n"
        "const cp = require('child_process');\n"
        "function run(dir, opts) {\n"
        "  // dir is user controlled\n"
        "  let cmd = 'ls ' + dir;\n"
        "  const o = { dir: dir, cmd };\n"
        "  cp.exec(cmd, opts.cwd);\n"
        "  return fs.readFileSync(opts.dir);\n"
        "}\n"
        "const handler = (req) => run(req.query.dir);\n"
    )
    out = mutate_identifiers(code, "javascript")
    assert "import fs from 'fs';" in out and "require('child_process')" in out
    assert "function run(ph_v1, ph_v2) {" in out
    assert "// dir is user controlled" in out
    assert "let ph_v3 = 'ls ' + ph_v1;" in out
    assert "const ph_v4 = { dir: ph_v1, cmd: ph_v3 }" in out  # keys kept (incl. shorthand), values renamed
    assert "cp.exec(ph_v3, ph_v2.cwd)" in out  # require()d module and attributes kept
    assert "ph_v2.dir" in out and "fs.readFileSync" in out
    assert "const handler = (ph_v5) => run(ph_v5.query.dir)" in out  # function-valued const kept


def test_mutate_unknown_language_unchanged():
    assert mutate_identifiers("x = 1", "go") == "x = 1"


def _files(before: str, after: str) -> list[FileChange]:
    return [FileChange(path="pkg/conv.py", language="python", before=before, after=after)]


@needs_semgrep
def test_validate_good_rule_passes():
    res = validate_rule(GOOD_RULE, _files(PY_BEFORE, PY_AFTER))
    assert res.syntax_ok and res.passed, res.explain()


@needs_semgrep
def test_validate_good_rule_with_subprocess_fix():
    after = PY_BEFORE.replace("os.system(cmd)", "subprocess.run(['convert', filename, out])")
    res = validate_rule(GOOD_RULE, _files(PY_BEFORE, after))
    assert res.passed, res.explain()


@needs_semgrep
def test_validate_overfitted_rule_fails_on_mutant():
    after = PY_BEFORE.replace("os.system(cmd)", "subprocess.run(['convert', filename, out])")
    res = validate_rule(OVERFIT_RULE, _files(PY_BEFORE, after))
    assert res.matches_before == 1 and res.matches_after == 0 and res.matches_mutant == 0
    assert not res.passed and "overfitted" in res.explain()


@needs_semgrep
def test_validate_rule_matching_both_fails():
    res = validate_rule(BROAD_RULE, _files(PY_BEFORE, PY_AFTER))
    assert res.matches_before == 1 and res.matches_after == 1
    assert not res.passed and "post-fix" in res.explain()


@needs_semgrep
def test_validate_invalid_rule():
    res = validate_rule("rules:\n  - id: x\n    languages: [python]\n    severity: ERROR\n"
                        "    message: m\n    pattern: os.system(\n", _files(PY_BEFORE, PY_AFTER))
    assert not res.syntax_ok and res.error and "invalid" in res.explain()


@needs_semgrep
def test_validate_no_mutation_possible_uses_before_count():
    code = "import os\nos.system(input())\n"
    rule = BROAD_RULE
    res = validate_rule(rule, [FileChange("../../evil/a.py", "python", code, "import os\n")])
    assert res.matches_before == 1 and res.matches_mutant == 1 and res.passed


def test_mutate_python_form_feed_and_odd_line_breaks():
    # Regression: splitlines() split on \x0c etc. while tokenize rows only split on \n.
    code = "import os\n\x0c\ndef f(cmd):\n    x = cmd\n    os.system(x)\n"
    out = mutate_identifiers(code, "python")
    ast.parse(out)
    assert out == "import os\n\x0c\ndef f(ph_v1):\n    ph_v2 = ph_v1\n    os.system(ph_v2)\n"
    weird = "import os\ns = 'a b\x0bc\x1cd'\ndef f(cmd):\n    os.system(cmd)\n"
    out2 = mutate_identifiers(weird, "python")
    ast.parse(out2)
    assert out2 == weird.replace("cmd", "ph_v1")


OS_SYSTEM_RULE = """
rules:
  - id: os-system
    languages: [python]
    severity: ERROR
    message: m
    pattern: os.system($X)
"""


@needs_semgrep
def test_validate_fails_when_post_fix_file_does_not_parse():
    # Regression: an unparsable post-fix file used to count as 0 matches -> false "validated".
    before = "import os\n\ndef f(cmd):\n    os.system(cmd)\n"
    after = before + "\nx = (\n"
    res = validate_rule(OS_SYSTEM_RULE, _files(before, after))
    assert not res.passed
    assert "could not parse post-fix file pkg/conv.py" in res.target_error, res.target_error
    assert "not a rule problem" in res.explain()


@needs_semgrep
def test_validate_fails_when_pre_fix_file_does_not_parse():
    before = "import os\n\ndef f(cmd):\n    os.system(cmd)\n\ny = 1 +\n"
    res = validate_rule(BROAD_RULE, _files(before, "import os\n"))
    assert not res.passed and "pre-fix" in res.target_error, res.target_error
