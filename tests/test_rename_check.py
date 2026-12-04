"""B-02: the identifier-renaming check must not be silently skipped on real JavaScript."""

import yaml

from aftershock import validate
from aftershock.models import FileChange
from aftershock.validate import mutate_identifiers, validate_rule

EVAL_JS = yaml.safe_dump({"rules": [{
    "id": "eval-param", "message": "m", "severity": "ERROR", "languages": ["javascript"],
    "mode": "taint", "pattern-sources": [{"pattern": "function $F($X) { ... }"}],
    "pattern-sinks": [{"pattern": "eval(...)"}],
}]}, sort_keys=False)

# What our renamer produced on minimist before the fix: a regex flag renamed. Semgrep rejects it.
# (contains `eval`, so Semgrep has to parse it: files that cannot match are never parsed)
BROKEN_HELPER = "function helper(v) {\n  return eval((/a/ph_v7).test(v));\n}\n"
BROKEN_RUN = "function run(cmd) {\n  return eval((/a/ph_v7).test(cmd));\n}\n"


def _fc(before, after, path="lib/a.js"):
    return FileChange(path=path, language="javascript", before=before, after=after, diff="-x\n+y")


def test_regex_flags_are_not_renamed():
    code = "function isNumber(x) {\n  var i = 0;\n  return (/^0x[0-9a-f]+$/i).test(x) + i;\n}\n"
    out = mutate_identifiers(code, "javascript")
    assert "/i).test(" in out and "/ph_v" not in out
    assert "isNumber(ph_v1)" in out


def test_template_dollar_is_not_a_variable():
    code = "var $ = require('jquery');\nfunction f(a) { return `x ${a} y ${$.trim(a)}`; }\n"
    out = mutate_identifiers(code, "javascript")
    # `a` is renamed in both interpolations; the imported `$` and the `${` syntax stay intact
    assert "`x ${ph_v1} y ${$.trim(ph_v1)}`" in out
    code2 = "function g(list) { var $ = 1; return `n=${list.length + $}`; }\n"
    out2 = mutate_identifiers(code2, "javascript")
    assert "`n=${" in out2  # a local `$` may be renamed, but never the `$` of the `${` opener


def test_one_unparseable_renamed_file_does_not_cancel_the_check(monkeypatch):
    vuln = "function run(cmd) {\n  return eval(cmd);\n}\n"
    fixed = "function run(cmd) {\n  return JSON.parse(cmd);\n}\n"
    other = "function helper(v) {\n  return v + 1;\n}\n"
    real = validate.mutate_identifiers

    def flaky(code, language):  # pretend our renamer broke the unrelated file
        return BROKEN_HELPER if "helper" in code else real(code, language)

    monkeypatch.setattr(validate, "mutate_identifiers", flaky)
    v = validate_rule(EVAL_JS, [_fc(vuln, fixed, "lib/run.js"), _fc(other, other, "lib/helper.js")])
    assert v.passed and v.mutant_checked
    assert v.mutant_skipped == ["lib/helper.js"]


def test_no_rename_where_the_bug_is_means_not_checked(monkeypatch):
    vuln = "function run(cmd) {\n  return eval(cmd);\n}\n"
    fixed = "function run(cmd) {\n  return JSON.parse(cmd);\n}\n"
    monkeypatch.setattr(validate, "mutate_identifiers", lambda code, language: BROKEN_RUN)
    v = validate_rule(EVAL_JS, [_fc(vuln, fixed)])
    assert v.passed and not v.mutant_checked and v.mutant_skipped == ["lib/a.js"]
