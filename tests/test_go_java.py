"""Go and Java: renamers for the rename check, and rule validation end to end."""

from __future__ import annotations

import difflib

import pytest
import yaml

from aftershock.config import SUPPORTED_ECOSYSTEMS, language_for
from aftershock.models import FileChange
from aftershock.renamers import mutate_go, mutate_java
from aftershock.semgrep import check_rule_policy, run_semgrep_detailed
from aftershock.validate import mutate_identifiers, validate_rule

GO = '''package files

import (
	"net/http"
	"path/filepath"
)

type Server struct {
	Root string
	name string
}

var defaultRoot = "/srv" // package-level: stays

func (s *Server) Serve(w http.ResponseWriter, r *http.Request) {
	userPath := r.URL.Query().Get("path")
	full := filepath.Join(s.Root, userPath)
	cfg := Server{Root: full, name: "x"}
	for i, part := range []string{full, userPath} {
		_ = i
		_ = part
	}
	switch userPath {
	case full, defaultRoot:
	}
	http.ServeFile(w, r, cfg.Root)
}

func helper(a, b int, c string) (n int, err error) {
	var total = a + b
	f := func(x int) int { return x + total }
	return f(len(c)), nil
}
'''

JAVA = '''package com.example;

import java.io.File;
import java.util.List;

public class FileController {
    private String root = "/srv";      // field: stays

    @GetMapping("/files")
    public byte[] read(@RequestParam(name = "path") String path, List<String> extras) throws Exception {
        File target = new File(root, path);
        String name = target.getName();
        if (path.length() > extras.size()) {
            name = name.trim();
        }
        for (String extra : extras) {
            check(extra);
        }
        extras.forEach(item -> check(item));
        try {
            return java.nio.file.Files.readAllBytes(target.toPath());
        } catch (Exception e) {
            this.root = path;
            throw e;
        }
    }

    private void check(String value) {
        int count = value.length();
    }
}
'''


def test_go_renames_locals_only():
    out = mutate_go(GO)
    for local in ("userPath", "full", "cfg", "part", "total", "w", "r", "s", "a", "b", "c", "n", "err", "x", "f"):
        assert f" {local} " not in out.replace("(", " ").replace(")", " ").replace(",", " ")
    for kept in ("type Server struct", "\tRoot string", "\tname string", 'var defaultRoot = "/srv"',
                 ") Serve(", "func helper(", "Server{Root: ph_v", 'name: "x"}', "http.ServeFile(",
                 "filepath.Join(ph_v", "*http.Request", ".URL.Query()", "(len(ph_v"):
        assert kept in out, kept
    assert "func (ph_v1 *Server)" in out and "ph_v1.Root" in out  # receiver renamed, its field kept
    assert "(ph_v13 int, ph_v12 error)" in out  # named results
    assert "case ph_v" in out and ", defaultRoot:" in out  # case values are renamed, not mistaken for keys
    assert '"path"' in out  # strings untouched
    assert mutate_identifiers(GO, "go") == out


def test_java_renames_locals_only():
    out = mutate_java(JAVA)
    for local in ("path", "extras", "target", "name", "extra", "item", "e", "value", "count"):
        changed = [ln for ln in difflib.ndiff(JAVA.splitlines(), out.splitlines()) if ln.startswith("+ ")]
        assert changed  # something was renamed
    assert 'private String root = "/srv";' in out  # field kept
    assert "this.root = ph_v" in out  # field access kept, param renamed
    assert "@RequestParam(name = \"path\") String ph_v" in out  # annotation element name kept
    assert "public byte[] read(" in out and "private void check(" in out  # methods kept
    assert "check(ph_v" in out  # calls to the method kept, argument renamed
    assert "getName()" in out and "target" not in out.split("public class")[1].split("getName")[0].split("File ")[-1]
    assert "import java.util.List;" in out
    assert "if (ph_v" in out and ".length() > ph_v" in out  # `a > b` is a comparison, not a generic
    assert mutate_identifiers(JAVA, "java") == out


def test_comments_and_strings_are_not_renamed():
    go = 'package p\nfunc f(x int) string {\n\t// x is the input\n\treturn `x` + "x"\n}\n'
    out = mutate_go(go)
    assert "// x is the input" in out and "`x`" in out and '"x"' in out and "func f(ph_v1 int)" in out
    java = 'class A { void f(int x) { /* x */ String s = """\n  x\n  """; g(x); } }'
    out = mutate_java(java)
    assert "/* x */" in out and '"""\n  x\n  """' in out and "g(ph_v1)" in out


@pytest.mark.parametrize("code,lang", [(GO, "go"), (JAVA, "java")])
def test_renamed_code_still_parses(tmp_path, code, lang):
    ext = {"go": "go", "java": "java"}[lang]
    rule = yaml.safe_dump({"rules": [{"id": "any", "message": "m", "severity": "INFO", "languages": [lang],
                                      "pattern": "$X"}]})
    target = tmp_path / f"a.{ext}"
    target.write_text(mutate_identifiers(code, lang), encoding="utf-8")
    _, errors = run_semgrep_detailed(rule, [target])
    assert errors == []


def test_languages_are_wired_in():
    assert language_for("cmd/main.go") == "go" and language_for("src/A.java") == "java"
    check_rule_policy({"languages": ["go"]}, "go")
    check_rule_policy({"languages": ["java"]}, "java")
    with pytest.raises(ValueError):
        check_rule_policy({"languages": ["go"]}, "java")
    assert {"Go", "Maven"} <= set(SUPPORTED_ECOSYSTEMS)


GO_BEFORE = '''package files

import (
	"net/http"
	"path/filepath"
)

func Serve(w http.ResponseWriter, r *http.Request, root string) {
	userPath := r.URL.Query().Get("path")
	full := filepath.Join(root, userPath)
	http.ServeFile(w, r, full)
}
'''
GO_AFTER = GO_BEFORE.replace('''	full := filepath.Join(root, userPath)''', '''	full := filepath.Join(root, filepath.Clean("/"+userPath))''')
GO_RULE = yaml.safe_dump({"rules": [{
    "id": "go-join-unclean", "message": "path from the request joined without Clean", "severity": "ERROR",
    "languages": ["go"],
    "patterns": [{"pattern": "filepath.Join($ROOT, $P)"},
                 {"pattern-not": "filepath.Join($ROOT, filepath.Clean(...))"}],
}]})

JAVA_BEFORE = '''package com.example;

import java.io.File;

public class Files {
    public File open(String root, String userPath) {
        File target = new File(root, userPath);
        return target;
    }
}
'''
JAVA_AFTER = JAVA_BEFORE.replace('''        File target = new File(root, userPath);''',
                                 '''        File target = new File(root, new File(userPath).getName());''')
JAVA_RULE = yaml.safe_dump({"rules": [{
    "id": "java-file-unsanitised", "message": "user path used as a child path", "severity": "ERROR",
    "languages": ["java"],
    "patterns": [{"pattern": "new File($ROOT, $P)"},
                 {"pattern-not": "new File($ROOT, new File(...).getName())"},
                 {"pattern-not": "new File($ROOT, $X.getName())"}],
}]})


def _change(path, lang, before, after):
    diff = "".join(difflib.unified_diff(before.splitlines(True), after.splitlines(True), path, path))
    return FileChange(path=path, language=lang, before=before, after=after, diff=diff)


@pytest.mark.parametrize("path,lang,before,after,rule", [
    ("files/serve.go", "go", GO_BEFORE, GO_AFTER, GO_RULE),
    ("src/main/java/com/example/Files.java", "java", JAVA_BEFORE, JAVA_AFTER, JAVA_RULE),
])
def test_rule_validation_end_to_end(path, lang, before, after, rule):
    res = validate_rule(rule, [_change(path, lang, before, after)])
    assert res.syntax_ok and res.matches_before == 1 and res.matches_after == 0
    assert res.mutant_checked and res.matches_mutant == 1 and res.passed, res


def test_a_rule_that_hardcodes_a_local_name_fails_the_rename_check():
    rule = yaml.safe_dump({"rules": [{"id": "x", "message": "m", "severity": "ERROR", "languages": ["go"],
                                      "pattern": "filepath.Join(root, userPath)"}]})
    res = validate_rule(rule, [_change("files/serve.go", "go", GO_BEFORE, GO_AFTER)])
    assert res.matches_before == 1 and res.matches_after == 0 and res.mutant_checked
    assert not res.passed
