"""Validate a Semgrep rule against pre-fix, post-fix and identifier-mutated code.

A good rule must match the vulnerable (pre-fix) code, must NOT match the fixed
(post-fix) code, and must still match the pre-fix code after local identifiers
were renamed (otherwise it is overfitted to exact variable names).
"""

from __future__ import annotations

import ast
import builtins
import io
import re
import tempfile
import tokenize
from pathlib import Path, PurePosixPath

from .models import FileChange, ValidationResult
from .semgrep import SemgrepError, TargetError, check_rule, run_semgrep_detailed

PREFIX = "ph_v"
KEEP_NAMES = {"self", "cls"}
MAX_FILE_ARGS = 50  # above this, pass the directory instead of each file

# ---------------------------------------------------------------- Python mutator


def _fresh_names(names: list[str]) -> dict[str, str]:
    """Map names (in order of first appearance) to ph_v1, ph_v2, ..."""
    return {name: f"{PREFIX}{i}" for i, name in enumerate(names, 1)}


def _module_level_names(tree: ast.Module) -> set[str]:
    """Names that must never be renamed: imports, defs/classes, globals, builtins."""
    keep = set(dir(builtins)) | KEEP_NAMES
    for node in ast.walk(tree):
        if isinstance(node, (ast.Import, ast.ImportFrom)):
            for alias in node.names:
                keep.add((alias.asname or alias.name).split(".")[0])
        elif isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            keep.add(node.name)
        elif isinstance(node, (ast.Global, ast.Nonlocal)):
            keep.update(node.names)
    stack: list[ast.AST] = list(tree.body)  # names assigned at module level are globals
    while stack:
        node = stack.pop()
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef, ast.Lambda)):
            continue
        if isinstance(node, ast.Name) and isinstance(node.ctx, ast.Store):
            keep.add(node.id)
        stack.extend(ast.iter_child_nodes(node))
    return keep


def _function_locals(func: ast.AST, keep: set[str]) -> set[str]:
    """Parameters and assigned names of a function (including nested scopes)."""
    names: set[str] = set()
    for node in ast.walk(func):
        if isinstance(node, ast.arg):
            names.add(node.arg)
        elif isinstance(node, ast.Name) and isinstance(node.ctx, ast.Store):
            names.add(node.id)
    return {n for n in names if n not in keep and not n.startswith("__")}


def _python_positions(tree: ast.Module) -> dict[tuple[int, int], str]:
    """(line, byte col) -> old name, for every Name/arg node that is a function local."""
    keep = _module_level_names(tree)
    positions: dict[tuple[int, int], str] = {}
    for func in ast.walk(tree):
        if not isinstance(func, (ast.FunctionDef, ast.AsyncFunctionDef, ast.Lambda)):
            continue
        local = _function_locals(func, keep)
        for node in ast.walk(func):
            name = node.id if isinstance(node, ast.Name) else node.arg if isinstance(node, ast.arg) else None
            if name in local:
                positions[(node.lineno, node.col_offset)] = name
    return positions


def _mutate_python(code: str) -> str:
    """Rename function-local identifiers in Python code, preserving formatting."""
    try:
        tree = ast.parse(code)
        positions = _python_positions(tree)
        tokens = list(tokenize.generate_tokens(io.StringIO(code).readline))
    except (SyntaxError, ValueError, tokenize.TokenError):
        return code
    if not positions:
        return code
    # Split exactly like tokenize does (only after "\n"). str.splitlines() also splits on
    # \f, \v, \x1c-\x1e, \x85,  ,   and lone \r, which desyncs rows and corrupts
    # the mutant.
    lines = io.StringIO(code).readlines()
    hits: list[tuple[int, int, str]] = []  # (row, char col, old name)
    for tok in tokens:
        if tok.type != tokenize.NAME:
            continue
        row, col = tok.start
        byte_col = len(lines[row - 1][:col].encode("utf-8"))
        if positions.get((row, byte_col)) == tok.string:
            hits.append((row, col, tok.string))
    order = list(dict.fromkeys(name for _, _, name in sorted(hits)))
    mapping = _fresh_names(order)
    for row, col, name in sorted(hits, reverse=True):  # right-to-left keeps offsets valid
        line = lines[row - 1]
        lines[row - 1] = line[:col] + mapping[name] + line[col + len(name):]
    return "".join(lines)


# ------------------------------------------------------------ JavaScript mutator

JS_IDENT = r"[A-Za-z_$][\w$]*"
JS_KEEP = {
    "require", "module", "exports", "console", "process", "window", "document", "globalThis",
    "this", "arguments", "undefined", "null", "true", "false", "NaN", "Infinity", "async",
    "await", "new", "return", "typeof", "void", "delete", "in", "of", "if", "for", "while",
    "switch", "catch", "function", "class", "super", "yield", "let", "const", "var",
}
# group 3 is set when the declared value is a require() or a function (treat like a function name)
# Optional TS return type: whitespace-separated tokens; each repetition needs whitespace then a
# non-space token, so matching is unambiguous (a character class containing a space backtracked
# catastrophically on long runs of spaces).
JS_RET_TYPE = r"(?::\s*[\w$<>\[\].,|]+(?:\s+[\w$<>\[\].,|]+)*)?"
JS_DECL = re.compile(
    rf"(?<![\w$.])(export\s+)?(?:let|const|var)\s+({JS_IDENT})\s*"
    rf"(=\s*(?:require\s*\(|(?:async\s+)?(?:function\b|\([^()]*\)\s*{JS_RET_TYPE}\s*=>|{JS_IDENT}\s*=>)))?"
)
JS_FUNC_PARAMS = re.compile(rf"\bfunction\b\s*\*?\s*(?:{JS_IDENT})?\s*\(([^()]*)\)")
JS_ARROW_PARAMS = re.compile(rf"\(([^()]*)\)\s*{JS_RET_TYPE}\s*=>")
MAX_MUTATE_CHARS = 200_000  # larger files are not mutated (bounded time on hostile input)
JS_ARROW_SINGLE = re.compile(rf"(?<![\w$.])({JS_IDENT})\s*=>")
JS_IMPORT_LINE = re.compile(r"^\s*import\b[^\n]*", re.MULTILINE)


def _mask_js(code: str) -> str:
    """Copy of code with string, template and comment contents replaced by spaces."""
    out = list(code)
    i, n = 0, len(code)
    while i < n:
        c = code[i]
        if code.startswith("//", i):
            end = code.find("\n", i)
            end = n if end == -1 else end
        elif code.startswith("/*", i):
            end = code.find("*/", i + 2)
            end = n if end == -1 else end + 2
        elif c in "'\"`":
            end = i + 1
            while end < n and code[end] != c:
                if code[end] == "\\":
                    end += 1
                elif c != "`" and code[end] == "\n":
                    break
                end += 1
            end = min(end + 1, n)
        else:
            i += 1
            continue
        for j in range(i, end):
            if out[j] != "\n":
                out[j] = " "
        i = end
    return "".join(out)


def _param_names(params: str) -> list[str]:
    """Simple parameter names from a parameter list ('a, b = 1, ...rest, c: T')."""
    names = []
    for part in params.split(","):
        m = re.match(rf"\s*(?:\.\.\.)?({JS_IDENT})\s*(?:[=:?)]|$)", part)
        if m:
            names.append(m.group(1))
    return names


def _js_locals(masked: str) -> list[str]:
    """Declared local names in order of appearance, excluding imports/requires/exports."""
    found: list[tuple[int, str]] = []
    keep = set(JS_KEEP)
    for m in JS_DECL.finditer(masked):
        if m.group(1) or m.group(3):
            keep.add(m.group(2))
        else:
            found.append((m.start(2), m.group(2)))
    for m in JS_IMPORT_LINE.finditer(masked):
        keep.update(re.findall(JS_IDENT, m.group(0)))
    for regex in (JS_FUNC_PARAMS, JS_ARROW_PARAMS):
        for m in regex.finditer(masked):
            found += [(m.start(1), name) for name in _param_names(m.group(1))]
    for m in JS_ARROW_SINGLE.finditer(masked):
        found.append((m.start(1), m.group(1)))
    for m in re.finditer(rf"\b(?:function|class)\s+({JS_IDENT})", masked):
        keep.add(m.group(1))
    ordered = [name for _, name in sorted(found)]
    return [n for n in dict.fromkeys(ordered) if n not in keep]


def _is_object_key(masked: str, start: int, end: int) -> bool:
    """True if the identifier at start..end looks like `{ key: ...` or `, key: ...`."""
    after = masked[end:].lstrip(" \t")
    before = masked[:start].rstrip()
    return after.startswith(":") and not after.startswith("::") and before[-1:] in ("{", ",")


def _mutate_js(code: str) -> str:
    """Best-effort rename of declared locals/params in JavaScript or TypeScript."""
    masked = _mask_js(code)
    mapping = _fresh_names(_js_locals(masked))
    if not mapping:
        return code
    pattern = re.compile(r"(?<![\w$.#])(" + "|".join(map(re.escape, mapping)) + r")(?![\w$])")
    out, last = [], 0
    for m in pattern.finditer(masked):
        if _is_object_key(masked, m.start(), m.end()):
            continue
        out += [code[last:m.start()], mapping[m.group(1)]]
        last = m.end()
    out.append(code[last:])
    return "".join(out)


def mutate_identifiers(code: str, language: str) -> str:
    """Deterministically rename local identifiers (params, local variables) to ph_v1, ph_v2, ...

    Imports, attribute names, function/class names, call keyword names, builtins,
    globals and self/cls are left alone. Unsupported languages and unparsable
    Python are returned unchanged.
    """
    if len(code) > MAX_MUTATE_CHARS:
        return code
    if language == "python":
        return _mutate_python(code)
    if language in ("javascript", "typescript", "js", "ts"):
        return _mutate_js(code)
    return code


# ------------------------------------------------------------------ validation


def _safe_relpath(path: str) -> Path:
    """Relative path without drive letters, absolute roots or '..' segments."""
    parts = [p for p in PurePosixPath(path.replace("\\", "/")).parts if p not in ("", "/", ".", "..")]
    parts = [re.sub(r'[<>:"|?*]', "_", p) for p in parts]
    return Path(*parts) if parts else Path("file")


def _write_tree(root: Path, files: dict[str, str]) -> list[Path]:
    """Write {relative path: content} under root; return the written paths."""
    written = []
    for rel, content in files.items():
        target = root / _safe_relpath(rel)
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(content, encoding="utf-8", newline="")
        written.append(target)
    return written


class _ParseFailure(Exception):
    """A target file on one side could not be parsed by Semgrep."""


def _parse_failure(side: str, root: Path, err: TargetError) -> _ParseFailure:
    """Exception describing err, with the path shown relative to the side's root."""
    shown = err.path
    try:
        shown = Path(err.path).resolve().relative_to(root.resolve()).as_posix()
    except (ValueError, OSError):
        pass
    return _ParseFailure(f"Semgrep could not parse {side} file {shown}: {err.message}")


def _count_on(rule_yaml: str, side: str, root: Path, targets: list[Path]) -> int:
    """Count the rule's matches on targets; raise _ParseFailure on any target parse error."""
    matches, errors = run_semgrep_detailed(rule_yaml, targets)
    if errors:
        raise _parse_failure(side, root, errors[0])
    return len(matches)


def _count_matches(rule_yaml: str, side: str, root: Path, files: dict[str, str]) -> int:
    """Write files under root and count the rule's matches there."""
    paths = _write_tree(root, files)
    if not paths:
        return 0
    targets = paths if len(paths) <= MAX_FILE_ARGS else [root]
    return _count_on(rule_yaml, side, root, targets)


def validate_rule(rule_yaml: str, files: list[FileChange]) -> ValidationResult:
    """Check a rule on the pre-fix, post-fix and mutated pre-fix versions of files.

    If identifier mutation changes no file at all, generality cannot be tested
    and matches_mutant is set to matches_before (the mutant check is neutral).
    If Semgrep cannot (fully) parse any target file on any side, match counts are
    unreliable, so the result fails (syntax_ok=False with an explanatory error).
    Raises SemgrepError only if semgrep itself is unavailable.
    """
    error = check_rule(rule_yaml)
    if error:
        return ValidationResult(syntax_ok=False, error=error)
    before = {f.path: f.before for f in files if f.before is not None}
    after = {f.path: f.after for f in files if f.after is not None}
    mutant = {f.path: mutate_identifiers(f.before, f.language) for f in files if f.before is not None}
    try:
        with tempfile.TemporaryDirectory(prefix="aftershock-val-") as tmp:
            root = Path(tmp)
            n_before = _count_matches(rule_yaml, "pre-fix", root / "before", before)
            n_after = _count_matches(rule_yaml, "post-fix", root / "after", after)
            if mutant == before:
                n_mutant = n_before
            else:
                n_mutant = _count_matches(rule_yaml, "mutant", root / "mutant", mutant)
    except _ParseFailure as exc:
        return ValidationResult(syntax_ok=False, error=str(exc))
    except SemgrepError as exc:
        if "not found" in str(exc):
            raise
        return ValidationResult(syntax_ok=False, error=str(exc))
    return ValidationResult(True, n_before, n_after, n_mutant)


def validate_on_paths(rule_yaml: str, before_dir: Path, after_dir: Path) -> ValidationResult:
    """Validate against two existing directories (no mutant check: mutant = before)."""
    error = check_rule(rule_yaml)
    if error:
        return ValidationResult(syntax_ok=False, error=error)
    try:
        n_before = _count_on(rule_yaml, "pre-fix", before_dir, [before_dir])
        n_after = _count_on(rule_yaml, "post-fix", after_dir, [after_dir])
    except (SemgrepError, _ParseFailure) as exc:
        return ValidationResult(syntax_ok=False, error=str(exc))
    return ValidationResult(True, n_before, n_after, n_before)
