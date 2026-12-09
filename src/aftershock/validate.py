"""Validate a Semgrep rule against pre-fix, post-fix and identifier-mutated code.

A good rule must match the vulnerable (pre-fix) code, must NOT match the fixed
(post-fix) code, and must still match the pre-fix code after local identifiers
were renamed (otherwise it is overfitted to exact variable names).
"""

from __future__ import annotations

import ast
import builtins
import difflib
import io
import re
import tempfile
import tokenize
from pathlib import Path, PurePosixPath

from .renamers import mutate_go, mutate_java
from .models import FileChange, ValidationResult
from .semgrep import (
    SemgrepError,
    SemgrepNotInstalled,
    TargetError,
    check_rule,
    run_semgrep_detailed,
)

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


_REGEX_PREV_CHARS = set("(,=:[!&|?{};+-*%<>~^")
_REGEX_PREV_WORDS = {"return", "typeof", "case", "do", "else", "in", "of", "new", "delete", "void",
                     "throw", "yield", "await", "instanceof"}


def _regex_allowed(out: list[str], i: int) -> bool:
    """Is a `/` at i the start of a regex literal (not division)? Decided by the previous token."""
    j = i - 1
    while j >= 0 and out[j] in " \t\r\n":
        j -= 1
    if j < 0 or out[j] in _REGEX_PREV_CHARS:
        return True
    k = j
    while k >= 0 and (out[k].isalnum() or out[k] in "_$"):
        k -= 1
    return "".join(out[k + 1:j + 1]) in _REGEX_PREV_WORDS


def _mask_js(code: str) -> str:
    """Copy of code with the *contents* of strings, template text, regex literals and comments
    replaced by spaces. Code inside template `${...}` stays visible, so identifiers used there
    are renamed together with their declaration."""
    out = list(code)
    n = len(code)

    def blank(a: int, b: int) -> None:
        for j in range(a, b):
            if out[j] != "\n":
                out[j] = " "

    def code_until(i: int, closer: str | None) -> int:
        """Scan code from i; stop after the `}` that closes a template expression (closer='}')."""
        depth = 0
        while i < n:
            c = code[i]
            if code.startswith("//", i):
                end = code.find("\n", i)
                end = n if end == -1 else end
                blank(i, end)
                i = end
            elif code.startswith("/*", i):
                end = code.find("*/", i + 2)
                end = n if end == -1 else end + 2
                blank(i, end)
                i = end
            elif c in "'\"":
                end = i + 1
                while end < n and code[end] not in (c, "\n"):
                    end += 2 if code[end] == "\\" else 1
                if end < n and code[end] == c:  # a real string; an unclosed quote is text (e.g. JSX "Don't")
                    blank(i, end + 1)
                    i = end + 1
                else:
                    i += 1
            elif c == "`":
                i = template(i + 1)
            elif c == "/" and _regex_allowed(out, i):
                end, in_class = i + 1, False
                while end < n and code[end] != "\n" and (in_class or code[end] != "/"):
                    if code[end] == "\\":
                        end += 1
                    elif code[end] == "[":
                        in_class = True
                    elif code[end] == "]":
                        in_class = False
                    end += 1
                if end < n and code[end] == "/":
                    end += 1
                    while end < n and (code[end].isalpha()):  # flags (/x/gi) belong to the literal
                        end += 1
                    blank(i, end)
                    i = end
                else:
                    i += 1
            elif c == "{":
                depth += 1
                i += 1
            elif c == "}":
                if closer and depth == 0:
                    return i + 1
                depth -= 1
                i += 1
            else:
                i += 1
        return n

    def template(i: int) -> int:
        """i is just after an opening backtick; mask text, recurse into ${...}; return end."""
        start = i
        while i < n:
            if code[i] == "\\":
                i += 2
            elif code[i] == "`":
                blank(start, i)
                return i + 1
            elif code.startswith("${", i):
                blank(start, i + 1)  # the `$` of `${` is syntax, never a variable named `$`
                i = code_until(i + 2, "}")
                start = i
            else:
                i += 1
        blank(start, n)
        return n

    code_until(0, None)
    return "".join(out)


_OBJECT_PREV_CHARS = set("=(,:[?")
_OBJECT_PREV_WORDS = {"return", "const", "let", "var", "export", "yield", "await", "default"}


def _opens_object(masked: str, i: int) -> bool:
    """Does the `{` at i open an object literal / destructuring pattern (not a block, a template
    `${`, or a JSX `{expression}`)? Decided by the token before it."""
    j = i - 1
    while j >= 0 and masked[j] in " \t\r\n":
        j -= 1
    if j < 0:
        return False
    if masked[j] in _OBJECT_PREV_CHARS:
        return not (masked[j] == "=" and j > 0 and masked[j - 1] == "=")  # `==` never precedes `{`
    k = j
    while k >= 0 and (masked[k].isalnum() or masked[k] in "_$"):
        k -= 1
    return masked[k + 1:j + 1] in _OBJECT_PREV_WORDS


def _enclosing_brackets(masked: str) -> list[str]:
    """For each position, the innermost open bracket around it: 'o' for an object literal or
    destructuring pattern, '{' for other braces, '(' / '[' or ''."""
    stack, out = [], []
    for i, c in enumerate(masked):
        out.append(stack[-1] if stack else "")
        if c == "{":
            stack.append("o" if _opens_object(masked, i) else "{")
        elif c in "([":
            stack.append(c)
        elif c in "})]" and stack:
            stack.pop()
    return out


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
    encl = _enclosing_brackets(masked)
    out, last = [], 0
    for m in pattern.finditer(masked):
        if _is_object_key(masked, m.start(), m.end()):
            continue
        name, new = m.group(1), mapping[m.group(1)]
        if _is_shorthand_property(masked, m.start(), m.end(), encl):
            # `{ path }` means `{ path: path }`: keep the key, rename only the value
            brace = masked.rfind("{", 0, m.start())
            is_export = masked[:brace].rstrip().endswith("export") if brace >= 0 else False
            new = f"{new} as {name}" if is_export else f"{name}: {new}"
        out += [code[last:m.start()], new]
        last = m.end()
    out.append(code[last:])
    return "".join(out)


def _is_shorthand_property(masked: str, start: int, end: int, encl: list[str]) -> bool:
    """`{ a, path }` / `{ path = 1 }` inside an object literal or destructuring pattern."""
    if encl[start] != "o":
        return False
    before = masked[:start].rstrip()[-1:]
    after = masked[end:].lstrip(" \t\r\n")
    if before not in ("{", ","):
        return False
    return after[:1] in (",", "}") or (after.startswith("=") and not after.startswith(("==", "=>")))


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
    if language == "go":
        return mutate_go(code, PREFIX)
    if language == "java":
        return mutate_java(code, PREFIX)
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

    def __init__(self, message: str, path: str = ""):
        super().__init__(message)
        self.path = path  # the file's original (diff) path, when known


def _parse_failure(side: str, root: Path, err: TargetError, by_rel: dict | None = None) -> _ParseFailure:
    """Exception describing err, with the path shown relative to the side's root."""
    shown = err.path
    try:
        shown = Path(err.path).resolve().relative_to(root.resolve()).as_posix()
    except (ValueError, OSError):
        pass
    original = (by_rel or {}).get(shown, shown)
    return _ParseFailure(f"Semgrep could not parse {side} file {original}: {err.message}", original)


def _count_on(rule_yaml: str, side: str, root: Path, targets: list[Path]) -> int:
    """Count the rule's matches on targets; raise _ParseFailure on any target parse error."""
    matches, errors = run_semgrep_detailed(rule_yaml, targets)
    if errors:
        raise _parse_failure(side, root, errors[0])
    return len(matches)


def _locate(rule_yaml: str, side: str, root: Path, files: dict[str, str]) -> list[tuple[str, int]]:
    """Write files under root, run the rule, return (original path, start line) per match.
    Raises _ParseFailure if Semgrep cannot parse a target file."""
    paths = _write_tree(root, files)
    if not paths:
        return []
    by_rel = {_safe_relpath(p).as_posix(): p for p in files}
    targets = paths if len(paths) <= MAX_FILE_ARGS else [root]
    matches, errors = run_semgrep_detailed(rule_yaml, targets)
    if errors:
        raise _parse_failure(side, root, errors[0], by_rel)
    out = []
    for m in matches:
        try:
            rel = Path(m.path).resolve().relative_to(root.resolve()).as_posix()
        except (ValueError, OSError):
            rel = Path(m.path).as_posix()
        out.append((by_rel.get(rel, rel), m.start_line))
    return out


# ------------------------------------------------------------- where the fix is

NEAR_LINES = 10  # a pre-fix match this close to a changed line counts as "at the bug"


def changed_lines(before: str | None, after: str | None) -> set[int]:
    """Line numbers of the pre-fix file that the fix removed or replaced. A pure insertion marks
    the lines around the insertion point. A deleted file counts as entirely changed."""
    if before is None:
        return set()
    old = before.splitlines()
    if after is None:
        return set(range(1, len(old) + 1))
    out: set[int] = set()
    sm = difflib.SequenceMatcher(None, old, after.splitlines(), autojunk=False)
    for tag, i1, i2, _, _ in sm.get_opcodes():
        if tag == "equal":
            continue
        out.update(range(i1 + 1, i2 + 1) if i2 > i1 else (i1, i1 + 1))
    return {n for n in out if 1 <= n <= len(old)} or ({len(old)} if out and old else set())


def _function_spans(code: str, language: str) -> list[tuple[int, int]]:
    """(first, last) line of every Python function; empty for other languages."""
    if language != "python":
        return []
    try:
        tree = ast.parse(code)
    except (SyntaxError, ValueError):
        return []
    return [(n.lineno, n.end_lineno or n.lineno) for n in ast.walk(tree)
            if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef))]


def is_near_fix(line: int, changed: set[int], spans: list[tuple[int, int]]) -> bool:
    """A match belongs to the bug if it is within NEAR_LINES of a change, or in the same
    (innermost) Python function as a change - taint sinks can sit far from an added check."""
    if any(abs(line - c) <= NEAR_LINES for c in changed):
        return True
    inner = min((s for s in spans if s[0] <= line <= s[1]), key=lambda s: s[1] - s[0], default=None)
    return inner is not None and any(inner[0] <= c <= inner[1] for c in changed)


def format_ranges(lines: set[int]) -> str:
    """{3,4,5,9} -> '3-5, 9'."""
    out, run = [], []
    for n in sorted(lines):
        if run and n != run[-1] + 1:
            out.append(f"{run[0]}-{run[-1]}" if len(run) > 1 else str(run[0]))
            run = []
        run.append(n)
    if run:
        out.append(f"{run[0]}-{run[-1]}" if len(run) > 1 else str(run[0]))
    return ", ".join(out)


# ------------------------------------------------------------ target pre-check

_PROBE_RULE = """rules:
- id: aftershock-parse-probe
  languages: [{language}]
  message: probe
  severity: INFO
  patterns:
  - pattern: $X
  - metavariable-regex:
      metavariable: $X
      regex: '^\\b\\B$'
"""  # matches nothing and has no literal tokens, so Semgrep parses every file it is given


def parseable_files(files: list[FileChange]) -> tuple[list[FileChange], list[str]]:
    """Drop files Semgrep cannot parse (on either side) before any LLM call, so a target problem is
    never blamed on the rule. Returns (usable files, one message per dropped file)."""
    bad: dict[str, str] = {}
    with tempfile.TemporaryDirectory(prefix="aftershock-probe-") as tmp:
        for language in sorted({f.language for f in files}):
            group = [f for f in files if f.language == language]
            for side in ("before", "after"):
                content = {f.path: getattr(f, side) for f in group if getattr(f, side) is not None}
                root = Path(tmp) / language / side
                paths = _write_tree(root, content)
                if not paths:
                    continue
                by_rel = {_safe_relpath(p).as_posix(): p for p in content}
                _, errors = run_semgrep_detailed(_PROBE_RULE.format(language=language), paths)
                for err in errors:
                    try:
                        rel = Path(err.path).resolve().relative_to(root.resolve()).as_posix()
                    except (ValueError, OSError):
                        rel = err.path
                    orig = by_rel.get(rel, rel)
                    bad.setdefault(orig, f"{orig} ({side} the fix): {err.message}")
    return [f for f in files if f.path not in bad], list(bad.values())


# ------------------------------------------------------------------ validate

def validate_rule(rule_yaml: str, files: list[FileChange]) -> ValidationResult:
    """Check a rule on the pre-fix, post-fix and mutated pre-fix versions of files.

    Passing needs: >=1 pre-fix match, at least one of them near the code the fix changed; no
    post-fix match; and every near-fix match still present (same line) after identifiers are
    renamed. If renaming changes nothing or breaks parsing, the rename check is skipped
    (mutant_checked=False) rather than failed. Target parse errors on the pre/post side are
    reported as target_error, never as a rule error. Raises SemgrepError only if semgrep is missing.
    """
    error = check_rule(rule_yaml)
    if error:
        return ValidationResult(syntax_ok=False, error=error)
    before = {f.path: f.before for f in files if f.before is not None}
    after = {f.path: f.after for f in files if f.after is not None}
    mutant = {f.path: mutate_identifiers(f.before, f.language) for f in files if f.before is not None}
    skipped: list[str] = []  # files whose renamed copy did not parse: checked as written instead
    try:
        with tempfile.TemporaryDirectory(prefix="aftershock-val-") as tmp:
            root = Path(tmp)
            pre = _locate(rule_yaml, "pre-fix", root / "before", before)
            post = _locate(rule_yaml, "post-fix", root / "after", after)
            mut = pre
            for attempt in range(len(mutant) + 1):
                renamed = [p for p in mutant if mutant[p] != before.get(p)]
                if not renamed:
                    break
                try:
                    mut = _locate(rule_yaml, "mutant", root / f"mutant{attempt}", mutant)
                    break
                except _ParseFailure as exc:
                    # Our renamer broke this file (not the rule's fault): keep it as written and
                    # still check the others, instead of dropping the whole rename check.
                    bad = exc.path if exc.path in mutant else None
                    if bad is None:
                        mutant, mut = dict(before), pre
                        skipped = sorted(set(skipped) | set(renamed))
                        break
                    mutant[bad] = before[bad]
                    skipped.append(bad)
    except _ParseFailure as exc:
        return ValidationResult(True, target_error=str(exc))
    except SemgrepError as exc:
        if isinstance(exc, SemgrepNotInstalled):
            raise
        return ValidationResult(syntax_ok=False, error=str(exc))

    info = {f.path: (changed_lines(f.before, f.after), _function_spans(f.before or "", f.language))
            for f in files}
    near = [(p, ln) for p, ln in pre if p in info and is_near_fix(ln, *info[p])]
    renamed_ok = {p for p in mutant if mutant[p] != before.get(p)}
    # The rename check counts only where the bug is: near-fix matches in files we could rename.
    checked_near = [(p, ln) for p, ln in near if p in renamed_ok]
    checked = bool(checked_near) or (not near and bool(renamed_ok))
    mut_set = set(mut)
    missed = [f"{p}:{ln}" for p, ln in checked_near if (p, ln) not in mut_set]
    return ValidationResult(
        True, len(pre), len(post), len(mut), near_fix=len(near), mutant_missed=missed,
        mutant_checked=checked, pre_locations=[f"{p}:{ln}" for p, ln in pre],
        mutant_skipped=sorted(set(skipped)),
    )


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
