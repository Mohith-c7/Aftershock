"""Best-effort renaming of local variables in Go and Java, for the rename (mutant) check.

The rename check asks: does the rule still match the vulnerable code after its local names are
changed? A rule that only matches because it hard-codes `userInput` would fail. Like the
JavaScript renamer, this works on text with strings and comments blanked out, renames only names
declared as parameters or locals, and leaves alone anything that could be a package-level name,
a field, a method or a type. A file that does not parse after renaming is skipped by the caller
(validate.py), so a mistake here can make the check less complete, never wrong.
"""

from __future__ import annotations

import re

IDENT = r"[A-Za-z_][A-Za-z0-9_]*"

GO_KEYWORDS = {
    "break", "case", "chan", "const", "continue", "default", "defer", "else", "fallthrough", "for",
    "func", "go", "goto", "if", "import", "interface", "map", "package", "range", "return", "select",
    "struct", "switch", "type", "var",
    # predeclared names: renaming them would change meaning
    "bool", "byte", "complex64", "complex128", "error", "float32", "float64", "int", "int8", "int16",
    "int32", "int64", "rune", "string", "uint", "uint8", "uint16", "uint32", "uint64", "uintptr", "any",
    "comparable", "true", "false", "iota", "nil", "append", "cap", "clear", "close", "complex", "copy",
    "delete", "imag", "len", "make", "max", "min", "new", "panic", "print", "println", "real", "recover", "_",
}
JAVA_KEYWORDS = {
    "abstract", "assert", "boolean", "break", "byte", "case", "catch", "char", "class", "const",
    "continue", "default", "do", "double", "else", "enum", "extends", "final", "finally", "float", "for",
    "goto", "if", "implements", "import", "instanceof", "int", "interface", "long", "native", "new",
    "package", "private", "protected", "public", "return", "short", "static", "strictfp", "super",
    "switch", "synchronized", "this", "throw", "throws", "transient", "try", "void", "volatile", "while",
    "var", "yield", "record", "sealed", "permits", "non-sealed", "true", "false", "null", "_",
}
# Words that can precede a name without being its type (`return x;`, `new Foo`, `case X:` ...).
JAVA_NOT_TYPES = {"return", "throw", "new", "case", "else", "yield", "assert", "package", "import", "class",
                  "interface", "enum", "extends", "implements", "throws", "break", "continue", "default",
                  "instanceof", "record", "permits", "goto", "do", "try", "finally", "super", "this"}


def _fresh(names: list[str], prefix: str) -> dict[str, str]:
    return {name: f"{prefix}{i}" for i, name in enumerate(names, 1)}


# ------------------------------------------------------------------ masking


def _mask(code: str, *, raw_backtick: bool, text_blocks: bool) -> str:
    """Copy of `code` with the contents of strings, character literals and comments replaced by
    spaces (newlines kept, so positions and line numbers do not move)."""
    out = list(code)
    n = len(code)

    def blank(a: int, b: int) -> None:
        for j in range(a, b):
            if out[j] != "\n":
                out[j] = " "

    i = 0
    while i < n:
        c = code[i]
        if code.startswith("//", i):
            j = code.find("\n", i)
            j = n if j < 0 else j
            blank(i, j)
            i = j
        elif code.startswith("/*", i):
            j = code.find("*/", i + 2)
            j = n if j < 0 else j + 2
            blank(i, j)
            i = j
        elif text_blocks and code.startswith('"""', i):
            j = code.find('"""', i + 3)
            while j > 0 and code[j - 1] == "\\":
                j = code.find('"""', j + 1)
            j = n if j < 0 else j + 3
            blank(i + 3, max(i + 3, j - 3))
            i = j
        elif c in "\"'":
            j = i + 1
            while j < n and code[j] != c and code[j] != "\n":
                j += 2 if code[j] == "\\" else 1
            blank(i + 1, min(j, n))
            i = j + 1
        elif raw_backtick and c == "`":
            j = code.find("`", i + 1)
            j = n if j < 0 else j
            blank(i + 1, j)
            i = j + 1
        else:
            i += 1
    return "".join(out)


def _depths(masked: str) -> list[int]:
    """Brace depth at each position."""
    out, d = [], 0
    for ch in masked:
        out.append(d)
        if ch == "{":
            d += 1
        elif ch == "}":
            d = max(0, d - 1)
    return out


def _split_top(text: str) -> list[str]:
    """Split on commas that are not inside (), [], {} or <>."""
    parts, depth, cur = [], 0, []
    for ch in text:
        if ch in "([{<":
            depth += 1
        elif ch in ")]}>":
            depth = max(0, depth - 1)
        if ch == "," and depth == 0:
            parts.append("".join(cur))
            cur = []
        else:
            cur.append(ch)
    parts.append("".join(cur))
    return [p.strip() for p in parts if p.strip()]


def _matching_paren(masked: str, open_at: int) -> int:
    depth = 0
    for j in range(open_at, len(masked)):
        if masked[j] == "(":
            depth += 1
        elif masked[j] == ")":
            depth -= 1
            if depth == 0:
                return j
    return -1


def _rename(code: str, masked: str, mapping: dict[str, str], skip) -> str:
    if not mapping:
        return code
    pattern = re.compile(r"(?<![\w.@$])(" + "|".join(map(re.escape, mapping)) + r")(?![\w$])")
    out, last = [], 0
    for m in pattern.finditer(masked):
        if skip(m.start(), m.end()):
            continue
        out += [code[last:m.start()], mapping[m.group(1)]]
        last = m.end()
    out.append(code[last:])
    return "".join(out)


# ------------------------------------------------------------------ Go


def _go_param_names(params: str) -> list[str]:
    """Names in a Go parameter / result list. `a, b int, c string` -> a, b, c; `(int, error)` -> []."""
    parts = _split_top(params)
    if not any(len(p.split()) >= 2 for p in parts):
        return []  # unnamed: every part is a type
    names = []
    for p in parts:
        m = re.match(rf"({IDENT})\b", p)
        if m and m.group(1) not in GO_KEYWORDS:
            names.append(m.group(1))
    return names


_GO_FUNC = re.compile(r"\bfunc\b\s*(\()?")
_GO_SHORT = re.compile(rf"((?:{IDENT}\s*,\s*)*{IDENT})\s*:=")
_GO_VAR = re.compile(rf"\b(?:var|const)\s+((?:{IDENT}\s*,\s*)*{IDENT})")
_GO_TOP = re.compile(rf"\b(?:func\s+(?:\([^)]*\)\s*)?|type\s+)({IDENT})")


def _go_locals(masked: str) -> list[str]:
    depth = _depths(masked)
    found: list[tuple[int, str]] = []
    keep = set(GO_KEYWORDS)
    for m in _GO_TOP.finditer(masked):
        keep.add(m.group(1))  # function, method and type names
    for m in _GO_VAR.finditer(masked):
        names = re.findall(IDENT, m.group(1))
        if depth[m.start()] == 0:
            keep.update(names)  # package-level var / const
        else:
            found += [(m.start(1), n) for n in names]
    # `var ( a int; b = 2 )` blocks at package level
    for m in re.finditer(r"\b(?:var|const)\s*\(", masked):
        end = _matching_paren(masked, m.end() - 1)
        block = masked[m.end():end if end > 0 else len(masked)]
        names = re.findall(rf"(?m)^\s*({IDENT})", block)
        if depth[m.start()] == 0:
            keep.update(names)
        else:
            found += [(m.end(), n) for n in names]
    for m in _GO_SHORT.finditer(masked):
        found += [(m.start(1), n) for n in re.findall(IDENT, m.group(1))]
    # parameters, receivers and named results of functions and function literals
    for m in _GO_FUNC.finditer(masked):
        i = m.end() - 1 if m.group(1) else m.end()
        groups = 0
        while groups < 3:
            while i < len(masked) and masked[i] in " \t":
                i += 1
            if i < len(masked) and masked[i] == "(":
                end = _matching_paren(masked, i)
                if end < 0:
                    break
                found += [(i, n) for n in _go_param_names(masked[i + 1:end])]
                i, groups = end + 1, groups + 1
                continue
            name = re.match(rf"{IDENT}(\[[^\]]*\])?", masked[i:])
            if name and groups <= 1 and not name.group(0).startswith(("struct", "interface")):
                i += name.end()  # method / function name (and type parameters) between the lists
                continue
            break
    ordered = [n for _, n in sorted(found)]
    return [n for n in dict.fromkeys(ordered) if n not in keep]


def mutate_go(code: str, prefix: str = "ph_v") -> str:
    masked = _mask(code, raw_backtick=True, text_blocks=False)
    mapping = _fresh(_go_locals(masked), prefix)

    def skip(start: int, end: int) -> bool:
        after = masked[end:].lstrip(" \t")
        if after.startswith(":") and not after.startswith(":="):
            before = masked[:start].rstrip()
            line = masked[masked.rfind("\n", 0, start) + 1:start].lstrip()
            # `T{Key: v}` / `, Key: v` is a field name; `case a, b:` and labels are not
            if before[-1:] in ("{", ",") and not line.startswith("case "):
                return True
        return False

    return _rename(code, masked, mapping, skip)


# ------------------------------------------------------------------ Java

_JAVA_DECL = re.compile(rf"([\w>\]]+)(\s+)({IDENT})\s*(?=[=;,):])")
_JAVA_LAMBDA = re.compile(rf"\(\s*((?:{IDENT}\s*,\s*)*{IDENT})\s*\)\s*->|(?<![\w.]){IDENT}(?=\s*->)")
_JAVA_TOP = re.compile(rf"\b(?:class|interface|enum|record|@interface)\s+({IDENT})")
_JAVA_METHOD = re.compile(rf"[\w>\]]\s+({IDENT})\s*\(")


def _java_locals(masked: str) -> list[str]:
    depth = _depths(masked)
    paren = [0] * (len(masked) + 1)
    p = 0
    for i, ch in enumerate(masked):
        paren[i] = p
        if ch == "(":
            p += 1
        elif ch == ")":
            p = max(0, p - 1)
    keep = set(JAVA_KEYWORDS)
    for m in _JAVA_TOP.finditer(masked):
        keep.add(m.group(1))
    for m in _JAVA_METHOD.finditer(masked):
        keep.add(m.group(1))  # method names
    found: list[tuple[int, str]] = []
    for m in _JAVA_DECL.finditer(masked):
        type_word, name = m.group(1), m.group(3)
        if type_word in JAVA_NOT_TYPES or type_word.isdigit():
            continue
        if type_word.endswith(">"):
            # `List<String> x` - but not the comparison in `if (a > b)`: generics have `Name<`
            line_start = masked.rfind("\n", 0, m.start(1)) + 1
            if not re.search(r"\w<[\w<>,.?\[\]\s]*>$", masked[line_start:m.end(1)]):
                continue
        elif not (type_word.endswith("]") or re.fullmatch(IDENT, type_word)):
            continue
        pos = m.start(3)
        # locals live in method bodies (brace depth >= 2) or in parentheses (parameters, catch,
        # for, resources); class fields (depth 1, outside parentheses) stay, as `this.x` uses them
        if depth[pos] >= 2 or paren[pos] > 0:
            found.append((pos, name))
    for m in _JAVA_LAMBDA.finditer(masked):
        names = re.findall(IDENT, m.group(1)) if m.group(1) else [m.group(0)]
        found += [(m.start(), n) for n in names]
    ordered = [n for _, n in sorted(found)]
    return [n for n in dict.fromkeys(ordered) if n not in keep]


def _in_annotation_args(masked: str, start: int) -> bool:
    """Is position `start` inside the parentheses of an annotation like @Param(name = "x")?"""
    depth = 0
    for j in range(start - 1, -1, -1):
        ch = masked[j]
        if ch == ")":
            depth += 1
        elif ch == "(":
            if depth == 0:
                return bool(re.search(rf"@\s*{IDENT}(?:\.{IDENT})*\s*$", masked[:j]))
            depth -= 1
        elif ch in ";{}":
            return False
    return False


def mutate_java(code: str, prefix: str = "ph_v") -> str:
    masked = _mask(code, raw_backtick=False, text_blocks=True)
    mapping = _fresh(_java_locals(masked), prefix)

    def skip(start: int, end: int) -> bool:
        after = masked[end:].lstrip(" \t\r\n")
        if after.startswith("("):
            return True  # a method call with the same name as a local
        if after.startswith("=") and not after.startswith("==") and _in_annotation_args(masked, start):
            return True  # annotation element name
        return False

    return _rename(code, masked, mapping, skip)
