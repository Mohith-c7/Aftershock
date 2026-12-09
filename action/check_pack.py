"""Refuse a Semgrep rule pack that Aftershock must never run (used by the GitHub Action).

The Action downloads the rule feed (or a pack URL you give it) and runs it in your CI. Whoever can
change that file decides what runs, so every rule must pass the same policy the CLI enforces
(aftershock.semgrep.check_rule_policy): no `join` / `extract` modes or keys (they make Semgrep
load other configs from any URL or path), no `r2c-internal-*` features, and only source-code
languages, never `generic` / `regex` rules that could read files such as `.env`.

Standalone on purpose: the Action installs only Semgrep and PyYAML, not Aftershock.
Usage: python -I check_pack.py PACK.yml   (exit 0 ok, 1 refused)
"""

from __future__ import annotations

import sys

import yaml

ALLOWED_MODES = (None, "search", "taint")
FORBIDDEN_KEYS = ("join", "extract")
LANGUAGES = {"py", "python", "js", "javascript", "ts", "typescript", "go", "golang", "java"}


def _forbidden_key(node: object) -> str | None:
    if isinstance(node, dict):
        for key, value in node.items():
            k = str(key)
            if k in FORBIDDEN_KEYS or k.startswith("r2c-internal"):
                return k
            found = _forbidden_key(value)
            if found:
                return found
    elif isinstance(node, list):
        for item in node:
            found = _forbidden_key(item)
            if found:
                return found
    return None


def problems(text: str) -> list[str]:
    try:
        data = yaml.safe_load(text)
    except yaml.YAMLError as e:
        return [f"not valid YAML: {e}"]
    rules = data.get("rules") if isinstance(data, dict) else None
    if not isinstance(rules, list) or not rules:
        return ["no `rules:` list"]
    if set(data) - {"rules"}:
        return [f"unexpected top-level keys: {sorted(set(data) - {'rules'})}"]
    out = []
    for i, rule in enumerate(rules):
        if not isinstance(rule, dict):
            out.append(f"rule #{i + 1} is not a mapping")
            continue
        rid = rule.get("id", f"#{i + 1}")
        if rule.get("mode") not in ALLOWED_MODES:
            out.append(f"{rid}: mode {rule.get('mode')!r} is not allowed")
        bad = _forbidden_key(rule)
        if bad:
            out.append(f"{rid}: the {bad!r} key is not allowed")
        langs = rule.get("languages")
        langs = [langs] if isinstance(langs, str) else langs
        if not isinstance(langs, list) or not langs or any(str(lang).lower() not in LANGUAGES for lang in langs):
            out.append(f"{rid}: languages {langs!r} are not allowed (python, javascript, typescript, go, java)")
    return out


def main(argv: list[str]) -> int:
    if len(argv) != 2:
        print("usage: check_pack.py PACK.yml", file=sys.stderr)
        return 2
    with open(argv[1], encoding="utf-8") as f:
        found = problems(f.read())
    for p in found[:20]:
        print(f"refused: {p}", file=sys.stderr)
    return 1 if found else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
