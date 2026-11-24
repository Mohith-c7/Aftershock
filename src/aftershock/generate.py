"""The core loop: fix commit -> draft Semgrep rule -> validate -> repair with feedback.

The LLM never decides whether a rule is good. Semgrep does: the rule must match the
vulnerable (pre-fix) code, must not match the fixed code, and must survive identifier
renaming. Failures are explained back to the LLM, which repairs the rule.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field

import yaml

from .llm import LLM
from .models import Advisory, CommitDiff, FileChange, Rule, ValidationResult
from .semgrep import SemgrepError, check_rule_policy, run_semgrep, semgrep_binary
from .validate import validate_rule

MAX_FILES = 6  # source files per commit sent to the LLM
MAX_FILE_CHARS = 15_000  # per-file cap for full "before" content
MAX_DIFF_CHARS = 12_000  # per-file cap for the diff

_TEST_PATH = re.compile(r"(^|/)(tests?|__tests__|spec|testing)/|(^|/)test_[^/]*$|_test\.py$|\.(test|spec)\.[jt]sx?$",
                        re.IGNORECASE)

SYSTEM_PROMPT = """You are an expert application-security engineer who writes Semgrep rules.

You get a security advisory and the commit that fixed it. Your job: understand the vulnerable
pattern the fix removed, then write ONE Semgrep rule that finds that pattern - in this file AND
in other code that makes the same mistake (variants).

How the rule is judged (automatically, by running Semgrep):
1. It MUST match the vulnerable pre-fix code.
2. It MUST NOT match the fixed post-fix code.
3. It MUST still match after local variable and parameter names are renamed (e.g. `filename`
   becomes `ph_v1`). So never hard-code local identifiers; use metavariables ($X, $PATH, ...).

How to write a rule that generalises:
- Prefer `mode: taint`: pattern-sources (where untrusted data enters), pattern-sinks (the
  dangerous call), pattern-sanitizers (the check/escaping the fix added). In library code the
  source is often a parameter of the vulnerable function; you can express that with a source
  pattern such as `def $F(..., $ARG, ...): ...` plus `focus-metavariable: $ARG`, or with the
  public entry points of the library.
- Anchor on stable things: library/framework APIs, dangerous functions, attribute names of the
  library's own API - not on local names or exact statement order.
- If the bug is not a data flow (e.g. a missing check, a wrong flag, a weak regex), use normal
  pattern rules (patterns / pattern-either / pattern-not / pattern-inside / metavariable-regex).
- Make the rule as general as the bug class allows, but it must stay quiet on the fixed code.
- Use only valid, documented Semgrep OSS syntax. One rule in the `rules:` list. Severity ERROR or
  WARNING. `languages` must be exactly the language you are given. Do not use `mode: join`,
  `extract`, or `generic`/`regex` languages - they are rejected. Message: one sentence that
  explains the risk to a developer.

Return JSON only, matching the provided schema. `rule_yaml` is the full YAML document starting
with `rules:`."""

RULE_SCHEMA = {
    "type": "object",
    "properties": {
        "vulnerability": {
            "type": "object",
            "properties": {
                "bug_class": {"type": "string"},
                "source": {"type": "string"},
                "sink": {"type": "string"},
                "fix": {"type": "string"},
            },
            "required": ["bug_class", "source", "sink", "fix"],
            "additionalProperties": False,
        },
        "rule_yaml": {"type": "string"},
    },
    "required": ["vulnerability", "rule_yaml"],
    "additionalProperties": False,
}


@dataclass
class GenerationResult:
    rule: Rule
    attempts: list[ValidationResult] = field(default_factory=list)


def select_files(diff: CommitDiff, max_files: int = MAX_FILES) -> list[FileChange]:
    """Source files (not tests) changed by the fix, largest change first."""
    files = diff.code_files
    non_tests = [f for f in files if not _TEST_PATH.search(f.path.replace("\\", "/"))]
    chosen = non_tests or files
    chosen = [f for f in chosen if f.before != f.after]
    chosen.sort(key=lambda f: len(f.diff), reverse=True)
    return chosen[:max_files]


def _clip(text: str, limit: int) -> str:
    return text if len(text) <= limit else text[:limit] + f"\n... [truncated {len(text) - limit} chars]"


def build_prompt(adv: Advisory, diff: CommitDiff, files: list[FileChange], language: str) -> str:
    parts = [
        f"# Advisory {adv.id}" + (f" (aliases: {', '.join(adv.aliases)})" if adv.aliases else ""),
        f"Package: {adv.package} ({adv.ecosystem})   CWE: {', '.join(adv.cwe_ids) or 'unknown'}",
        f"Summary: {adv.summary}",
        "Details:\n" + _clip(adv.details or "(none)", 4000),
        f"\n# Fix commit {diff.commit.url}\nMessage:\n{_clip(diff.message, 2000)}",
        f"\nWrite the rule for language: {language}",
    ]
    for f in files:
        parts.append(f"\n## File {f.path}\n### Diff of the fix\n```diff\n{_clip(f.diff, MAX_DIFF_CHARS)}\n```")
        parts.append(f"### Vulnerable version (before the fix)\n```{f.language}\n{_clip(f.before or '', MAX_FILE_CHARS)}\n```")
    return "\n".join(parts)


def _match_details(rule_yaml: str, files: list[FileChange], side: str) -> str:
    """Where a rule matched on one side, to give the LLM concrete repair hints."""
    import tempfile
    from pathlib import Path

    with tempfile.TemporaryDirectory() as tmp:
        paths = []
        for i, f in enumerate(files):
            content = f.before if side == "before" else f.after
            if content is None:
                continue
            p = Path(tmp) / f"f{i}{Path(f.path).suffix}"
            p.write_text(content, encoding="utf-8")
            paths.append((p, f.path))
        try:
            matches = run_semgrep(rule_yaml, [p for p, _ in paths])
        except SemgrepError:
            return ""
        names = {str(p): orig for p, orig in paths}
        lines = []
        for m in matches[:5]:
            orig = next((v for k, v in names.items() if m.path.endswith(Path(k).name)), m.path)
            lines.append(f"- {orig}:{m.start_line}: {m.snippet.strip()[:300]}")
        return "\n".join(lines)


def repair_feedback(result: ValidationResult, rule_yaml: str, files: list[FileChange]) -> str:
    msg = [f"Semgrep validation FAILED: {result.explain()}.",
           f"(matches: pre-fix={result.matches_before}, post-fix={result.matches_after}, "
           f"renamed-identifiers={result.matches_mutant})"]
    if result.syntax_ok and result.matches_after > 0:
        details = _match_details(rule_yaml, files, "after")
        if details:
            msg.append("Matches in the FIXED code (these must disappear - model the fix as a sanitizer "
                       "or pattern-not):\n" + details)
    msg.append("Return a corrected rule (same JSON schema).")
    return "\n".join(msg)


def _normalise_rule(rule_yaml: str, advisory_id: str, language: str) -> tuple[str, str]:
    """Strip markdown fences and return (yaml, rule_id). Raises ValueError on garbage."""
    text = rule_yaml.strip()
    text = re.sub(r"^```(?:ya?ml)?\s*|\s*```$", "", text)
    doc = yaml.safe_load(text)
    if not isinstance(doc, dict) or not isinstance(doc.get("rules"), list) or not doc["rules"]:
        raise ValueError("rule_yaml must be a YAML mapping with a non-empty `rules:` list")
    rule = doc["rules"][0]
    if not isinstance(rule, dict):
        raise ValueError("each entry of `rules:` must be a mapping with id, message, languages, ...")
    check_rule_policy(rule, language)
    doc["rules"] = [rule]
    rule_id = str(rule.get("id") or advisory_id.lower())
    if language and not rule_id.endswith(f"-{language}"):
        rule_id = f"{rule_id}-{language}"  # python and javascript rules of one advisory stay distinct
    rule["id"] = re.sub(r"[^A-Za-z0-9_.-]", "-", rule_id)
    return yaml.safe_dump(doc, sort_keys=False), rule["id"]


def generate_rule(llm: LLM, adv: Advisory, diff: CommitDiff, files: list[FileChange], language: str,
                  max_repairs: int = 3) -> GenerationResult:
    """Draft a rule for `files` (all in `language`) and repair it until it validates.

    Raises LLMError / SemgrepError for environment problems (API down, Semgrep missing) instead of
    recording a "rejected" rule, so callers can retry the advisory later.
    """
    semgrep_binary()  # fail fast if Semgrep is missing - never feed that to the LLM as a rule error
    messages: list[dict] = [{"role": "user", "content": build_prompt(adv, diff, files, language)}]
    attempts: list[ValidationResult] = []
    best: Rule | None = None

    for round_no in range(1, max_repairs + 2):
        data, raw = llm.chat_json(SYSTEM_PROMPT, messages, RULE_SCHEMA)
        messages.append({"role": "assistant", "content": raw})
        vuln = data.get("vulnerability", {})
        explanation = (f"{vuln.get('bug_class', '')}: source={vuln.get('source', '')}; "
                       f"sink={vuln.get('sink', '')}; fix={vuln.get('fix', '')}")
        rule_yaml, rule_id = data.get("rule_yaml", ""), f"{adv.id.lower()}-{language}"
        try:
            rule_yaml, rule_id = _normalise_rule(rule_yaml, adv.id, language)
            result = validate_rule(rule_yaml, files)
        except (ValueError, TypeError, AttributeError, yaml.YAMLError) as e:
            result = ValidationResult(syntax_ok=False, error=str(e)[:500])
        except SemgrepError as e:
            if "not found" in str(e).lower():
                raise
            result = ValidationResult(syntax_ok=False, error=str(e)[:500])
        attempts.append(result)

        rule = Rule(advisory_id=adv.id, rule_id=rule_id, language=language, yaml=rule_yaml,
                    status="validated" if result.passed else "draft", rounds=round_no,
                    explanation=explanation, validation=result)
        if result.passed:
            return GenerationResult(rule, attempts)
        if best is None or _score(result) > _score(best.validation):
            best = rule
        messages.append({"role": "user", "content": repair_feedback(result, rule_yaml, files)})

    if best is None:
        best = Rule(advisory_id=adv.id, rule_id=f"{adv.id.lower()}-{language}", language=language,
                    yaml="", status="rejected", rounds=len(attempts),
                    validation=attempts[-1] if attempts else None)
    best.status = "rejected"
    return GenerationResult(best, attempts)


def _score(v: ValidationResult | None) -> tuple:
    """Rank failed attempts so we keep the most useful draft."""
    if v is None or not v.syntax_ok:
        return (0,)
    return (1, v.matches_before > 0, v.matches_after == 0, v.matches_mutant > 0)


def group_by_language(files: list[FileChange]) -> dict[str, list[FileChange]]:
    """One rule per language, since a Semgrep rule's patterns are language-specific."""
    groups: dict[str, list[FileChange]] = {}
    for f in files:
        groups.setdefault(f.language, []).append(f)
    return groups
