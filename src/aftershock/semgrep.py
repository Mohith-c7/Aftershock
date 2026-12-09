"""Thin wrapper around the Semgrep CLI: check rule syntax and run a rule on paths."""

from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
import tempfile
from pathlib import Path
from typing import NamedTuple

import yaml

from .models import SemgrepMatch

MAX_ERROR_CHARS = 600
MAX_SNIPPET_LINES = 10
COMMON_ARGS = ["--json", "--quiet", "--metrics=off", "--disable-version-check"]
# Semgrep gives each rule 5 s per file by default and, when that runs out, silently returns no
# matches for the file plus a "Timeout" warning. On a busy machine that turned a slow file into a
# "parse failure" or a skipped rename check. We give each file more time, and if Semgrep still
# runs out, re-run once without a per-file limit (that run gets the same overall timeout
# again, so a call that hits it can take up to twice as long).
FILE_TIMEOUT = 30
REQUIRED_FIELDS = ("id", "message", "languages")


class SemgrepError(Exception):
    """Semgrep is missing, crashed, or rejected the rule."""


class SemgrepNotInstalled(SemgrepError):
    """The semgrep executable cannot be found or started: an environment problem, never a rule error."""


def semgrep_binary() -> str:
    """Path to the semgrep executable (env AFTERSHOCK_SEMGREP, else PATH)."""
    found = os.environ.get("AFTERSHOCK_SEMGREP") or shutil.which("semgrep")
    if not found:
        raise SemgrepNotInstalled(
            "semgrep not found. Install it (`pipx install semgrep` or `pip install semgrep`) "
            "or set AFTERSHOCK_SEMGREP to the semgrep executable."
        )
    return found


def _short(text: str) -> str:
    """Collapse whitespace-heavy text and cap it for LLM feedback."""
    text = text.strip()
    return text if len(text) <= MAX_ERROR_CHARS else text[: MAX_ERROR_CHARS - 3] + "..."


def _parse_rules(rule_yaml: str) -> list[dict]:
    """Parse YAML and return the `rules` list; raise ValueError with a short reason."""
    try:
        data = yaml.safe_load(rule_yaml)
    except yaml.YAMLError as exc:
        raise ValueError(f"YAML does not parse: {exc}") from exc
    if not isinstance(data, dict) or not isinstance(data.get("rules"), list) or not data["rules"]:
        raise ValueError("YAML must be a mapping with a non-empty `rules` list")
    for i, rule in enumerate(data["rules"]):
        if not isinstance(rule, dict):
            raise ValueError(f"rules[{i}] is not a mapping")
        missing = [f for f in REQUIRED_FIELDS if f not in rule]
        if missing:
            raise ValueError(f"rules[{i}] is missing field(s): {', '.join(missing)}")
    return data["rules"]


ALLOWED_MODES = (None, "search", "taint")
# Keys that make Semgrep load other configs (URLs, local files) or run unvetted features.
FORBIDDEN_KEYS = ("join", "extract")
LANGUAGE_ALIASES = {"py": "python", "python": "python", "js": "javascript", "javascript": "javascript",
                    "ts": "typescript", "typescript": "typescript", "go": "go", "golang": "go",
                    "java": "java"}
JS_FAMILY = {"javascript", "typescript"}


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


def check_rule_policy(rule: dict, language: str = "") -> None:
    """Reject rules Aftershock must never run, even if Semgrep accepts them.

    LLM-written rules are untrusted: `mode: join` / `extract` make Semgrep fetch other configs
    (any URL or local path) on every run, and `generic`/`regex` rules would read non-source files
    such as `.env`. Raises ValueError with a reason the LLM can act on.
    """
    mode = rule.get("mode")
    if mode not in ALLOWED_MODES:
        raise ValueError(f"`mode: {mode}` is not allowed; use a normal pattern rule or `mode: taint`")
    bad = _forbidden_key(rule)
    if bad:
        raise ValueError(f"the `{bad}` key is not allowed in Aftershock rules")
    langs = rule.get("languages")
    langs = [langs] if isinstance(langs, str) else langs
    if not isinstance(langs, list) or not langs:
        raise ValueError("`languages` must be a non-empty list")
    canon = [LANGUAGE_ALIASES.get(str(lang).lower()) for lang in langs]
    if None in canon:
        raise ValueError(f"`languages` {langs} not supported; use python, javascript, typescript, go or java")
    if language:
        allowed = JS_FAMILY if language in JS_FAMILY else {language}
        if language not in canon or not set(canon) <= allowed:
            raise ValueError(f"`languages` must be [{language}] for this advisory, got {langs}")


def rule_ids(rule_yaml: str) -> list[str]:
    """Ids of the rules in a rule file (empty list if it does not parse)."""
    try:
        return [str(r["id"]) for r in _parse_rules(rule_yaml)]
    except ValueError:
        return []


_SECRET_ENV = re.compile(r"(KEY|TOKEN|SECRET|PASSWORD|PASSWD|CREDENTIAL|AUTH|WEBHOOK)", re.IGNORECASE)


def _env() -> dict[str, str]:
    """Subprocess environment: no API keys / tokens (Semgrep needs none of them), UTF-8 I/O."""
    env = {k: v for k, v in os.environ.items() if not _SECRET_ENV.search(k)}
    return {**env, "PYTHONUTF8": "1", "PYTHONIOENCODING": "utf-8", "SEMGREP_SEND_METRICS": "off"}


def _run(args: list[str], timeout: int, cwd: Path | None = None) -> subprocess.CompletedProcess:
    """Run semgrep with the given args. Each run gets its own log and settings file: by default
    every Semgrep process writes to the same files in the user's home, which parallel runs
    (watcher + scans + tests) should never share."""
    with tempfile.TemporaryDirectory(prefix="aftershock-sg-") as state:
        env = {**_env(), "SEMGREP_LOG_FILE": os.path.join(state, "semgrep.log"),
               "SEMGREP_SETTINGS_FILE": os.path.join(state, "settings.yml")}
        try:
            return subprocess.run(
                [semgrep_binary(), *args],
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                env=env,
                timeout=timeout,
                cwd=str(cwd) if cwd else None,
            )
        except subprocess.TimeoutExpired as exc:
            raise SemgrepError(f"semgrep timed out after {timeout}s") from exc
        except OSError as exc:
            raise SemgrepNotInstalled(f"could not start semgrep: {exc}") from exc


def _load_json(stdout: str) -> dict | None:
    """Parse semgrep's JSON output, or None if there is none."""
    try:
        data = json.loads(stdout)
    except (json.JSONDecodeError, TypeError):
        return None
    return data if isinstance(data, dict) else None


def _error_text(errors: list[dict]) -> str:
    """Human-readable summary of semgrep `errors[]` entries (schema errors first)."""
    parts = []
    for err in sorted(errors, key=lambda e: "Schema" not in str(e.get("type"))):
        msg = err.get("long_msg") or err.get("message") or err.get("short_msg") or str(err.get("type"))
        if msg and msg not in parts:
            parts.append(" ".join(str(msg).split()))
        if len(parts) >= 2:
            break
    return "; ".join(parts)


def _write_temp_rule(rule_yaml: str) -> Path:
    """Write the rule to a temp .yaml file and return its path (caller deletes)."""
    fd, name = tempfile.mkstemp(suffix=".yaml", prefix="aftershock-rule-")
    with os.fdopen(fd, "w", encoding="utf-8") as fh:
        fh.write(rule_yaml)
    return Path(name)


def check_rule(rule_yaml: str) -> str | None:
    """Return None if the rule is valid Semgrep, else a short error message."""
    try:
        _parse_rules(rule_yaml)
    except ValueError as exc:
        return _short(str(exc))
    path = _write_temp_rule(rule_yaml)
    try:
        proc = _run(["--validate", "--config", str(path), *COMMON_ARGS], timeout=120)
    finally:
        path.unlink(missing_ok=True)
    data = _load_json(proc.stdout)
    errors = (data or {}).get("errors") or []
    if errors:
        return _short(_error_text(errors))
    if proc.returncode != 0:
        return _short(proc.stderr or proc.stdout or f"semgrep --validate exited {proc.returncode}")
    return None


def _snippet(path: str, start: int, end: int) -> str:
    """Lines start..end (1-based, inclusive, capped) of a file, or '' if unreadable."""
    try:
        lines = Path(path).read_text(encoding="utf-8", errors="replace").splitlines()
    except OSError:
        return ""
    end = min(end, start + MAX_SNIPPET_LINES - 1)
    return "\n".join(lines[start - 1 : end])


def _clean_rule_id(check_id: str, known: list[str]) -> str:
    """Strip the config-path prefix semgrep adds to check_id (e.g. 'C.Users.Temp.my-rule')."""
    for rid in sorted(known, key=len, reverse=True):
        if check_id == rid or check_id.endswith("." + rid):
            return rid
    return check_id


def _to_match(result: dict, known: list[str]) -> SemgrepMatch:
    """Convert one semgrep JSON result into a SemgrepMatch."""
    start = int(result["start"]["line"])
    end = int(result["end"]["line"])
    return SemgrepMatch(
        path=result["path"],
        start_line=start,
        end_line=end,
        rule_id=_clean_rule_id(result.get("check_id", ""), known),
        message=result.get("extra", {}).get("message", ""),
        snippet=_snippet(result["path"], start, end),
    )


class TargetError(NamedTuple):
    """A target file Semgrep could not (fully) parse or analyze."""

    path: str
    message: str

    def __str__(self) -> str:
        return f"{self.path}: {self.message}"


def _is_timeout(err: dict) -> bool:
    return "timeout" in str(err.get("type")).lower()


def _timed_out(data: dict | None) -> bool:
    return any(isinstance(e, dict) and _is_timeout(e) for e in (data or {}).get("errors") or [])


def _crashed(proc: subprocess.CompletedProcess) -> bool:
    """Semgrep died without a usable answer and without blaming the rule (a rule error fails the
    same way every time, so it is never retried)."""
    data = _load_json(proc.stdout)
    if data is None:
        return True
    errors = [e for e in data.get("errors") or [] if isinstance(e, dict) and e.get("level", "error") == "error"]
    return proc.returncode >= 2 and not any(_is_rule_error(e) for e in errors)


def _is_rule_error(err: dict) -> bool:
    return any(k in str(err.get("type")).lower() for k in ("rule", "pattern"))


def _error_path(err: dict) -> str | None:
    """Target path an error refers to (top-level `path` or first span's `file`)."""
    if err.get("path"):
        return str(err["path"])
    for span in err.get("spans") or []:
        if isinstance(span, dict) and span.get("file"):
            return str(span["file"])
    return None


def _target_errors(errors: list[dict], rule_path: Path) -> list[TargetError]:
    """Per-target errors (syntax / partial parsing / lexical ...), any level."""
    out: list[TargetError] = []
    for err in errors:
        if _is_rule_error(err) or _is_timeout(err):  # a slow file is not an unparseable file
            continue
        path = _error_path(err)
        if not path:
            continue
        try:
            if Path(path).resolve() == rule_path.resolve():
                continue
        except OSError:
            pass
        msg = err.get("message") or err.get("long_msg") or err.get("short_msg") or str(err.get("type"))
        out.append(TargetError(path, _short(" ".join(str(msg).split()))))
    return out


def run_semgrep_detailed(
    rule_yaml: str, targets: list[Path], timeout: int = 300, exclude: list[str] | None = None,
    baseline: str | None = None, cwd: Path | None = None,
) -> tuple[list[SemgrepMatch], list[TargetError]]:
    """Run a rule on target files/dirs; return (matches, per-target parse errors).

    Raises SemgrepError if the rule is rejected or semgrep fails. Target errors
    (e.g. "Syntax error", "PartialParsing", whatever their level) are returned
    instead of raised: matches from such files are unreliable. With `baseline` (a commit SHA) only
    findings that are not already present at that commit are returned; `cwd` must then be inside
    the git checkout.
    """
    if not targets:
        return [], []
    path = _write_temp_rule(rule_yaml)
    try:
        excl = [a for p in exclude or [] for a in ("--exclude", p)]
        base = ["--baseline-commit", baseline] if baseline else []

        def run(file_timeout: int) -> subprocess.CompletedProcess:
            args = ["--config", str(path), *COMMON_ARGS, "--no-git-ignore", "--timeout", str(file_timeout),
                    *base, *excl, "--", *map(str, targets)]
            return _run(args, timeout=timeout, cwd=cwd)

        proc = run(FILE_TIMEOUT)
        if _crashed(proc):
            proc = run(FILE_TIMEOUT)  # a crash with no rule error is not deterministic: try once more
        if _timed_out(_load_json(proc.stdout)):
            proc = run(0)  # 0 = no per-file limit; a slow file is not a broken file
    finally:
        path.unlink(missing_ok=True)
    data = _load_json(proc.stdout)
    if data is None:
        raise SemgrepError(_short(proc.stderr or f"semgrep exited {proc.returncode} without JSON"))
    all_errors = [e for e in data.get("errors") or [] if isinstance(e, dict)]
    errors = [e for e in all_errors if e.get("level", "error") == "error"]
    rule_errors = [e for e in errors if _is_rule_error(e)]
    if rule_errors or proc.returncode >= 2:
        raise SemgrepError(_short(_error_text(errors) or proc.stderr or f"semgrep exited {proc.returncode}"))
    known = rule_ids(rule_yaml)
    matches = [_to_match(r, known) for r in data.get("results") or []]
    return matches, _target_errors(all_errors, path)


def run_semgrep(rule_yaml: str, targets: list[Path], timeout: int = 300,
                exclude: list[str] | None = None, baseline: str | None = None,
                cwd: Path | None = None) -> list[SemgrepMatch]:
    """Run a rule on target files/dirs and return its matches.

    Raises SemgrepError if the rule is rejected or semgrep fails. Rule ids are
    returned as written in the YAML (semgrep's config-path prefix is stripped).
    Target parse errors are ignored here; use run_semgrep_detailed to see them.
    """
    return run_semgrep_detailed(rule_yaml, targets, timeout, exclude, baseline, cwd)[0]
