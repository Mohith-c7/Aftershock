"""Thin wrapper around the Semgrep CLI: check rule syntax and run a rule on paths."""

from __future__ import annotations

import json
import os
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
REQUIRED_FIELDS = ("id", "message", "languages")


class SemgrepError(Exception):
    """Semgrep is missing, crashed, or rejected the rule."""


def semgrep_binary() -> str:
    """Path to the semgrep executable (env AFTERSHOCK_SEMGREP, else PATH)."""
    found = os.environ.get("AFTERSHOCK_SEMGREP") or shutil.which("semgrep")
    if not found:
        raise SemgrepError(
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


def rule_ids(rule_yaml: str) -> list[str]:
    """Ids of the rules in a rule file (empty list if it does not parse)."""
    try:
        return [str(r["id"]) for r in _parse_rules(rule_yaml)]
    except ValueError:
        return []


def _env() -> dict[str, str]:
    """Subprocess environment forcing UTF-8 I/O (needed on Windows)."""
    return {**os.environ, "PYTHONUTF8": "1", "PYTHONIOENCODING": "utf-8"}


def _run(args: list[str], timeout: int) -> subprocess.CompletedProcess:
    """Run semgrep with the given args."""
    try:
        return subprocess.run(
            [semgrep_binary(), *args],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            env=_env(),
            timeout=timeout,
        )
    except subprocess.TimeoutExpired as exc:
        raise SemgrepError(f"semgrep timed out after {timeout}s") from exc
    except OSError as exc:
        raise SemgrepError(f"could not start semgrep: {exc}") from exc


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
        if _is_rule_error(err):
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
    rule_yaml: str, targets: list[Path], timeout: int = 300
) -> tuple[list[SemgrepMatch], list[TargetError]]:
    """Run a rule on target files/dirs; return (matches, per-target parse errors).

    Raises SemgrepError if the rule is rejected or semgrep fails. Target errors
    (e.g. "Syntax error", "PartialParsing", whatever their level) are returned
    instead of raised: matches from such files are unreliable.
    """
    if not targets:
        return [], []
    path = _write_temp_rule(rule_yaml)
    try:
        args = ["--config", str(path), *COMMON_ARGS, "--no-git-ignore", *map(str, targets)]
        proc = _run(args, timeout=timeout)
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


def run_semgrep(rule_yaml: str, targets: list[Path], timeout: int = 300) -> list[SemgrepMatch]:
    """Run a rule on target files/dirs and return its matches.

    Raises SemgrepError if the rule is rejected or semgrep fails. Rule ids are
    returned as written in the YAML (semgrep's config-path prefix is stripped).
    Target parse errors are ignored here; use run_semgrep_detailed to see them.
    """
    return run_semgrep_detailed(rule_yaml, targets, timeout)[0]
