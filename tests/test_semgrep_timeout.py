"""B-07 / B-08: a Semgrep per-file timeout must not look like a parse failure or a missed match."""

import json
import subprocess
from pathlib import Path

from aftershock import semgrep

RULE = "rules:\n- id: t\n  message: m\n  severity: ERROR\n  languages: [python]\n  pattern: eval(...)\n"


def _proc(results, errors):
    return subprocess.CompletedProcess([], 0, stdout=json.dumps({"results": results, "errors": errors}), stderr="")


def test_timeout_is_retried_without_a_per_file_limit(tmp_path, monkeypatch):
    target = tmp_path / "a.py"
    target.write_text("eval(x)\n", encoding="utf-8")
    hit = {"check_id": "t", "path": str(target), "start": {"line": 1}, "end": {"line": 1}, "extra": {"message": "m"}}
    slow = {"type": "Timeout", "level": "warn", "path": str(target), "message": "Timeout when running t"}
    calls = []

    def fake_run(args, timeout, cwd=None):
        calls.append(args[args.index("--timeout") + 1])
        return _proc([], [slow]) if len(calls) == 1 else _proc([hit], [])

    monkeypatch.setattr(semgrep, "_run", fake_run)
    matches, errors = semgrep.run_semgrep_detailed(RULE, [target])
    assert calls == [str(semgrep.FILE_TIMEOUT), "0"]  # retried once with no per-file limit
    assert [m.start_line for m in matches] == [1] and errors == []


def test_timeout_is_never_reported_as_a_target_error(tmp_path):
    rule_path = tmp_path / "rule.yaml"
    errs = [{"type": "Timeout", "level": "warn", "path": str(tmp_path / "a.py"), "message": "Timeout"},
            {"type": "Syntax error", "level": "warn", "path": str(tmp_path / "b.py"), "message": "bad"}]
    out = semgrep._target_errors(errs, rule_path)
    assert [Path(e.path).name for e in out] == ["b.py"]


def test_no_retry_without_a_timeout(tmp_path, monkeypatch):
    target = tmp_path / "a.py"
    target.write_text("x = 1\n", encoding="utf-8")
    calls = []
    monkeypatch.setattr(semgrep, "_run", lambda args, timeout, cwd=None: (calls.append(1), _proc([], []))[1])
    semgrep.run_semgrep_detailed(RULE, [target])
    assert len(calls) == 1


def test_a_crash_is_retried_once_but_a_rule_error_is_not(tmp_path, monkeypatch):
    import pytest

    target = tmp_path / "a.py"
    target.write_text("eval(x)\n", encoding="utf-8")
    calls = []

    def crash_then_ok(args, timeout, cwd=None):
        calls.append(1)
        if len(calls) == 1:
            return subprocess.CompletedProcess([], 2, stdout="", stderr="Fatal error: worker died")
        return _proc([], [])

    monkeypatch.setattr(semgrep, "_run", crash_then_ok)
    assert semgrep.run_semgrep_detailed(RULE, [target]) == ([], [])
    assert len(calls) == 2

    calls.clear()
    rule_error = {"type": "Rule parse error", "level": "error", "message": "invalid pattern"}

    def bad_rule(args, timeout, cwd=None):
        calls.append(1)
        return subprocess.CompletedProcess([], 7, stdout=json.dumps({"results": [], "errors": [rule_error]}), stderr="")

    monkeypatch.setattr(semgrep, "_run", bad_rule)
    with pytest.raises(semgrep.SemgrepError, match="invalid pattern"):
        semgrep.run_semgrep_detailed(RULE, [target])
    assert len(calls) == 1  # rule errors are deterministic: no retry


def test_each_run_gets_its_own_semgrep_state(monkeypatch):
    seen = []
    monkeypatch.setattr(semgrep, "semgrep_binary", lambda: "semgrep")

    def fake(cmd, **kw):
        seen.append((kw["env"]["SEMGREP_LOG_FILE"], kw["env"]["SEMGREP_SETTINGS_FILE"]))
        return subprocess.CompletedProcess(cmd, 0, stdout="{}", stderr="")

    monkeypatch.setattr(semgrep.subprocess, "run", fake)
    semgrep._run(["--version"], 10)
    semgrep._run(["--version"], 10)
    assert len(set(seen)) == 2 and all("aftershock-sg-" in log for log, _ in seen)
