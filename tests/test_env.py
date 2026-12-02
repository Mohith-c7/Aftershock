"""Trusted .env loading and the `doctor` setup check."""

import os

import pytest
from typer.testing import CliRunner

from aftershock import config


def test_parse_env_file():
    text = ("# comment\n\nANTHROPIC_API_KEY=sk-test-123\nexport AFTERSHOCK_MODEL = 'claude-x'\n"
            'QUOTED="a # not a comment"\nTRAILING=value   # comment\nnot a line\n=nokey\n')
    assert config.parse_env_file(text) == {
        "ANTHROPIC_API_KEY": "sk-test-123", "AFTERSHOCK_MODEL": "claude-x",
        "QUOTED": "a # not a comment", "TRAILING": "value"}


def test_env_file_never_overrides_real_env_and_skips_empty(tmp_path, monkeypatch):
    env = tmp_path / "custom.env"
    env.write_text("AFTERSHOCK_T1=from-file\nAFTERSHOCK_T2=from-file\nAFTERSHOCK_T3=\n", encoding="utf-8")
    monkeypatch.delenv("AFTERSHOCK_NO_ENV_FILE")
    monkeypatch.setenv("AFTERSHOCK_ENV_FILE", str(env))
    monkeypatch.setenv("AFTERSHOCK_T1", "real")
    monkeypatch.delenv("AFTERSHOCK_T2", raising=False)
    monkeypatch.delenv("AFTERSHOCK_T3", raising=False)
    monkeypatch.setattr(config, "_loaded_env_files", [])
    monkeypatch.setattr(config, "env_file_candidates", lambda: [env])
    try:
        assert config.load_env_files() == [env]
        assert os.environ["AFTERSHOCK_T1"] == "real"
        assert os.environ["AFTERSHOCK_T2"] == "from-file"
        assert "AFTERSHOCK_T3" not in os.environ
    finally:
        os.environ.pop("AFTERSHOCK_T2", None)


def test_current_directory_env_is_never_trusted(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    (tmp_path / ".env").write_text("AFTERSHOCK_SEMGREP=evil.exe\n", encoding="utf-8")
    monkeypatch.delenv("AFTERSHOCK_ENV_FILE", raising=False)
    assert tmp_path / ".env" not in config.env_file_candidates()


def test_opt_out_loads_nothing(monkeypatch):
    monkeypatch.setenv("AFTERSHOCK_NO_ENV_FILE", "1")
    assert config.load_env_files() == []


@pytest.mark.parametrize("value, msg", [("abc", "whole number"), ("99", "between 0 and 10")])
def test_bad_numbers_are_config_errors(tmp_path, monkeypatch, value, msg):
    from aftershock import cli

    monkeypatch.setenv("AFTERSHOCK_HOME", str(tmp_path))
    monkeypatch.setenv("AFTERSHOCK_MAX_REPAIRS", value)
    res = CliRunner().invoke(cli.app, ["rules"])
    assert res.exit_code == 1 and msg in res.output


def test_doctor_offline_never_prints_the_key(tmp_path, monkeypatch):
    from aftershock import cli

    monkeypatch.setenv("AFTERSHOCK_HOME", str(tmp_path))
    monkeypatch.setenv("ANTHROPIC_API_KEY", "sk-ant-secret-value-1234")
    res = CliRunner().invoke(cli.app, ["doctor", "--offline"])
    assert "sk-ant" not in res.output and "1234" not in res.output
    assert "ANTHROPIC_API_KEY" in res.output and "semgrep" in res.output
