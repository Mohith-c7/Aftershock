"""Runtime configuration, read from environment variables with sensible defaults.

Variables can also live in a `.env` file (see `.env.example`). Only trusted locations are read,
never the current directory - a repo you are scanning must not be able to set AFTERSHOCK_SEMGREP:

1. the file named by AFTERSHOCK_ENV_FILE
2. `.env` in the Aftershock source checkout (editable installs)
3. `~/.aftershock/.env`

Variables already set in the real environment always win over any file.
"""

from __future__ import annotations

import os
import re
from dataclasses import dataclass
from pathlib import Path

# File extensions Aftershock analyses, mapped to Semgrep language names.
LANGUAGE_BY_EXT = {
    ".py": "python",
    ".js": "javascript",
    ".mjs": "javascript",
    ".cjs": "javascript",
    ".jsx": "javascript",
    ".ts": "typescript",
    ".tsx": "typescript",
    ".go": "go",
    ".java": "java",
}

# OSV ecosystem names the watcher can follow (Go modules, Maven = Java).
SUPPORTED_ECOSYSTEMS = ("PyPI", "npm", "Go", "Maven")


@dataclass(frozen=True)
class Settings:
    data_dir: Path
    model: str
    max_repair_rounds: int
    github_token: str | None
    breadth_check: bool = True  # run validated rules over the whole repo at the fix commit
    max_daily_cost: float = 5.0  # USD the watcher may spend on Claude per UTC day (0 = no limit)
    max_daily_tokens: int = 2_000_000  # used when the model's price is unknown (0 = no limit)
    notify_webhook: str | None = None  # Slack-compatible incoming webhook for watcher results
    user_agent: str = "aftershock/0.1 (+https://github.com/Mohith-c7/Aftershock)"

    @property
    def db_path(self) -> Path:
        return self.data_dir / "aftershock.db"

    @property
    def cache_dir(self) -> Path:
        return self.data_dir / "cache"

    @property
    def rules_dir(self) -> Path:
        return self.data_dir / "rules"


_ENV_LINE = re.compile(r"^\s*(?:export\s+)?([A-Za-z_][A-Za-z0-9_]*)\s*=\s*(.*?)\s*$")
_loaded_env_files: list[Path] = []


def parse_env_file(text: str) -> dict[str, str]:
    """KEY=VALUE lines; `#` comments, blank lines, `export ` and matching quotes are handled."""
    out: dict[str, str] = {}
    for line in text.splitlines():
        if not line.strip() or line.lstrip().startswith("#"):
            continue
        m = _ENV_LINE.match(line)
        if not m:
            continue
        key, value = m.group(1), m.group(2)
        if len(value) >= 2 and value[0] == value[-1] and value[0] in "'\"":
            value = value[1:-1]
        else:
            value = re.sub(r"\s+#.*$", "", value)  # trailing comment on an unquoted value
        out[key] = value
    return out


def env_file_candidates() -> list[Path]:
    """Trusted .env locations, highest priority first."""
    paths = []
    if os.environ.get("AFTERSHOCK_ENV_FILE"):
        paths.append(Path(os.environ["AFTERSHOCK_ENV_FILE"]).expanduser())
    checkout = Path(__file__).resolve().parents[2]
    if (checkout / "pyproject.toml").is_file() and (checkout / "src" / "aftershock").is_dir():
        paths.append(checkout / ".env")
    paths.append(Path.home() / ".aftershock" / ".env")
    return paths


def load_env_files() -> list[Path]:
    """Load trusted .env files into os.environ without overriding real variables.
    Returns the files that were read (each is read once per process).
    AFTERSHOCK_NO_ENV_FILE=1 turns this off (the test suite uses it)."""
    if os.environ.get("AFTERSHOCK_NO_ENV_FILE") == "1":
        return []
    for path in env_file_candidates():
        if path in _loaded_env_files or not path.is_file():
            continue
        for key, value in parse_env_file(path.read_text(encoding="utf-8-sig")).items():
            if value and key not in os.environ:
                os.environ[key] = value
        _loaded_env_files.append(path)
    return list(_loaded_env_files)


def get_settings() -> Settings:
    # Per-user default: one database no matter where you run from, and the cache (which holds
    # vulnerable pre-fix files) never lands inside a project you are about to scan.
    data_dir = Path(os.environ.get("AFTERSHOCK_HOME") or Path.home() / ".aftershock").expanduser()
    s = Settings(
        data_dir=data_dir,
        model=os.environ.get("AFTERSHOCK_MODEL", "claude-opus-5-5"),
        max_repair_rounds=_int_env("AFTERSHOCK_MAX_REPAIRS", 3, 0, 10),
        github_token=os.environ.get("GITHUB_TOKEN") or None,
        breadth_check=os.environ.get("AFTERSHOCK_BREADTH_CHECK", "1").strip().lower() not in ("0", "false", "no"),
        max_daily_cost=_float_env("AFTERSHOCK_MAX_DAILY_COST", 5.0),
        max_daily_tokens=_int_env("AFTERSHOCK_MAX_DAILY_TOKENS", 2_000_000, 0, 10**10),
        notify_webhook=_webhook_env("AFTERSHOCK_NOTIFY_WEBHOOK"),
    )
    for d in (s.data_dir, s.cache_dir, s.rules_dir):
        d.mkdir(parents=True, exist_ok=True)
    return s


def _int_env(name: str, default: int, low: int, high: int) -> int:
    raw = os.environ.get(name, "").strip()
    if not raw:
        return default
    try:
        value = int(raw)
    except ValueError:
        raise ValueError(f"{name} must be a whole number, got {raw!r}") from None
    if not low <= value <= high:
        raise ValueError(f"{name} must be between {low} and {high}, got {value}")
    return value


def _float_env(name: str, default: float) -> float:
    raw = os.environ.get(name, "").strip()
    if not raw:
        return default
    try:
        value = float(raw)
    except ValueError:
        raise ValueError(f"{name} must be a number, got {raw!r}") from None
    if value < 0:
        raise ValueError(f"{name} must be 0 or more, got {value}")
    return value


def _webhook_env(name: str) -> str | None:
    raw = os.environ.get(name, "").strip()
    if not raw:
        return None
    if not raw.startswith("https://"):
        raise ValueError(f"{name} must be an https:// URL")
    return raw


def language_for(path: str) -> str | None:
    """Semgrep language for a file path, or None if unsupported."""
    return LANGUAGE_BY_EXT.get(Path(path).suffix.lower())
