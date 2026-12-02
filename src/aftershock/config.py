"""Runtime configuration, read from environment variables with sensible defaults."""

from __future__ import annotations

import os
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
}

SUPPORTED_ECOSYSTEMS = ("PyPI", "npm")


@dataclass(frozen=True)
class Settings:
    data_dir: Path
    model: str
    max_repair_rounds: int
    github_token: str | None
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


def get_settings() -> Settings:
    # Per-user default: one database no matter where you run from, and the cache (which holds
    # vulnerable pre-fix files) never lands inside a project you are about to scan.
    data_dir = Path(os.environ.get("AFTERSHOCK_HOME") or Path.home() / ".aftershock").expanduser()
    s = Settings(
        data_dir=data_dir,
        model=os.environ.get("AFTERSHOCK_MODEL", "claude-opus-5-5"),
        max_repair_rounds=int(os.environ.get("AFTERSHOCK_MAX_REPAIRS", "3")),
        github_token=os.environ.get("GITHUB_TOKEN") or None,
    )
    for d in (s.data_dir, s.cache_dir, s.rules_dir):
        d.mkdir(parents=True, exist_ok=True)
    return s


def language_for(path: str) -> str | None:
    """Semgrep language for a file path, or None if unsupported."""
    return LANGUAGE_BY_EXT.get(Path(path).suffix.lower())
