"""Shared data contracts. Every module exchanges these plain dataclasses."""

from __future__ import annotations

from dataclasses import dataclass, field


@dataclass
class FixCommit:
    """A candidate fix commit for an advisory, hosted on GitHub."""

    owner: str
    repo: str
    sha: str
    source: str = "osv"  # where we learned about it: osv | nvd | manual

    @property
    def repo_slug(self) -> str:
        return f"{self.owner}/{self.repo}"

    @property
    def url(self) -> str:
        return f"https://github.com/{self.owner}/{self.repo}/commit/{self.sha}"


@dataclass
class Advisory:
    """A vulnerability advisory, merged across its aliases (GHSA / PYSEC / CVE ...)."""

    id: str  # primary id, prefer GHSA-*
    aliases: list[str] = field(default_factory=list)
    summary: str = ""
    details: str = ""
    ecosystem: str = ""  # PyPI | npm
    package: str = ""
    cwe_ids: list[str] = field(default_factory=list)
    severity: str = ""  # e.g. HIGH, or a CVSS vector
    published: str = ""
    modified: str = ""
    fix_commits: list[FixCommit] = field(default_factory=list)


@dataclass
class FileChange:
    """One file touched by a fix commit, with its content before and after the fix."""

    path: str
    language: str  # semgrep language name
    before: str | None  # None if the file was added by the fix
    after: str | None  # None if the file was deleted by the fix
    diff: str = ""  # unified diff hunk(s) for this file


@dataclass
class CommitDiff:
    commit: FixCommit
    message: str
    files: list[FileChange]

    @property
    def code_files(self) -> list[FileChange]:
        """Files in a supported language that exist on both sides of the fix."""
        return [f for f in self.files if f.before is not None and f.after is not None]


@dataclass
class SemgrepMatch:
    path: str
    start_line: int
    end_line: int
    rule_id: str
    message: str
    snippet: str = ""


@dataclass
class ValidationResult:
    """Outcome of checking a rule against the pre-fix, post-fix and mutated code."""

    syntax_ok: bool
    matches_before: int = 0
    matches_after: int = 0
    matches_mutant: int = 0
    error: str = ""

    @property
    def passed(self) -> bool:
        return (
            self.syntax_ok
            and self.matches_before > 0
            and self.matches_after == 0
            and self.matches_mutant > 0
        )

    def explain(self) -> str:
        """Human/LLM readable explanation of what went wrong (used by the repair loop)."""
        if not self.syntax_ok:
            return f"Rule is invalid Semgrep: {self.error}"
        problems = []
        if self.matches_before == 0:
            problems.append("it does NOT match the vulnerable (pre-fix) code - it must")
        if self.matches_after > 0:
            problems.append(
                f"it matches the fixed (post-fix) code {self.matches_after} time(s) - it must not"
            )
        if self.matches_mutant == 0 and self.matches_before > 0:
            problems.append(
                "it stops matching once local identifiers are renamed - it is overfitted to exact names"
            )
        return "; ".join(problems) or "passed"


@dataclass
class Rule:
    """A Semgrep rule generated for an advisory."""

    advisory_id: str
    rule_id: str
    language: str
    yaml: str
    status: str = "draft"  # draft | validated | rejected
    rounds: int = 0  # LLM rounds used (1 = first try)
    explanation: str = ""  # LLM's description of the vulnerable pattern
    validation: ValidationResult | None = None
    id: int | None = None  # database id


@dataclass
class Finding:
    """A hit of a validated rule in a scanned target."""

    rule_db_id: int
    advisory_id: str
    target: str  # repo slug or local path that was scanned
    path: str
    start_line: int
    end_line: int
    snippet: str
    status: str = "new"  # new | confirmed | dismissed
    id: int | None = None
