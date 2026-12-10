"""Shared data contracts. Every module exchanges these plain dataclasses."""

from __future__ import annotations

from dataclasses import dataclass, field


# Code hosts Aftershock fetches fix commits from. Fixed list: advisory data never chooses the host.
FORGE_HOSTS = ("github.com", "gitlab.com", "bitbucket.org")


@dataclass
class FixCommit:
    """A candidate fix commit for an advisory, on GitHub, GitLab or Bitbucket.

    `owner` is the GitHub owner, the Bitbucket workspace, or the GitLab namespace (which may be a
    nested group path such as "group/subgroup")."""

    owner: str
    repo: str
    sha: str
    source: str = "osv"  # where we learned about it: osv | nvd | manual
    host: str = "github.com"  # one of FORGE_HOSTS

    @property
    def repo_slug(self) -> str:
        return f"{self.owner}/{self.repo}"

    @property
    def url(self) -> str:
        if self.host == "gitlab.com":
            return f"https://gitlab.com/{self.owner}/{self.repo}/-/commit/{self.sha}"
        if self.host == "bitbucket.org":
            return f"https://bitbucket.org/{self.owner}/{self.repo}/commits/{self.sha}"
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
    # Pre-fix matches close to the lines the fix changed (-1 = not checked). A rule that only
    # matches unrelated code elsewhere in the file has not captured the bug.
    near_fix: int = -1
    # "path:line" of near-fix matches that disappear once identifiers are renamed.
    mutant_missed: list[str] = field(default_factory=list)
    # False when renaming changed nothing or produced code Semgrep could not parse: the
    # generality check could not be run, which is not the rule's fault.
    mutant_checked: bool = True
    # The *target* code could not be analysed (e.g. Semgrep cannot parse a file). Never the
    # rule's fault, so it is not sent to the LLM as something to repair.
    target_error: str = ""
    pre_locations: list[str] = field(default_factory=list)  # "path:line" of pre-fix matches
    # Files whose renamed copy Semgrep could not parse; they were checked unrenamed (a caveat).
    mutant_skipped: list[str] = field(default_factory=list)
    # Breadth check: matches in the whole repository at the fix commit (-1 = not run). The fix
    # removed the bug, so matches there are either unfixed variants or a rule that is too broad.
    fixed_repo_matches: int = -1
    fixed_repo_locations: list[str] = field(default_factory=list)
    breadth_note: str = ""  # why the breadth check did not run (repository too large, git error)
    # Noise check: matches in clean, popular projects (-1 = not run). Usually means "too broad".
    corpus_matches: int = -1
    corpus_locations: list[str] = field(default_factory=list)
    corpus_projects: int = 0  # how many corpus projects were actually scanned

    @property
    def passed(self) -> bool:
        return (
            self.syntax_ok
            and not self.target_error
            and self.matches_before > 0
            and self.matches_after == 0
            and self.near_fix != 0
            and self.matches_mutant > 0
            and not self.mutant_missed
        )

    def explain(self) -> str:
        """Human/LLM readable explanation of what went wrong (used by the repair loop)."""
        if not self.syntax_ok:
            return f"Rule is invalid Semgrep: {self.error}"
        if self.target_error:
            return f"The target code could not be analysed (not a rule problem): {self.target_error}"
        problems = []
        if self.matches_before == 0:
            problems.append("it does NOT match the vulnerable (pre-fix) code - it must")
        elif self.near_fix == 0:
            problems.append("it matches the pre-fix code only far away from the lines the fix changed - "
                            "it must match the vulnerable code that the fix touched")
        if self.matches_after > 0:
            problems.append(
                f"it matches the fixed (post-fix) code {self.matches_after} time(s) - it must not"
            )
        if self.matches_before > 0 and (self.matches_mutant == 0 or self.mutant_missed):
            where = f" (lost at {', '.join(self.mutant_missed[:3])})" if self.mutant_missed else ""
            problems.append(
                f"it stops matching once local identifiers are renamed{where} - it is overfitted to exact names"
            )
        return "; ".join(problems) or "passed"


@dataclass
class Rule:
    """A Semgrep rule generated for an advisory."""

    advisory_id: str
    rule_id: str
    language: str
    yaml: str
    status: str = "draft"  # draft | validated | review (passed, but flagged as broad) | rejected
    rounds: int = 0  # LLM rounds used (1 = first try)
    explanation: str = ""  # LLM's description of the vulnerable pattern
    validation: ValidationResult | None = None
    id: int | None = None  # database id
    commit_url: str = ""  # fix commit the rule was validated against
    created_at: str = ""  # UTC, from the database
    superseded_by: int | None = None  # database id of the newer version that replaced this one
    reviewed_by: str = ""  # dashboard account that last accepted / retired / restored it
    reviewed_at: str = ""

    @property
    def active(self) -> bool:
        """Used by scans, the watcher and the rule pack: validated and not replaced."""
        return self.status == "validated" and self.superseded_by is None

    @property
    def state(self) -> str:
        """Status as shown to people: a replaced rule is "superseded" whatever its status."""
        return "superseded" if self.superseded_by is not None else self.status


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
    created_at: str = ""  # first seen (UTC, from the database)
    context: str = ""  # JSON {"start": n, "lines": [...]}: the match plus a few lines around it
