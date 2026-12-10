"""Scan code (local directories or GitHub repos) with validated rules and record findings."""

from __future__ import annotations

import logging
import hashlib
import json
import os
import re
import subprocess
from pathlib import Path

import yaml

from .db import Store
from .models import Finding, Rule
from .semgrep import SemgrepError, check_rule_policy, run_semgrep

log = logging.getLogger("aftershock")

_SLUG = re.compile(r"^(?:https?://github\.com/)?([A-Za-z0-9_.-]+)/([A-Za-z0-9_.-]+?)(?:\.git)?/?$")
_PACK_ID = re.compile(r"(?:^|\.)ph(\d+)\.")


_REF = re.compile(r"^[A-Za-z0-9_][A-Za-z0-9_./-]*$")
GIT_TIMEOUT = 600  # seconds per git command


def _looks_like_path(target: str) -> bool:
    return target.startswith((".", "/", "\\", "~")) or "\\" in target or bool(re.match(r"^[A-Za-z]:", target))


def _git(*args: str) -> str:
    """Run git non-interactively and return its output; raise ValueError with git's own message
    on failure."""
    env = {**os.environ, "GIT_TERMINAL_PROMPT": "0", "GCM_INTERACTIVE": "never"}
    try:
        done = subprocess.run(["git", "-c", "credential.helper=", *args], check=True, capture_output=True,
                              text=True, encoding="utf-8", errors="replace", timeout=GIT_TIMEOUT, env=env)
        return done.stdout
    except subprocess.CalledProcessError as e:
        msg = (e.stderr or e.stdout or "").strip().splitlines()
        raise ValueError(f"git {args[2] if args[0] == '-C' else args[0]} failed: "
                         f"{msg[-1] if msg else f'exit {e.returncode}'}") from e
    except subprocess.TimeoutExpired as e:
        raise ValueError(f"git timed out after {GIT_TIMEOUT}s") from e
    except OSError as e:
        raise ValueError(f"could not run git: {e}") from e


def local_label(path: Path) -> str:
    """Label for a local target: its folder name plus a short hash of the absolute path. Stable
    per folder (so triage sticks) without putting the user's home path into shared SARIF files."""
    resolved = path.resolve()
    digest = hashlib.sha256(str(resolved).lower().encode()).hexdigest()[:8]
    name = resolved.name or re.sub(r"[^A-Za-z0-9]", "", resolved.anchor) or "root"  # "D:\" -> "D"
    return f"{name}#{digest}"


def resolve_target(target: str, cache_dir: Path, ref: str | None = None) -> tuple[Path, str]:
    """Return (local path, label). A local directory or file is used as is; `owner/repo`,
    `owner/repo@ref` (branch, tag or commit SHA) or a GitHub URL is fetched at depth 1 into the
    cache (refreshed if already there)."""
    local = Path(target).expanduser()
    if local.exists():
        return local.resolve(), local_label(local)
    if _looks_like_path(target):
        raise ValueError(f"No such file or directory: {target}")
    if "@" in target and ref is None:
        target, ref = target.rsplit("@", 1)
    m = _SLUG.match(target)
    if not m or m.group(1).startswith("."):
        raise ValueError(f"Not a directory or GitHub repo: {target}")
    if ref is not None and (not _REF.match(ref) or ".." in ref or "//" in ref
                            or ref.endswith((".", "/", ".lock"))):
        raise ValueError(f"invalid ref: {ref}")
    owner, repo = m.group(1), m.group(2)
    safe_ref = re.sub(r"[^A-Za-z0-9_.-]", "_", ref) if ref else "HEAD"
    dest = cache_dir / "repos" / f"{owner}__{repo}__{safe_ref}"
    if not (dest / ".git").exists():
        dest.mkdir(parents=True, exist_ok=True)
        _git("init", "--quiet", str(dest))
        _git("-C", str(dest), "remote", "add", "origin", f"https://github.com/{owner}/{repo}.git")
    # fetch + checkout works for branches, tags and commit SHAs alike (clone --branch rejects SHAs)
    _git("-C", str(dest), "fetch", "--depth", "1", "--quiet", "origin", "--", ref or "HEAD")
    _git("-C", str(dest), "checkout", "--quiet", "--force", "--detach", "FETCH_HEAD")
    return dest, f"{owner}/{repo}" + (f"@{ref}" if ref else "")


MAX_BREADTH_FILES = 20_000       # source files of the rule's language in the repository
MAX_BREADTH_BYTES = 200_000_000  # and their total size


class RepoTooLarge(ValueError):
    """The repository is too big for a breadth check; the reason is meant for people."""


def _extensions(languages: list[str]) -> list[str]:
    from .config import LANGUAGE_BY_EXT

    wanted = set(languages) | ({"javascript", "typescript"} if set(languages) & {"javascript", "typescript"} else set())
    return sorted(ext for ext, lang in LANGUAGE_BY_EXT.items() if lang in wanted)


def _valid_ref(ref: str) -> bool:
    return bool(_REF.match(ref)) and ".." not in ref and "//" not in ref and not ref.endswith((".", "/", ".lock"))


def checkout_for_breadth(owner: str, repo: str, sha: str, cache_dir: Path, languages: list[str],
                         host: str = "github.com") -> Path:
    """Working tree of owner/repo at `sha` (a commit, or a tag / branch) with only the source
    files of `languages` checked out. `host` is github.com, gitlab.com or bitbucket.org.

    One checkout per repository is reused for every commit and rule (depth-1 fetch of the commit,
    sparse checkout of matching files), instead of a full clone per commit. Raises RepoTooLarge
    before checking anything out when the repository has more source files than a breadth check
    can reasonably scan, and ValueError for git problems.
    """
    from .github import _check_repo

    if host == "github.com" and (not _SLUG.match(f"{owner}/{repo}") or owner.startswith(".")):
        raise ValueError(f"invalid repository: {owner}/{repo}")
    _check_repo(owner, repo, host)  # also rejects unknown hosts and bad GitLab group paths
    if not _valid_ref(sha):
        raise ValueError(f"invalid commit: {sha}")
    exts = _extensions(languages)
    if not exts:
        raise ValueError(f"no file types known for {languages}")
    if host == "github.com":
        dest = cache_dir / "breadth" / f"{owner}__{repo}"
    else:  # "~" never occurs in a name: "a/b" + "c" and "a" + "b/c" get different directories
        dest = cache_dir / "breadth" / host / f"{owner.replace('/', '~')}__{repo}"
    if not (dest / ".git").exists():
        dest.mkdir(parents=True, exist_ok=True)
        _git("init", "--quiet", str(dest))
        _git("-C", str(dest), "remote", "add", "origin", f"https://{host}/{owner}/{repo}.git")
    _git("-C", str(dest), "fetch", "--depth", "1", "--quiet", "origin", "--", sha)
    # Size guard from the tree listing alone (no file contents needed yet).
    count = size = 0
    for line in _git("-C", str(dest), "ls-tree", "-r", "-l", "FETCH_HEAD").splitlines():
        meta, _, path = line.partition("\t")
        parts = meta.split()
        if len(parts) == 4 and parts[1] == "blob" and path.lower().endswith(tuple(exts)):
            count += 1
            size += int(parts[3]) if parts[3].isdigit() else 0
    if count > MAX_BREADTH_FILES or size > MAX_BREADTH_BYTES:
        raise RepoTooLarge(f"repository too large for a breadth check ({count:,} source files, "
                           f"{size / 1e6:,.0f} MB; limits {MAX_BREADTH_FILES:,} files / "
                           f"{MAX_BREADTH_BYTES / 1e6:,.0f} MB)")
    patterns = [f"*{ext}" for ext in exts]
    _git("-C", str(dest), "sparse-checkout", "set", "--no-cone", *patterns)
    _git("-C", str(dest), "checkout", "--quiet", "--force", "--detach", "FETCH_HEAD")
    return dest


def combine_rules(rules: list[Rule]) -> str:
    """One Semgrep config containing every rule; ids are prefixed `ph<db id>.` so results map back."""
    combined = []
    for r in rules:
        for item in (yaml.safe_load(r.yaml) or {}).get("rules", []):
            try:
                check_rule_policy(item)
            except ValueError as e:
                log.warning("skipping rule #%s (%s): %s", r.id, r.rule_id, e)
                continue
            item = dict(item)
            item["id"] = f"ph{r.id}.{item.get('id', r.rule_id)}"
            combined.append(item)
    return yaml.safe_dump({"rules": combined}, sort_keys=False)


def latest_rules(rules: list[Rule]) -> list[Rule]:
    """Keep only the newest version of each (advisory, rule id) - older versions are superseded."""
    newest: dict[tuple[str, str], Rule] = {}
    for r in rules:
        key = (r.advisory_id, r.rule_id)
        if key not in newest or (r.id or 0) > (newest[key].id or 0):
            newest[key] = r
    return sorted(newest.values(), key=lambda r: r.id or 0)


def _inside(path: Path, parent: Path) -> bool:
    try:
        path.resolve().relative_to(parent.resolve())
        return True
    except (ValueError, OSError):
        return False


CONTEXT_LINES = 3  # lines kept above and below a match for the dashboard
MAX_CONTEXT_LINE = 400


def code_context(path: Path, start: int, end: int) -> str:
    """JSON {"start", "lines"}: the matched lines plus CONTEXT_LINES around them ('' if unreadable)."""
    try:
        with open(path, encoding="utf-8", errors="replace") as fh:
            lines = fh.read().splitlines()
    except OSError:
        return ""
    first = max(1, start - CONTEXT_LINES)
    last = min(len(lines), max(end, start) + CONTEXT_LINES, first + 40)
    chunk = [ln[:MAX_CONTEXT_LINE] for ln in lines[first - 1:last]]
    return json.dumps({"start": first, "lines": chunk}) if chunk else ""


def merge_base(root: Path, base_ref: str) -> str:
    """The commit where the current branch of the checkout at `root` split off `base_ref`.
    Raises ValueError with a hint when `root` is no git checkout or `base_ref` is unknown."""
    if not _valid_ref(base_ref):
        raise ValueError(f"invalid ref: {base_ref}")
    where = root if root.is_dir() else root.parent
    try:
        sha = _git("-C", str(where), "merge-base", "--", base_ref, "HEAD").strip()
    except ValueError as e:
        raise ValueError(f"cannot compare with {base_ref}: {e} (is this a git checkout, and is "
                         f"{base_ref} fetched? In CI, check out with fetch-depth: 0)") from None
    if not re.fullmatch(r"[0-9a-f]{40,64}", sha):
        raise ValueError(f"cannot compare with {base_ref}: no common history with HEAD")
    return sha


def scan_path(root: Path, label: str, rules: list[Rule], store: Store | None = None,
              exclude: list[Path] | None = None, baseline: str | None = None) -> list[Finding]:
    """Run all `rules` over `root` once. Returns findings (new ones are saved if a store is given;
    findings already in the store keep `id=None` and carry their stored triage status).
    Directories in `exclude` (e.g. Aftershock's own data dir, which holds vulnerable pre-fix files)
    are never scanned. With `baseline` (a commit SHA, see merge_base) only findings that are not
    already present at that commit are returned: what a pull request or branch introduces."""
    rules = latest_rules([r for r in rules if r.id is not None and r.yaml and r.superseded_by is None])
    if not rules:
        return []
    by_id = {r.id: r for r in rules}
    base = root.parent if root.is_file() else root  # a single-file target keeps its file name
    skip = [d for d in (exclude or []) if root.is_dir() and _inside(d, root) and not _inside(root, d)]
    patterns = [Path(d).resolve().relative_to(root.resolve()).as_posix() for d in skip]
    if baseline:
        if not root.is_dir():
            raise ValueError("comparing with a base commit needs a directory, not a single file")
        try:
            matches = run_semgrep(combine_rules(rules), [root], exclude=patterns, baseline=baseline, cwd=root)
        except SemgrepError as e:
            if "baseline" not in str(e).lower():
                raise
            raise ValueError("Semgrep could not compare with the base commit: it needs the history between "
                             "the two commits (in CI, check out with fetch-depth: 0)") from None
    else:
        matches = run_semgrep(combine_rules(rules), [root], exclude=patterns)
    findings, seen = [], set()
    for m in matches:
        pm = _PACK_ID.search(m.rule_id)
        if not pm or int(pm.group(1)) not in by_id:
            continue
        if any(_inside(Path(m.path), d) for d in skip):
            continue
        rule = by_id[int(pm.group(1))]
        try:
            rel = Path(m.path).resolve().relative_to(base.resolve()).as_posix()
        except ValueError:
            rel = Path(m.path).as_posix()
        if (rule.advisory_id, rel, m.start_line) in seen:
            continue
        seen.add((rule.advisory_id, rel, m.start_line))
        f = Finding(rule_db_id=rule.id, advisory_id=rule.advisory_id, target=label, path=rel,
                    start_line=m.start_line, end_line=m.end_line, snippet=m.snippet,
                    context=code_context(Path(m.path), m.start_line, m.end_line))
        findings.append(f)
    if store is not None:
        store.save_findings(findings)
    return findings
