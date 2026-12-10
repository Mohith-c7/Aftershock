"""High-level operations shared by the CLI, the watcher and the dashboard."""

from __future__ import annotations

import logging
import re
from pathlib import Path

import httpx

from . import github
from .config import Settings
from .db import Store
from .generate import generate_rule, group_by_language, select_files
from .llm import LLM
from .models import Advisory, FixCommit, Rule
from .sources import nvd, osv

log = logging.getLogger("aftershock")

MAX_COMMITS = 5  # fix commits per advisory to try, in order, until one yields a validated rule


def is_transient(exc: BaseException) -> bool:
    """Network trouble worth retrying later (as opposed to bad advisory data)."""
    if isinstance(exc, httpx.HTTPStatusError):
        return exc.response.status_code == 429 or exc.response.status_code >= 500
    return isinstance(exc, httpx.TransportError)


def _client(settings: Settings) -> httpx.Client:
    return httpx.Client(timeout=30, follow_redirects=True, headers={"User-Agent": settings.user_agent})


def ingest(vuln_id: str, store: Store, settings: Settings) -> Advisory | None:
    """Fetch an advisory (OSV, merged across aliases; NVD as fallback for fix commits) and store it."""
    with _client(settings) as client:
        adv = osv.fetch_advisory(vuln_id, client=client)
        if adv is None and vuln_id.upper().startswith("CVE-"):
            adv = Advisory(id=vuln_id.upper())
        if adv is None:
            return None
        if not adv.fix_commits:
            for cve in [a for a in [adv.id, *adv.aliases] if a.upper().startswith("CVE-")]:
                try:
                    adv.fix_commits = nvd.fix_commits_for_cve(cve, client=client)
                except httpx.HTTPError as e:
                    if is_transient(e):
                        raise
                    log.warning("NVD lookup failed for %s: %s", cve, e)
                if adv.fix_commits:
                    break
    store.save_advisory(adv)
    return adv


def hunt(adv: Advisory, store: Store, settings: Settings, llm: LLM, max_commits: int = MAX_COMMITS,
         breadth: bool | None = None) -> list[Rule]:
    """Generate (and validate) rules for an advisory's fix commits. Returns every rule produced.
    `breadth` (default: settings.breadth_check) also runs each validated rule over the whole
    repository at the fix commit, see breadth_check()."""
    breadth = settings.breadth_check if breadth is None else breadth
    rules: list[Rule] = []
    with _client(settings) as client:
        for commit in adv.fix_commits[:max_commits]:
            try:
                diff = github.fetch_commit_diff(commit, settings.cache_dir, client=client, token=settings.github_token)
            except (httpx.HTTPError, ValueError) as e:
                if is_transient(e):
                    raise  # GitHub down / rate limited: let the caller retry the advisory later
                log.warning("Could not fetch %s: %s", commit.url, e)
                continue
            files = select_files(diff)
            if not files:
                log.info("%s changes no supported source files", commit.url)
                continue
            for language, lang_files in group_by_language(files).items():
                result = generate_rule(llm, adv, diff, lang_files, language, settings.max_repair_rounds)
                result.rule.commit_url = commit.url
                if result.rule.status == "validated" and breadth:
                    breadth_check(result.rule, commit, settings)
                    settle_review(result.rule)
                store.save_rule(result.rule)
                if result.rule.status == "validated":
                    _write_rule_file(result.rule, settings.rules_dir)
                rules.append(result.rule)
            if any(r.status in ("validated", "review") for r in rules):
                break  # one validated rule set per advisory is enough
    return rules


MAX_BREADTH_LOCATIONS = 20


def needs_review(rule: Rule) -> bool:
    """A validated rule that also fires in the repository *after* the fix, or in clean popular
    projects (noise check), may be too broad."""
    v = rule.validation
    return bool(v and (v.fixed_repo_matches > 0 or v.corpus_matches > 0))


def settle_review(rule: Rule) -> Rule:
    """Hold back a validated rule the breadth check flagged: status "review" keeps it out of scans,
    the watcher and the rule pack until a person accepts it (`aftershock review-rule ID accept`)."""
    if rule.status == "validated" and needs_review(rule):
        rule.status = "review"
    return rule


def breadth_check(rule: Rule, commit: FixCommit, settings: Settings) -> None:
    """Run a validated rule over the whole repository *at the fix commit* and record the matches
    on its validation result. The fix removed the bug, so every match there is either another
    unfixed instance or a sign that the rule is too broad - worth a human look either way.
    Problems (git, Semgrep) are logged and leave the check marked as not run."""
    import yaml

    from .scan import RepoTooLarge, checkout_for_breadth
    from .semgrep import SemgrepError, run_semgrep

    if rule.validation is None:
        return
    try:
        doc = yaml.safe_load(rule.yaml) or {}
        langs = [str(x) for r in doc.get("rules") or [] for x in (r.get("languages") or [])] or [rule.language]
        root = checkout_for_breadth(commit.owner, commit.repo, commit.sha, settings.cache_dir, langs,
                                    host=commit.host)
        matches = run_semgrep(rule.yaml, [root], timeout=900, exclude=[".git"])
    except RepoTooLarge as e:
        log.info("breadth check skipped for %s: %s", rule.rule_id, e)
        rule.validation.breadth_note = str(e)
        return
    except (ValueError, OSError, SemgrepError) as e:
        log.warning("breadth check skipped for %s: %s", rule.rule_id, e)
        rule.validation.breadth_note = f"could not run: {str(e)[:200]}"
        return
    locations = []
    for m in matches:
        try:
            rel = Path(m.path).resolve().relative_to(root.resolve()).as_posix()
        except ValueError:
            rel = Path(m.path).as_posix()
        locations.append(f"{rel}:{m.start_line}")
    rule.validation.fixed_repo_matches = len(matches)
    rule.validation.fixed_repo_locations = locations[:MAX_BREADTH_LOCATIONS]


def _write_rule_file(rule: Rule, rules_dir: Path) -> Path:
    safe = lambda s: re.sub(r"[^A-Za-z0-9_.-]", "_", s).strip(".") or "_"
    out = rules_dir / safe(rule.advisory_id) / f"{safe(rule.rule_id)}.yaml"
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(rule.yaml, encoding="utf-8")
    return out
