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
from .models import Advisory, Rule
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


def hunt(adv: Advisory, store: Store, settings: Settings, llm: LLM, max_commits: int = MAX_COMMITS) -> list[Rule]:
    """Generate (and validate) rules for an advisory's fix commits. Returns every rule produced."""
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
                store.save_rule(result.rule)
                if result.rule.status == "validated":
                    _write_rule_file(result.rule, settings.rules_dir)
                rules.append(result.rule)
            if any(r.status == "validated" for r in rules):
                break  # one validated rule set per advisory is enough
    return rules


def _write_rule_file(rule: Rule, rules_dir: Path) -> Path:
    safe = lambda s: re.sub(r"[^A-Za-z0-9_.-]", "_", s).strip(".") or "_"
    out = rules_dir / safe(rule.advisory_id) / f"{safe(rule.rule_id)}.yaml"
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(rule.yaml, encoding="utf-8")
    return out
