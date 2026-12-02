"""Advisory watcher: new PyPI/npm advisories -> rules -> scan your own code.

State (the last processed timestamp per ecosystem) is kept in the SQLite kv table, so the
watcher can run from cron / a scheduled CI job and pick up where it left off.
"""

from __future__ import annotations

import logging
from dataclasses import dataclass, field
from pathlib import Path

from .config import Settings
from .db import Store
from .llm import LLM, LLMError
from .pipeline import hunt, ingest, is_transient
from .scan import resolve_target, scan_path
from .semgrep import SemgrepError
from .sources import osv

log = logging.getLogger("aftershock")


class RetryLater(Exception):
    """A temporary problem (network, rate limit): keep the cursor and retry on the next poll."""


@dataclass
class WatchReport:
    advisories_seen: int = 0
    rules_validated: int = 0
    new_findings: list = field(default_factory=list)


def poll_once(store: Store, settings: Settings, llm: LLM, ecosystems: list[str], targets: list[str],
              limit: int = 20) -> WatchReport:
    """Process advisories modified since the last run (at most `limit` per ecosystem)."""
    report = WatchReport()
    for eco in ecosystems:
        key = f"watch:{eco}"
        since = store.get_kv(key)
        entries = osv.modified_since(eco, since)
        if since is None:
            # First run: only remember where we are; do not back-fill the whole history.
            if entries:
                store.set_kv(key, max((ts for ts, _ in entries), key=osv.ts_key))
            log.info("%s: watcher initialised; new advisories will be processed from now on", eco)
            continue
        for ts, batch in _batches(entries, limit):
            try:
                for vuln_id in batch:
                    report.advisories_seen += 1
                    _process(vuln_id, store, settings, llm, targets, report)
            except (LLMError, SemgrepError, RetryLater) as e:
                # Environment problem (API down, rate limit, Semgrep missing): keep the cursor so
                # this timestamp is retried on the next poll instead of being skipped forever.
                log.warning("%s: stopping this poll, will retry %s later: %s", eco, ts, e)
                break
            store.set_kv(key, ts)
    return report


def _batches(entries: list[tuple[str, str]], limit: int) -> list[tuple[str, list[str]]]:
    """Group entries by timestamp (oldest first) and stop at ~`limit` ids, never splitting a
    timestamp group - the cursor is a timestamp, so a split group would lose its other ids."""
    groups: dict[str, list[str]] = {}
    for ts, vuln_id in sorted(entries, key=lambda e: (osv.ts_key(e[0]), e[1])):
        groups.setdefault(ts, []).append(vuln_id)
    out, count = [], 0
    for ts, ids in groups.items():
        if out and count + len(ids) > limit:
            break
        out.append((ts, ids))
        count += len(ids)
    return out


def _process(vuln_id: str, store: Store, settings: Settings, llm: LLM, targets: list[str],
             report: WatchReport) -> None:
    """Ingest + hunt + scan one advisory. Data problems are logged and skipped; environment
    problems (LLMError / SemgrepError) propagate so the caller can retry later."""
    try:
        known = {r.advisory_id for r in store.list_rules()}
        adv = ingest(vuln_id, store, settings)
        if not adv or not adv.fix_commits or adv.id in known:
            return
        rules = hunt(adv, store, settings, llm)
    except (LLMError, SemgrepError):
        raise
    except Exception as e:  # malformed advisory / repo: skip it, keep watching
        if is_transient(e):
            raise RetryLater(f"network problem: {e}") from e
        log.warning("skipping %s: %s", vuln_id, e)
        return
    validated = [r for r in rules if r.status == "validated"]
    report.rules_validated += len(validated)
    for target in targets if validated else []:
        try:
            path, label = resolve_target(target, settings.cache_dir)
            found = scan_path(path, label, validated, store, exclude=[settings.data_dir])
            report.new_findings += [f for f in found if f.id]
        except Exception as e:  # one bad target must not stop the watcher
            log.warning("scan of %s failed: %s", target, e)


def load_targets(targets_file: Path | None) -> list[str]:
    """Targets file: one local path or owner/repo per line; '#' comments allowed."""
    if not targets_file:
        return []
    lines = targets_file.read_text(encoding="utf-8").splitlines()
    return [ln.strip() for ln in lines if ln.strip() and not ln.strip().startswith("#")]
