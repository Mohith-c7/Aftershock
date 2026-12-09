"""Advisory watcher: new PyPI / npm / Go / Maven advisories -> rules -> scan your own code.

State (the last processed timestamp per ecosystem) is kept in the SQLite kv table, so the
watcher can run from cron / a scheduled CI job and pick up where it left off.
"""

from __future__ import annotations

import logging
import re
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path

import httpx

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


class BudgetExhausted(RetryLater):
    """Today's Claude budget is used up: keep the cursor, continue tomorrow."""


@dataclass
class WatchReport:
    advisories_seen: int = 0
    rules_validated: int = 0
    rules_review: int = 0  # validated but flagged as broad: not scanned until a person accepts them
    new_findings: list = field(default_factory=list)
    spent_usd: float = 0.0
    spent_tokens: int = 0
    budget_exhausted: bool = False


class Budget:
    """Daily Claude spend, kept in the database so cron runs and long-running watchers share it.

    Cost comes from the client's estimate (known model prices); when the price is unknown the
    token count is limited instead. The check happens *before* each advisory, so one advisory can
    overshoot the limit by its own cost."""

    def __init__(self, store: Store, max_usd: float, max_tokens: int, llm: LLM):
        self.store, self.max_usd, self.max_tokens, self.llm = store, max_usd, max_tokens, llm

    @staticmethod
    def _day() -> str:
        return datetime.now(UTC).strftime("%Y-%m-%d")

    def spent(self) -> tuple[float, int]:
        usd = float(self.store.get_kv(f"spend:usd:{self._day()}") or 0)
        tokens = int(self.store.get_kv(f"spend:tokens:{self._day()}") or 0)
        return usd, tokens

    def _usage(self) -> tuple[float | None, int]:
        cost = self.llm.estimated_cost() if hasattr(self.llm, "estimated_cost") else None
        tokens = (getattr(self.llm, "total_input_tokens", 0) or 0) + (getattr(self.llm, "output_tokens", 0) or 0)
        return cost, tokens

    def check(self) -> None:
        usd, tokens = self.spent()
        cost, _ = self._usage()
        if cost is not None and self.max_usd and usd >= self.max_usd:
            raise BudgetExhausted(f"daily budget of ${self.max_usd:.2f} used (${usd:.2f} today)")
        if cost is None and self.max_tokens and tokens >= self.max_tokens:
            raise BudgetExhausted(f"daily token budget of {self.max_tokens:,} used ({tokens:,} today)")

    def charge(self, before: tuple[float | None, int], report: WatchReport) -> None:
        after = self._usage()
        usd = (after[0] or 0) - (before[0] or 0)
        tokens = after[1] - before[1]
        day_usd, day_tokens = self.spent()
        self.store.set_kv(f"spend:usd:{self._day()}", f"{day_usd + usd:.6f}")
        self.store.set_kv(f"spend:tokens:{self._day()}", str(day_tokens + tokens))
        report.spent_usd += usd
        report.spent_tokens += tokens


def poll_once(store: Store, settings: Settings, llm: LLM, ecosystems: list[str], targets: list[str],
              limit: int = 20) -> WatchReport:
    """Process advisories modified since the last run (at most `limit` per ecosystem), within
    the daily Claude budget."""
    report = WatchReport()
    budget = Budget(store, settings.max_daily_cost, settings.max_daily_tokens, llm)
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
                    budget.check()
                    report.advisories_seen += 1
                    before = budget._usage()
                    try:
                        _process(vuln_id, store, settings, llm, targets, report)
                    finally:
                        budget.charge(before, report)
            except BudgetExhausted as e:
                log.warning("%s: %s; continuing from %s tomorrow", eco, e, ts)
                report.budget_exhausted = True
                return report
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
    report.rules_review += sum(r.status == "review" for r in rules)
    for target in targets if validated else []:
        try:
            path, label = resolve_target(target, settings.cache_dir)
            found = scan_path(path, label, validated, store, exclude=[settings.data_dir])
            report.new_findings += [f for f in found if f.id]
        except Exception as e:  # one bad target must not stop the watcher
            log.warning("scan of %s failed: %s", target, e)


def _slack_escape(text: str) -> str:
    """Advisory text is written by whoever filed the advisory: keep it from becoming Slack markup
    (<!channel> pings, disguised <https://evil|links>)."""
    return str(text).replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")


def notify(webhook: str, report: WatchReport, advisories: dict | None = None) -> bool:
    """POST a summary to a Slack-compatible incoming webhook (`text`), with the findings as
    structured JSON too for other receivers. Returns False (and logs) when delivery fails."""
    lines = [f"Aftershock watcher: {len(report.new_findings)} new finding(s), "
             f"{report.rules_validated} new validated rule(s), {report.advisories_seen} advisory(ies) checked"]
    for f in report.new_findings[:20]:
        adv = (advisories or {}).get(f.advisory_id)
        what = f" ({adv.package}: {adv.summary[:80]})" if adv and adv.summary else ""
        lines.append(_slack_escape(f"- {f.advisory_id}{what} in {f.target} at {f.path}:{f.start_line}"))
    if len(report.new_findings) > 20:
        lines.append(f"... and {len(report.new_findings) - 20} more")
    if report.rules_review:
        lines.append(f"{report.rules_review} new rule(s) may be too broad and wait for review "
                     "(`aftershock rules --status review`).")
    if report.budget_exhausted:
        lines.append("Daily Claude budget reached; the watcher continues tomorrow.")
    payload = {
        "text": "\n".join(lines),
        "findings": [{"advisory": f.advisory_id, "target": f.target, "path": f.path, "line": f.start_line}
                     for f in report.new_findings],
        "rules_validated": report.rules_validated,
        "rules_review": report.rules_review,
        "budget_exhausted": report.budget_exhausted,
    }
    try:
        resp = httpx.post(webhook, json=payload, timeout=15)
        resp.raise_for_status()
        return True
    except httpx.HTTPError as e:
        log.warning("notification failed: %s", type(e).__name__)  # never log the URL (a secret)
        return False


def load_targets(targets_file: Path | None) -> list[str]:
    """Targets file: one local path or owner/repo per line; '#' comments allowed."""
    if not targets_file:
        return []
    lines = targets_file.read_text(encoding="utf-8").splitlines()
    out = [re.sub(r"\s+#.*$", "", ln).strip() for ln in lines]  # whole-line and trailing comments
    return [ln for ln in out if ln and not ln.startswith("#")]
