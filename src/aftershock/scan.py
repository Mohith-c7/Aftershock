"""Scan code (local directories or GitHub repos) with validated rules and record findings."""

from __future__ import annotations

import logging
import re
import subprocess
from pathlib import Path

import yaml

from .db import Store
from .models import Finding, Rule
from .semgrep import check_rule_policy, run_semgrep

log = logging.getLogger("aftershock")

_SLUG = re.compile(r"^(?:https?://github\.com/)?([A-Za-z0-9_.-]+)/([A-Za-z0-9_.-]+?)(?:\.git)?/?$")
_PACK_ID = re.compile(r"(?:^|\.)ph(\d+)\.")


def resolve_target(target: str, cache_dir: Path, ref: str | None = None) -> tuple[Path, str]:
    """Return (local path, label). A local directory is used as is; `owner/repo`, `owner/repo@ref`
    (branch or tag) or a GitHub URL is shallow-cloned into the cache (refreshed if already there)."""
    local = Path(target)
    if local.exists():
        return local.resolve(), str(local.resolve())
    if "@" in target and ref is None:
        target, ref = target.rsplit("@", 1)
    m = _SLUG.match(target)
    if not m:
        raise ValueError(f"Not a directory or GitHub repo: {target}")
    owner, repo = m.group(1), m.group(2)
    safe_ref = re.sub(r"[^A-Za-z0-9_.-]", "_", ref) if ref else "HEAD"
    dest = cache_dir / "repos" / f"{owner}__{repo}__{safe_ref}"
    url = f"https://github.com/{owner}/{repo}.git"
    if dest.exists():
        if ref and ref.startswith("-"):
            raise ValueError(f"invalid ref: {ref}")
        subprocess.run(["git", "-C", str(dest), "fetch", "--depth", "1", "origin", "--", ref or "HEAD"],
                       check=True, capture_output=True)
        subprocess.run(["git", "-C", str(dest), "reset", "--hard", "FETCH_HEAD"], check=True, capture_output=True)
    else:
        dest.parent.mkdir(parents=True, exist_ok=True)
        cmd = ["git", "clone", "--depth", "1", "--quiet"]
        if ref:
            cmd += ["--branch", ref]
        subprocess.run(cmd + [url, str(dest)], check=True, capture_output=True)
    return dest, f"{owner}/{repo}" + (f"@{ref}" if ref else "")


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


def scan_path(root: Path, label: str, rules: list[Rule], store: Store | None = None) -> list[Finding]:
    """Run all `rules` over `root` once. Returns findings (new ones are saved if a store is given;
    findings already in the store keep `id=None` and carry their stored triage status)."""
    rules = latest_rules([r for r in rules if r.id is not None and r.yaml])
    if not rules:
        return []
    by_id = {r.id: r for r in rules}
    matches = run_semgrep(combine_rules(rules), [root])
    findings, seen = [], set()
    for m in matches:
        pm = _PACK_ID.search(m.rule_id)
        if not pm or int(pm.group(1)) not in by_id:
            continue
        rule = by_id[int(pm.group(1))]
        try:
            rel = Path(m.path).resolve().relative_to(root.resolve()).as_posix()
        except ValueError:
            rel = Path(m.path).as_posix()
        if (rule.advisory_id, rel, m.start_line) in seen:
            continue
        seen.add((rule.advisory_id, rel, m.start_line))
        f = Finding(rule_db_id=rule.id, advisory_id=rule.advisory_id, target=label, path=rel,
                    start_line=m.start_line, end_line=m.end_line, snippet=m.snippet)
        if store is not None:
            store.save_finding(f)
        findings.append(f)
    return findings
