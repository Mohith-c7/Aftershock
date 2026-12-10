"""Command-line interface: `aftershock --help`."""

from __future__ import annotations

import logging
import re
import sys
import time
from enum import Enum
from pathlib import Path

import httpx
import typer

from .config import get_settings, load_env_files
from .db import Store
from .models import Rule

app = typer.Typer(add_completion=False, no_args_is_help=True,
                  help="Turn one security fix into validated Semgrep rules and hunt for variants.")


def _store() -> Store:
    return Store(get_settings().db_path)


def _llm():
    from .llm import ClaudeLLM

    return ClaudeLLM(get_settings().model)


def _advisory_map(store: Store) -> dict:
    return {a.id: a for a in store.list_advisories()}


@app.callback()
def main(verbose: bool = typer.Option(False, "--verbose", "-v", help="Show debug logs.")) -> None:
    logging.basicConfig(level=logging.DEBUG if verbose else logging.INFO, format="%(levelname)s %(message)s")
    for noisy in ("httpx", "httpx2", "httpcore", "anthropic"):  # SDK HTTP request logs
        logging.getLogger(noisy).setLevel(logging.DEBUG if verbose else logging.WARNING)
    load_env_files()
    try:
        get_settings()
    except ValueError as e:  # e.g. AFTERSHOCK_MAX_REPAIRS=abc
        typer.secho(f"configuration error: {e}", fg="red")
        raise typer.Exit(1) from None


_ADVISORY_ID = re.compile(r"^(GHSA(-[23456789cfghjmpqrvwx]{4}){3}|[A-Z][A-Z0-9]*-\d{4}-[\w.-]+|CVE-\d{4}-\d{4,})$", re.I)


def _check_id(vuln_id: str) -> str:
    vuln_id = vuln_id.strip()
    if not _ADVISORY_ID.match(vuln_id):
        typer.secho(f"{vuln_id!r} doesn't look like an advisory id (expected e.g. GHSA-xxxx-xxxx-xxxx, "
                    "CVE-2024-12345, PYSEC-2024-1)", fg="red")
        raise typer.Exit(2)
    return vuln_id


@app.command()
def ingest(vuln_id: str = typer.Argument(..., help="GHSA-..., PYSEC-..., or CVE-... id")) -> None:
    """Fetch an advisory and its fix commits."""
    from .pipeline import ingest as do_ingest

    vuln_id = _check_id(vuln_id)
    try:
        adv = do_ingest(vuln_id, _store(), get_settings())
    except httpx.HTTPError as e:
        typer.secho(f"{vuln_id}: could not fetch ({e})", fg="red")
        raise typer.Exit(1)
    if adv is None:
        typer.secho(f"{vuln_id}: not found on OSV (or NVD for CVE ids)", fg="red")
        raise typer.Exit(1)
    typer.echo(f"{adv.id}  {adv.package} ({adv.ecosystem})  {', '.join(adv.cwe_ids)}")
    typer.echo(f"  {adv.summary}")
    for c in adv.fix_commits:
        typer.echo(f"  fix: {c.url}  [{c.source}]")
    if not adv.fix_commits:
        typer.secho("  no fix commit found - cannot generate a rule", fg="yellow")


@app.command()
def discover(what: str = typer.Argument(..., help="Advisory id (GHSA-..., CVE-...) or a package name"),
             ecosystem: str = typer.Option(None, help="PyPI, npm, Go or Maven (needed for a package name)"),
             limit: int = typer.Option(50, min=1, max=500, help="How many repositories to list"),
             out: Path = typer.Option(None, "--out", "-o", help="Write a targets file for `scan --targets`")) -> None:
    """List GitHub projects that depend on a package (most used first), to scan them for variants.

    Give an advisory id to use its package and ecosystem:
    `aftershock discover GHSA-xxxx-xxxx-xxxx -o targets.txt && aftershock scan --targets targets.txt`.
    Data from the open ecosyste.ms index; only GitHub repositories are listed."""
    from .discover import find_dependents, write_targets

    exclude: set[str] = set()
    if re.match(r"^(GHSA|CVE|PYSEC|GO|OSV|MAL|SNYK)-", what, re.IGNORECASE):
        from .pipeline import ingest as do_ingest

        store = _store()
        vuln_id = _check_id(what)
        adv = store.get_advisory(vuln_id)
        if adv is None:
            try:
                adv = do_ingest(vuln_id, store, get_settings())
            except httpx.HTTPError as e:
                typer.secho(f"{vuln_id}: could not fetch ({e})", fg="red")
                raise typer.Exit(1) from None
        if adv is None or not adv.package:
            typer.secho(f"{vuln_id}: no advisory with a package found", fg="red")
            raise typer.Exit(1)
        package, ecosystem = adv.package, ecosystem or adv.ecosystem
        # the vulnerable project itself (discover lists GitHub projects only)
        exclude = {f"{c.owner}/{c.repo}" for c in adv.fix_commits if c.host == "github.com"}
        label = f"dependents of {package} ({ecosystem}), from {adv.id}"
    else:
        if not ecosystem:
            typer.secho("Give --ecosystem (PyPI, npm, Go or Maven) with a package name.", fg="red")
            raise typer.Exit(1)
        package = what
        label = f"dependents of {package} ({ecosystem})"
    try:
        deps = find_dependents(package, ecosystem, limit=limit, exclude=exclude)
    except (ValueError, httpx.HTTPError) as e:
        typer.secho(f"Could not list dependents: {e}", fg="red")
        raise typer.Exit(1) from None
    if not deps:
        typer.echo(f"No GitHub projects found that depend on {package}.")
        return
    typer.echo(f"{len(deps)} {label}:")
    for d in deps:
        extra = f"{d.downloads:,} downloads" if d.downloads else (f"{d.dependents:,} dependents" if d.dependents else "")
        typer.echo(f"  {d.repo:<45} {d.package}" + (f"  ({extra})" if extra else ""))
    if out:
        write_targets(deps, out, f"aftershock discover: {label}\nScan: aftershock scan --targets {out.name}")
        typer.echo(f"Targets written to {out}. Scan them: aftershock scan --targets {out}")


@app.command()
def hunt(vuln_id: str, scan: list[str] = typer.Option([], "--scan", help="Also scan these dirs / owner/repo"),
         breadth: bool = typer.Option(None, "--breadth-check/--no-breadth-check",
                                      help="Run the rule over the whole repo at the fix commit "
                                           "(default: on, or AFTERSHOCK_BREADTH_CHECK)")) -> None:
    """Ingest an advisory, generate + validate a rule, optionally scan targets with it."""
    from .llm import LLMError
    from .pipeline import hunt as do_hunt
    from .pipeline import ingest as do_ingest

    vuln_id = _check_id(vuln_id)
    settings, store = get_settings(), _store()
    try:
        adv = do_ingest(vuln_id, store, settings)
    except httpx.HTTPError as e:
        typer.secho(f"{vuln_id}: could not fetch ({e})", fg="red")
        raise typer.Exit(1)
    if adv is None:
        typer.secho(f"{vuln_id}: not found on OSV (or NVD for CVE ids)", fg="red")
        raise typer.Exit(1)
    if not adv.fix_commits:
        typer.secho(f"{adv.id}: no GitHub fix commit is linked to this advisory, so there is no fix to learn "
                    "from. If you know the fix, write a rule and use `aftershock add-rule --commit <url>`.",
                    fg="red")
        raise typer.Exit(1)
    from .semgrep import SemgrepError

    llm = _llm()
    try:
        rules = do_hunt(adv, store, settings, llm, breadth=breadth)
    except (LLMError, SemgrepError, httpx.HTTPError, ValueError) as e:
        typer.secho(str(e), fg="red")
        raise typer.Exit(1)
    if not rules:
        typer.secho("No supported source files in the fix commit(s).", fg="yellow")
    for r in rules:
        _print_rule(r)
    typer.echo(_token_line(llm))
    validated = [r for r in rules if r.status == "validated"]
    if scan and validated:
        _, failed = _scan(scan, validated, store)
        if failed:
            raise typer.Exit(1)


def _token_line(llm) -> str:
    models = ", ".join(f"{m} x{n}" for m, n in getattr(llm, "models", {}).items())
    read, write = getattr(llm, "cache_read_tokens", 0), getattr(llm, "cache_write_tokens", 0)
    total_in = llm.input_tokens + read + write
    cost = llm.estimated_cost() if hasattr(llm, "estimated_cost") else None
    return (f"tokens: {total_in:,} in ({read:,} cache read, {write:,} cache write) / {llm.output_tokens:,} out"
            + (f"  ~${cost:.2f}" if cost is not None else "")
            + (f"  [{models}]" if models else ""))


def _print_rule(r: Rule) -> None:
    color = {"validated": "green", "review": "yellow", "superseded": "white"}.get(r.state, "red")
    v = r.validation
    stats = f"pre={v.matches_before} post={v.matches_after} mutant={v.matches_mutant}" if v else ""
    typer.secho(f"[{r.state}] rule #{r.id} {r.rule_id} ({r.language}) rounds={r.rounds} {stats}", fg=color)
    if r.superseded_by is not None:
        typer.echo(f"    replaced by rule #{r.superseded_by}; restore it with `aftershock review-rule {r.id} accept`")
    if r.commit_url:
        typer.echo(f"    validated against {r.commit_url}")
    if v and not v.passed:
        typer.echo(f"    why: {v.explain()}")
    if v and v.passed and not v.mutant_checked:
        typer.secho("    caveat: the rename check could not run (renaming changed nothing near the bug, or the "
                    "renamed code did not parse) - weaker evidence than a full pass", fg="yellow")
    elif v and v.mutant_skipped:
        typer.echo(f"    rename check skipped for {', '.join(v.mutant_skipped[:3])}"
                   + (f" (+{len(v.mutant_skipped) - 3} more)" if len(v.mutant_skipped) > 3 else "")
                   + " (renamed copy did not parse)")
    if v and v.fixed_repo_matches > 0:
        shown = ", ".join(v.fixed_repo_locations[:5])
        more = f" (+{v.fixed_repo_matches - 5} more)" if v.fixed_repo_matches > 5 else ""
        typer.secho(f"    breadth: also matches {v.fixed_repo_matches} place(s) in the repo AFTER the fix - "
                    f"unfixed variants or a too-broad rule; review: {shown}{more}", fg="yellow")
    elif v and v.fixed_repo_matches == 0:
        typer.echo("    breadth: no matches in the whole repo at the fix commit")
    elif v and v.breadth_note:
        typer.echo(f"    breadth: not checked - {v.breadth_note}")
    if v and v.corpus_matches > 0:
        typer.secho(f"    noise: {v.corpus_matches} match(es) in clean projects, e.g. {v.corpus_locations[0]}",
                    fg="yellow")
    elif v and v.corpus_matches == 0:
        typer.echo(f"    noise: silent on {v.corpus_projects} clean project(s)")
    if r.status == "review":
        typer.secho(f"    needs review: not used by scans or the rule pack until accepted - "
                    f"`aftershock review-rule {r.id} accept` (or `reject`)", fg="yellow")
    if r.explanation:
        typer.echo(f"    {r.explanation}")


def _commit_choice(adv, commit: str | None) -> list:
    """The advisory's fix commits to try: all of them, or the one matching --commit (sha or URL)."""
    if not commit:
        return adv.fix_commits
    from .models import FixCommit
    from .sources import commits_from_urls

    wanted = commit.strip().rstrip("/").lower()
    for c in adv.fix_commits:
        if c.sha.lower().startswith(wanted) or wanted.endswith(c.sha.lower()) or wanted == c.url.lower():
            return [c]
    parsed = commits_from_urls([commit], "manual")
    if parsed:
        return parsed
    if adv.fix_commits and re.fullmatch(r"[0-9a-f]{7,40}", wanted):
        c = adv.fix_commits[0]
        return [FixCommit(c.owner, c.repo, wanted, "manual", c.host)]
    raise typer.BadParameter(f"{commit} is not a fix commit of {adv.id} "
                             "(give a SHA, or a GitHub / GitLab / Bitbucket commit URL)")


@app.command("add-rule")
def add_rule(rule_file: Path = typer.Argument(..., exists=True, dir_okay=False, readable=True),
             vuln_id: str = typer.Option(..., "--advisory", help="Advisory the rule targets"),
             commit: str = typer.Option(None, help="Fix commit SHA or URL to validate against "
                                                   "(default: try each fix commit until one validates)"),
             breadth: bool = typer.Option(None, "--breadth-check/--no-breadth-check",
                                          help="Run the rule over the whole repo at the fix commit")) -> None:
    """Validate a hand-written rule against an advisory's fix and store it (no LLM needed)."""
    import yaml

    from . import github
    from .generate import _normalise_rule, select_files
    from .pipeline import _client, _write_rule_file, breadth_check, settle_review
    from .pipeline import ingest as do_ingest
    from .validate import validate_rule

    settings, store = get_settings(), _store()
    try:
        adv = store.get_advisory(vuln_id) or do_ingest(vuln_id, store, settings)
    except httpx.HTTPError as e:
        typer.secho(f"could not fetch {vuln_id}: {e}", fg="red")
        raise typer.Exit(1)
    if adv is None or not adv.fix_commits:
        typer.secho("advisory or fix commit not found", fg="red")
        raise typer.Exit(1)
    try:
        rule_yaml, rule_id = _normalise_rule(rule_file.read_text(encoding="utf-8"), adv.id, "")
    except (ValueError, yaml.YAMLError) as e:
        typer.secho(f"{rule_file}: {e}", fg="red")
        raise typer.Exit(1)
    langs = yaml.safe_load(rule_yaml)["rules"][0].get("languages", [])
    langs = [langs] if isinstance(langs, str) else list(langs)
    result = used = None
    with _client(settings) as client:
        for fix in _commit_choice(adv, commit):
            try:
                diff = github.fetch_commit_diff(fix, settings.cache_dir, client=client, token=settings.github_token)
            except (httpx.HTTPError, ValueError) as e:
                typer.secho(f"  {fix.url}: could not fetch ({e})", fg="yellow")
                continue
            files = [f for f in select_files(diff) if f.language in langs]
            if not files:
                continue
            result, used = validate_rule(rule_yaml, files), fix
            typer.echo(f"  {fix.url}: {'validated' if result.passed else result.explain()}")
            if result.passed:
                break
    if result is None:
        typer.secho(f"No fix commit changes {'/'.join(langs)} source files.", fg="red")
        raise typer.Exit(1)
    rule = Rule(adv.id, rule_id, langs[0] if langs else "", rule_yaml,
                status="validated" if result.passed else "rejected", validation=result,
                explanation="hand-written", commit_url=used.url if used else "")
    if rule.status == "validated" and (settings.breadth_check if breadth is None else breadth):
        breadth_check(rule, used, settings)
        settle_review(rule)
    store.save_rule(rule)
    if rule.status == "validated":
        _write_rule_file(rule, settings.rules_dir)
    _print_rule(rule)


@app.command()
def rules(status: RuleStatus = typer.Option(None, help="Only rules with this status (superseded: "
                                                     "older versions a newer rule replaced)")) -> None:
    """List generated rules."""
    for r in _store().list_rules():
        if status is None or r.state == status.value:
            _print_rule(r)


@app.command("show-rule")
def show_rule(rule_db_id: int) -> None:
    """Print a rule's YAML."""
    r = _store().get_rule(rule_db_id)
    if not r:
        typer.secho(f"rule #{rule_db_id} not found", fg="red")
        raise typer.Exit(1)
    _print_rule(r)
    typer.echo(r.yaml)


def _scan(targets: list[str], rules_: list[Rule], store: Store | None,
          diff_base: str | None = None) -> tuple[list, int]:
    """Scan each target; returns (non-dismissed findings, number of targets that failed). With
    `diff_base`, only findings a local checkout's branch adds compared with that ref are reported."""
    import subprocess

    from .scan import merge_base, resolve_target, scan_path
    from .semgrep import SemgrepError

    settings = get_settings()
    all_findings, failed = [], 0
    for t in targets:
        try:
            if diff_base and not Path(t).expanduser().exists():
                raise ValueError("--diff-base needs a local git checkout (not owner/repo)")
            path, label = resolve_target(t, settings.cache_dir)
            baseline = merge_base(path, diff_base) if diff_base else None
            found = scan_path(path, label, rules_, store, exclude=[settings.data_dir], baseline=baseline)
        except (ValueError, subprocess.CalledProcessError, SemgrepError) as e:
            typer.secho(f"{t}: scan failed: {e}", fg="red")
            failed += 1
            continue
        dismissed = [f for f in found if f.status == "dismissed"]
        found = [f for f in found if f.status != "dismissed"]  # triage decisions stick
        all_findings += found
        new = sum(1 for f in found if f.id is not None)
        extra = ([f"added since {diff_base} (branch point {baseline[:7]})"] if diff_base
                 else [f"{new} new"] if store is not None else ["not saved"])
        if dismissed:
            extra.append(f"{len(dismissed)} dismissed, hidden")
        typer.echo(f"{label}: {len(found)} finding(s)" + (f" ({', '.join(extra)})" if extra else ""))
        for f in found:
            # "new" = first time seen; otherwise its triage state ("known" = seen before, untriaged)
            tag = ("" if diff_base or store is None else "new" if f.id is not None
                   else ("known" if f.status == "new" else f.status))
            first = f.snippet.strip().splitlines()[0][:100] if f.snippet.strip() else ""
            typer.echo(f"  [{f.advisory_id}] {f.path}:{f.start_line}  " + (f"({tag}) " if tag else "") + first)
    return all_findings, failed


@app.command("scan")
def scan_cmd(targets: list[str] = typer.Argument(None, help="Local dirs/files, owner/repo or owner/repo@ref"),
             targets_file: Path = typer.Option(None, "--targets", exists=True, dir_okay=False, readable=True,
                                               help="File with one target per line ('#' comments), e.g. from "
                                                    "`aftershock discover`"),
             advisory: str = typer.Option(None, help="Only rules for this advisory"),
             sarif: Path = typer.Option(None, help="Also write a SARIF file"),
             fail_on_findings: bool = typer.Option(False, "--fail-on-findings",
                                                   help="Exit 2 if any (non-dismissed) finding is reported"),
             fail_on_new: bool = typer.Option(False, "--fail-on-new",
                                              help="Exit 2 only for findings not seen in an earlier scan"),
             diff_base: str = typer.Option(None, "--diff-base",
                                           help="PR mode: only report findings the current branch adds compared "
                                                "with this ref (e.g. origin/main). Needs a local git checkout."),
             save: bool = typer.Option(None, "--save/--no-save",
                                       help="Store findings for triage (default: yes; no with --diff-base)")) -> None:
    """Scan code with every validated rule (or one advisory's rules).

    With --diff-base only the findings your branch introduces are reported, so a pull request is
    not blamed for problems that were already there. Exit codes: 0 ok, 1 a target could not be
    scanned, 2 findings (with --fail-on-findings / --fail-on-new)."""
    from .watch import load_targets

    targets = list(targets or []) + load_targets(targets_file)
    if not targets:
        typer.secho("Nothing to scan: give targets or --targets FILE.", fg="red")
        raise typer.Exit(1)
    store = _store()
    keep = (diff_base is None) if save is None else save
    rules_ = store.active_rules(advisory_id=advisory)
    if not rules_:
        typer.secho("No validated rules yet - generate one with `aftershock hunt <advisory>` or add your "
                    "own with `aftershock add-rule <rule.yaml> --advisory <id>`.", fg="yellow")
        raise typer.Exit(1)
    findings, failed = _scan(targets, rules_, store if keep else None, diff_base)
    if sarif:
        from .export import findings_to_sarif, write_sarif

        write_sarif(findings_to_sarif(findings, {r.id: r for r in rules_}, _advisory_map(store)), sarif)
        typer.echo(f"SARIF written to {sarif}")
    if failed:
        raise typer.Exit(1)
    if fail_on_findings and findings:
        raise typer.Exit(2)
    # without a stored history (PR mode, --no-save) every reported finding counts as new
    if fail_on_new and (findings if (diff_base or not keep) else any(f.id is not None for f in findings)):
        raise typer.Exit(2)


class FindingStatus(str, Enum):
    new = "new"
    confirmed = "confirmed"
    dismissed = "dismissed"


class RuleStatus(str, Enum):
    validated = "validated"
    review = "review"
    draft = "draft"
    rejected = "rejected"
    superseded = "superseded"


@app.command()
def findings(status: FindingStatus = typer.Option(None, help="Only findings with this status")) -> None:
    """List findings."""
    items = _store().list_findings(status.value if status else None)
    if not items:
        typer.echo("No findings" + (f" with status {status.value}." if status else "."))
    for f in items:
        typer.echo(f"#{f.id} [{f.status}] {f.advisory_id} {f.target}:{f.path}:{f.start_line}")


@app.command()
def triage(finding_id: int, status: FindingStatus = typer.Argument(..., help="New triage status")) -> None:
    """Mark a finding as confirmed / dismissed."""
    status = status.value
    if not _store().set_finding_status(finding_id, status):
        typer.secho("finding not found", fg="red")
        raise typer.Exit(1)
    typer.echo(f"#{finding_id} -> {status}")


@app.command()
def export(out: Path = typer.Option(Path("aftershock-rules.yaml"), help="Rule pack output path"),
           sarif: Path = typer.Option(None, help="Also export all non-dismissed findings as SARIF"),
           merge: bool = typer.Option(False, "--merge", help="Keep the rules already in --out and add or "
                                                             "replace the ones from this database"),
           held: Path = typer.Option(None, help="Also write the rules held for review to this file "
                                                "(always merged with the rules already in it)"),
           seen: Path = typer.Option(None, help="File of rule ids already proposed: they are not added "
                                                "again, and every exported id is recorded in it")) -> None:
    """Export validated rules as a Semgrep rule pack (works with plain `semgrep --config`)."""
    from .export import (
        findings_to_sarif, load_rule_pack, load_seen, write_held_pack, write_rule_pack, write_sarif, write_seen,
    )

    store = _store()
    all_rules = store.list_rules()
    try:
        skip = load_seen(seen) if seen else set()
        n = write_rule_pack(all_rules, _advisory_map(store), out, merge=merge, skip=skip)
        if held:
            h = write_held_pack(all_rules, _advisory_map(store), held, published=out, skip=skip)
        if seen:
            exported = {str(r["id"]) for r in load_rule_pack(out)}
            if held:
                exported |= {str(r["id"]) for r in load_rule_pack(held)}
            write_seen(seen, skip | exported)
    except ValueError as e:
        typer.secho(str(e), fg="red")
        raise typer.Exit(2) from None
    typer.echo(f"{n} validated rule(s) -> {out}")
    if held:
        typer.echo(f"{h} rule(s) held for review -> {held}")
    if sarif:
        write_sarif(findings_to_sarif(store.list_findings(), {r.id: r for r in all_rules}, _advisory_map(store)), sarif)
        typer.echo(f"SARIF -> {sarif}")


@app.command()
def watch(ecosystem: list[str] = typer.Option(["PyPI", "npm"], help="Ecosystems to follow"),
          targets: Path = typer.Option(None, exists=True, dir_okay=False, readable=True,
                                       help="File listing dirs / owner/repo to scan on new rules"),
          interval: int = typer.Option(0, help="Seconds between polls; 0 = run once"),
          limit: int = typer.Option(20, help="Max advisories per ecosystem per poll"),
          max_cost_per_day: float = typer.Option(None, help="USD of Claude usage allowed per UTC day "
                                                            "(default AFTERSHOCK_MAX_DAILY_COST or 5; 0 = no limit)"),
          notify: str = typer.Option(None, help="Slack-compatible webhook URL for new findings "
                                                "(default AFTERSHOCK_NOTIFY_WEBHOOK)"),
          fail_on_new: bool = typer.Option(False, "--fail-on-new",
                                           help="Run once and exit 2 if there are new findings (cron / CI)")) -> None:
    """Follow new OSV advisories: generate rules and scan your targets automatically.

    Spend is capped per UTC day (the watcher resumes the next day), and new findings can be
    sent to a webhook. Exit codes: 0 ok, 1 error, 2 new findings (with --fail-on-new)."""
    from .config import SUPPORTED_ECOSYSTEMS
    from dataclasses import replace

    from .watch import load_targets, notify as send_notification, poll_once

    canonical = {e.lower(): e for e in SUPPORTED_ECOSYSTEMS}
    unknown = [e for e in ecosystem if e.lower() not in canonical]
    if unknown:
        raise typer.BadParameter(f"unsupported ecosystem(s) {unknown}; choose from {list(SUPPORTED_ECOSYSTEMS)}")
    ecosystem = [canonical[e.lower()] for e in ecosystem]
    settings = get_settings()
    if max_cost_per_day is not None:
        if max_cost_per_day < 0:
            raise typer.BadParameter("--max-cost-per-day must be 0 or more")
        settings = replace(settings, max_daily_cost=max_cost_per_day)
    if notify is not None:
        if not notify.startswith("https://"):
            raise typer.BadParameter("--notify must be an https:// webhook URL")
        settings = replace(settings, notify_webhook=notify)
    if fail_on_new:
        interval = 0
    store, llm = _store(), _llm()
    target_list = load_targets(targets)
    any_new = False
    while True:
        try:
            rep = poll_once(store, settings, llm, ecosystem, target_list, limit)
            any_new |= bool(rep.new_findings)
            typer.echo(f"advisories={rep.advisories_seen} validated_rules={rep.rules_validated} "
                       f"new_findings={len(rep.new_findings)} spent=~${rep.spent_usd:.2f}"
                       + ("  (daily budget reached)" if rep.budget_exhausted else ""))
            if settings.notify_webhook and (rep.new_findings or rep.budget_exhausted):
                send_notification(settings.notify_webhook, rep, _advisory_map(store))
        except Exception as e:  # e.g. OSV unreachable; keep the long-running watcher alive
            if interval <= 0:
                typer.secho(f"watch failed: {e}", fg="red")
                raise typer.Exit(1) from None
            logging.getLogger("aftershock").warning("poll failed: %s", e)
        if interval <= 0:
            break
        time.sleep(interval)
    if fail_on_new and any_new:
        raise typer.Exit(2)


@app.command()
def bench(seeds: Path = typer.Argument(..., exists=True, dir_okay=False, readable=True,
                                       help="File with one advisory id per line ('#' comments ok)"),
          noise: bool = typer.Option(False, "--noise", help="Also run the new rules over the clean "
                                                            "corpus and report how many stay silent"),
          corpus: Path = typer.Option(None, exists=True, dir_okay=False, readable=True,
                                      help="Corpus file for --noise (default: built-in list)")) -> None:
    """Measure rule yield, repair gain, token cost and (with --noise) precision on clean code."""
    from .llm import LLMError
    from .pipeline import hunt as do_hunt
    from .pipeline import ingest as do_ingest
    from .semgrep import SemgrepError
    from .watch import load_targets

    settings, store, llm = get_settings(), _store(), _llm()
    ids = [line.split()[0] for line in load_targets(seeds)]  # allow trailing "# comment"
    validated = repaired = attempted = review = 0
    produced: list = []
    for vid in ids:
        try:
            adv = do_ingest(vid, store, settings)
        except (httpx.HTTPError, ValueError) as e:
            typer.secho(f"{vid:<24} could not fetch: {e}", fg="red")
            continue
        if not adv or not adv.fix_commits:
            typer.echo(f"{vid:<24} skipped (no fix commit)")
            continue
        attempted += 1
        try:
            rules_ = do_hunt(adv, store, settings, llm)
        except (LLMError, SemgrepError, httpx.HTTPError, ValueError) as e:
            typer.secho(f"{vid:<24} error: {e}", fg="red")
            continue
        ok = [r for r in rules_ if r.status in ("validated", "review")]
        produced += ok
        validated += bool(ok)
        review += any(r.status == "review" for r in ok)
        repaired += any(r.rounds > 1 for r in ok)
        status = f"validated in {ok[0].rounds} round(s)" if ok else "no valid rule"
        if ok and any(r.status == "review" for r in ok):
            status += " - needs review (may be broad)"
        typer.echo(f"{vid:<24} {status}")
    if attempted:
        typer.echo(f"\nyield: {validated}/{attempted} ({validated / attempted:.0%})   "
                   f"needed repair: {repaired}   need review: {review}   {_token_line(llm)}")
    if noise and produced:
        from .corpus import apply_noise, load_corpus, noise_check

        rep = noise_check(produced, load_corpus(corpus), settings)
        apply_noise(store, produced, rep)
        silent = sum(1 for r in produced if rep.count(r.id) == 0)
        typer.echo(f"clean corpus ({len(rep.scanned)} projects): {silent}/{len(produced)} rules silent")
        for r in produced:
            if rep.count(r.id):
                typer.secho(f"  rule #{r.id} {r.rule_id}: {rep.count(r.id)} match(es), e.g. {rep.matches[r.id][0]}",
                            fg="yellow")
        for entry, why in rep.errors.items():
            typer.secho(f"  skipped {entry}: {why}", fg="yellow")


@app.command("noise-check")
def noise_check_cmd(corpus: Path = typer.Option(None, exists=True, dir_okay=False, readable=True,
                                                help="File with owner/repo@tag lines (default: built-in list "
                                                     "of popular, well-maintained projects)"),
                    advisory: str = typer.Option(None, help="Only rules for this advisory"),
                    include_review: bool = typer.Option(True, "--include-review/--active-only",
                                                        help="Also check rules that wait for review"),
                    report_only: bool = typer.Option(False, "--report-only",
                                                     help="Only report; don't hold noisy rules for review"),
                    all_files: bool = typer.Option(False, "--all-files",
                                                   help="Also count matches in tests, examples, docs, "
                                                        "vendored and built code")) -> None:
    """Run rules over clean, popular projects: matches there usually mean a rule is too broad.

    Active rules that newly match clean code are held as "needs review" (not used by scans or the
    rule pack until you accept them), unless --report-only. Exit codes: 0 every rule stayed
    silent, 1 error, 2 some rule matched clean code."""
    from .corpus import apply_noise, load_corpus, noise_check

    settings, store = get_settings(), _store()
    statuses = ("validated", "review") if include_review else ("validated",)
    rules_ = [r for r in store.list_rules(advisory_id=advisory) if r.status in statuses and r.superseded_by is None]
    if not rules_:
        typer.secho("No rules to check.", fg="yellow")
        raise typer.Exit(1)
    entries = load_corpus(corpus)
    typer.echo(f"Checking {len(rules_)} rule(s) against {len(entries)} project(s)...")
    report = noise_check(rules_, entries, settings, skip_defaults=not all_files)
    for entry, why in report.errors.items():
        typer.secho(f"  skipped {entry}: {why}", fg="yellow")
    if not report.scanned:
        typer.secho("No corpus project could be checked.", fg="red")
        raise typer.Exit(1)
    released: list = []
    held = {r.id for r in apply_noise(store, rules_, report, hold=not report_only, released=released)}
    for r in released:
        typer.secho(f"[released] rule #{r.id} {r.rule_id}: no longer matches clean library code - back in use",
                    fg="green")
    noisy = [r for r in rules_ if report.count(r.id)]
    for r in rules_:
        n = report.count(r.id)
        if n:
            typer.secho(f"[noisy] rule #{r.id} {r.rule_id}: {n} match(es) in clean code"
                        + (" - now held for review" if r.id in held else ""), fg="yellow")
            for loc in report.matches[r.id][:5]:
                typer.echo(f"    {loc}")
            if n > 5:
                typer.echo(f"    (+{n - 5} more)")
    typer.echo(f"{len(rules_) - len(noisy)}/{len(rules_)} rule(s) stayed silent on "
               f"{len(report.scanned)} clean project(s).")
    if report.ignored:
        typer.echo(f"({report.ignored} match(es) in tests, examples, docs, vendored or built code not counted; "
                   "--all-files counts them)")
    if noisy:
        if held:
            typer.echo(f"{len(held)} rule(s) held for review: scans and the rule pack skip them until you run "
                       "`aftershock review-rule <id> accept` (or `reject`).")
        else:
            typer.echo("Review noisy rules before relying on them: `aftershock review-rule <id> reject` retires one.")
        raise typer.Exit(2)


class ReviewDecision(str, Enum):
    accept = "accept"
    reject = "reject"


@app.command("review-rule")
def review_rule(rule_db_id: int = typer.Argument(..., help="Rule number (see `aftershock rules`)"),
                decision: ReviewDecision = typer.Argument(..., help="accept: use it in scans and the "
                                                                    "rule pack; reject: retire it")) -> None:
    """Accept or reject a rule (e.g. one the breadth check flagged as possibly too broad).

    Accepting an older, replaced version restores it: it becomes the active version again and the
    version that replaced it is marked superseded."""
    store = _store()
    rule = store.get_rule(rule_db_id)
    if rule is None:
        typer.secho(f"rule #{rule_db_id} not found", fg="red")
        raise typer.Exit(1)
    try:
        store.set_rule_status(rule_db_id, "validated" if decision is ReviewDecision.accept else "rejected")
    except ValueError as e:
        typer.secho(str(e), fg="red")
        raise typer.Exit(1) from None
    rule = store.get_rule(rule_db_id)
    if rule.status == "validated":
        from .pipeline import _write_rule_file

        _write_rule_file(rule, get_settings().rules_dir)
    _print_rule(rule)


@app.command("replace-rule")
def replace_rule(old: int = typer.Argument(..., help="Rule number of the version to retire"),
                 new: int = typer.Option(..., "--with", help="Rule number of the active rule that replaces it")) -> None:
    """Record that one rule replaces another for the same advisory, e.g. a regenerated rule that got a
    different rule id. Versions with the same rule id are linked automatically. Undo it by restoring
    the old version: `aftershock review-rule OLD accept`."""
    store = _store()
    try:
        store.replace_rule(old, new)
    except ValueError as e:
        typer.secho(str(e), fg="red")
        raise typer.Exit(1) from None
    typer.secho(f"Rule #{old} is now superseded by #{new}; scans and the rule pack use #{new}.", fg="green")


@app.command()
def serve(host: str = "127.0.0.1", port: int = 8000,
          allow_no_login: bool = typer.Option(False, "--allow-no-login",
                                              help="Serve on a network address even with no accounts (not recommended)"),
          trust_proxy: str = typer.Option(None, "--trust-proxy",
                                           help="IP address of your https reverse proxy, if it is not on this "
                                                "computer: its X-Forwarded-For / -Proto headers are then used, so "
                                                "sign-in throttling sees real clients and cookies are Secure")) -> None:
    """Start the triage dashboard.

    On this computer only (the default) it asks for a sign-in once an account exists. To share it
    with a team (--host 0.0.0.0), first create accounts with `aftershock user add`."""
    try:
        import uvicorn

        from .web.app import create_app
    except ImportError:
        typer.secho("The dashboard needs the web extra: pip install 'aftershock-sec[web]'", fg="red")
        raise typer.Exit(1)
    # Forwarded headers are believed only from this computer (a local proxy) or --trust-proxy.
    if trust_proxy:
        import ipaddress

        try:
            ipaddress.ip_network(trust_proxy, strict=False)
        except ValueError:
            typer.secho(f"--trust-proxy needs an IP address or network (got {trust_proxy!r}); trusting "
                        "everyone would let any client fake its address", fg="red")
            raise typer.Exit(1) from None
    proxies = "127.0.0.1" + (f",{trust_proxy}" if trust_proxy else "")
    allowed, require_login = None, None  # localhost names only (blocks DNS rebinding); login once accounts exist
    if host not in ("127.0.0.1", "localhost", "::1"):
        users = _store().count_users()
        if not users and not allow_no_login:
            typer.secho(f"Refusing to serve on {host}: anyone on your network could read and change findings.\n"
                        "Create an account first:  aftershock user add <name>\n"
                        "(or pass --allow-no-login if this network is trusted)", fg="red")
            raise typer.Exit(1)
        if users:
            require_login = True  # stays locked even if every account is later removed
            typer.secho(f"Sign-in required ({users} account(s)). Passwords travel unencrypted over plain http: "
                        "put the dashboard behind an https reverse proxy before using it beyond a trusted network.",
                        fg="yellow")
        else:
            typer.secho(f"warning: serving on {host} with no sign-in; anyone who can reach it can change findings",
                        fg="yellow")
        allowed = ["*"]
    import socket

    try:
        with socket.socket(socket.AF_INET6 if ":" in host else socket.AF_INET) as probe:
            probe.bind((host, port))
    except OSError as e:
        import errno

        if e.errno == errno.EADDRINUSE or getattr(e, "winerror", None) == 10048:
            typer.secho(f"Port {port} on {host} is already in use (another `aftershock serve`?). "
                        f"Try `aftershock serve --port {port + 1}`.", fg="red")
        else:
            typer.secho(f"Cannot listen on {host}:{port}: {e.strerror or e}. Try another --port "
                        "(ports below 1024 usually need administrator rights).", fg="red")
        raise typer.Exit(1) from None
    typer.echo(f"Dashboard: http://{'[' + host + ']' if ':' in host else host}:{port}/  (Ctrl+C to stop)")
    uvicorn.run(create_app(allowed_hosts=allowed, require_login=require_login), host=host, port=port,
                log_level="warning", proxy_headers=True, forwarded_allow_ips=proxies)


user_app = typer.Typer(help="Dashboard accounts (once one exists, the dashboard asks for a sign-in).",
                       no_args_is_help=True)
app.add_typer(user_app, name="user")


def _read_new_password(from_stdin: bool, username: str = "") -> str:
    from .auth import check_password

    if from_stdin:
        password = sys.stdin.readline().rstrip("\r\n")
    else:
        password = typer.prompt("Password", hide_input=True)
        if typer.prompt("Repeat password", hide_input=True) != password:
            typer.secho("The passwords do not match.", fg="red")
            raise typer.Exit(1)
    try:
        return check_password(password, username)
    except ValueError as e:
        typer.secho(str(e), fg="red")
        raise typer.Exit(1) from None


class Role(str, Enum):
    viewer = "viewer"
    triager = "triager"
    admin = "admin"


ROLE_HELP = ("viewer: read and export; triager: also confirm / dismiss findings; admin: also accept, "
             "retire and restore rules")


@user_app.command("add")
def user_add(name: str,
             role: Role = typer.Option(None, "--role", help=f"{ROLE_HELP}. Default: admin for the first "
                                                            "account, viewer for the others"),
             password_stdin: bool = typer.Option(False, "--password-stdin", help="Read the password from stdin (scripts)")) -> None:
    """Create a dashboard account (asks for a password: at least 15 characters; a few words work well)."""
    from .auth import check_username, hash_password

    try:
        name = check_username(name)
    except ValueError as e:
        typer.secho(str(e), fg="red")
        raise typer.Exit(1) from None
    store = _store()
    if store.get_user(name) is not None:
        typer.secho(f"Account {name!r} already exists (change its password with `aftershock user passwd {name}`).",
                    fg="red")
        raise typer.Exit(1)
    first = store.count_users() == 0
    chosen = role.value if role else ("admin" if first else "viewer")  # least privilege after the first
    try:
        store.add_user(name, hash_password(_read_new_password(password_stdin, name)), role=chosen)
    except ValueError as e:
        typer.secho(str(e), fg="red")
        raise typer.Exit(1) from None
    typer.secho(f"Created account {name} ({chosen}).", fg="green")
    if not role and not first:
        typer.echo(f"Change the role with `aftershock user role {name} triager` (or admin).")
    if first:
        typer.echo("The dashboard now asks for a sign-in (restart `aftershock serve` if it is running on a network address).")


@user_app.command("passwd")
def user_passwd(name: str,
                password_stdin: bool = typer.Option(False, "--password-stdin", help="Read the password from stdin")) -> None:
    """Set a new password for an account (signs it out everywhere)."""
    from .auth import hash_password

    store = _store()
    if store.get_user(name) is None:
        typer.secho(f"No account {name!r}.", fg="red")
        raise typer.Exit(1)
    store.set_password(name, hash_password(_read_new_password(password_stdin, name)))
    typer.secho(f"Password changed for {name}; their sessions were signed out.", fg="green")


@user_app.command("role")
def user_role(name: str, role: Role = typer.Argument(..., help=ROLE_HELP)) -> None:
    """Change an account's role. Open sessions get the new role on their next request."""
    store = _store()
    user = store.get_user(name)
    if user is None:
        typer.secho(f"No account {name!r}.", fg="red")
        raise typer.Exit(1)
    if user["role"] == "admin" and role is not Role.admin and \
            sum(u["role"] == "admin" for u in store.list_users()) == 1:
        typer.secho("Note: no admin account will be left; only the CLI can then accept or retire rules.",
                    fg="yellow")
    store.set_role(name, role.value)
    typer.secho(f"{name} is now {role.value}.", fg="green")


@user_app.command("remove")
def user_remove(name: str, yes: bool = typer.Option(False, "--yes", "-y", help="Do not ask for confirmation")) -> None:
    """Delete an account and sign it out."""
    store = _store()
    if store.get_user(name) is None:
        typer.secho(f"No account {name!r}.", fg="red")
        raise typer.Exit(1)
    last = store.count_users() == 1
    if not yes:
        warn = " It is the last account: a dashboard on this computer will no longer ask for a sign-in." if last else ""
        typer.confirm(f"Delete account {name}?{warn}", abort=True)
    store.remove_user(name)
    typer.secho(f"Deleted account {name}.", fg="green")


@user_app.command("list")
def user_list() -> None:
    """Show the dashboard accounts."""
    users = _store().list_users()
    if not users:
        typer.echo("No accounts: the dashboard does not ask for a sign-in (and refuses network addresses).")
        return
    for u in users:
        last = u["last_login_at"] or "never"
        typer.echo(f"  {u['username']:<24} {u['role']:<8} created {u['created_at']}  last sign-in {last}")


def _check(ok: bool | None, label: str, detail: str = "") -> None:
    mark, colour = {True: ("ok  ", "green"), False: ("FAIL", "red"), None: ("warn", "yellow")}[ok]
    typer.secho(f"  [{mark}] {label}" + (f"  {detail}" if detail else ""), fg=colour)


@app.command()
def doctor(offline: bool = typer.Option(False, "--offline", help="Skip the checks that need the network.")) -> None:
    """Check the setup: env files, Semgrep, git, data dir, API key, GitHub. Never prints secrets."""
    import os
    import shutil
    import subprocess

    from .config import env_file_candidates
    from .semgrep import SemgrepError, semgrep_binary

    settings = get_settings()
    failed = False
    typer.echo("Configuration")
    loaded = load_env_files()
    for path in env_file_candidates():
        if path in loaded:
            _check(True, f"env file {path}", "loaded")
        else:
            typer.echo(f"  [ -- ] env file {path}  (not present, optional)")
    if not loaded:
        _check(None, "no .env file loaded", "copy .env.example to .env to configure Aftershock")
    typer.echo(f"  data dir   {settings.data_dir}")
    typer.echo(f"  model      {settings.model}   repair rounds {settings.max_repair_rounds}")

    typer.echo("Tools")
    try:
        exe = semgrep_binary()
        out = subprocess.run([exe, "--version"], capture_output=True, text=True, timeout=120)
        _check(out.returncode == 0, "semgrep", f"{out.stdout.strip()} ({exe})")
        failed |= out.returncode != 0
    except (SemgrepError, OSError, subprocess.TimeoutExpired) as e:
        _check(False, "semgrep", str(e))
        failed = True
    git = shutil.which("git")
    _check(bool(git), "git", git or "not on PATH (needed to scan owner/repo targets)")
    failed |= not git
    try:
        probe = settings.data_dir / ".write-test"
        probe.write_text("ok", encoding="utf-8")
        probe.unlink()
        _check(True, "data dir is writable")
    except OSError as e:
        _check(False, "data dir is writable", str(e))
        failed = True
    try:
        import fastapi  # noqa: F401
        import uvicorn  # noqa: F401
        _check(True, "dashboard extra installed")
    except ImportError:
        _check(None, "dashboard extra installed", "pip install 'aftershock-sec[web]' to use `serve`")

    typer.echo("Credentials")
    key = os.environ.get("ANTHROPIC_API_KEY", "")
    if not key:
        _check(None, "ANTHROPIC_API_KEY", "not set: `hunt`, `watch` and `bench` need it (add-rule/scan don't)")
    elif offline:
        _check(True, "ANTHROPIC_API_KEY", "set (not verified: --offline)")
    else:
        import anthropic

        try:
            anthropic.Anthropic().models.retrieve(settings.model)
            _check(True, "ANTHROPIC_API_KEY", f"valid; model {settings.model} is available")
        except anthropic.AuthenticationError:
            _check(False, "ANTHROPIC_API_KEY", "rejected by the API (check for a typo or a revoked key)")
            failed = True
        except anthropic.NotFoundError:
            _check(False, "AFTERSHOCK_MODEL", f"{settings.model} is not available to this key")
            failed = True
        except anthropic.APIError as e:
            _check(None, "ANTHROPIC_API_KEY", f"could not verify: {type(e).__name__}")
    budget = f"${settings.max_daily_cost:g}/day" if settings.max_daily_cost else "no limit"
    _check(True if settings.max_daily_cost else None, "watcher budget", budget)
    _check(True if settings.notify_webhook else None, "AFTERSHOCK_NOTIFY_WEBHOOK",
           "set (not shown)" if settings.notify_webhook else "not set (optional; watcher prints results only)")
    if settings.github_token:
        _check(True, "GITHUB_TOKEN", "set (optional; used only as an API fallback)")
    else:
        _check(None, "GITHUB_TOKEN", "not set (optional)")
    if failed:
        typer.secho("Some required checks failed.", fg="red")
        raise typer.Exit(1)
    typer.secho("Ready.", fg="green")


if __name__ == "__main__":
    app()
