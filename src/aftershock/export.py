"""Export validated rules as a Semgrep rule pack, and findings as SARIF 2.1.0."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
from urllib.parse import urlsplit

import yaml

from aftershock import __version__
from aftershock.models import Advisory, Finding, Rule
from aftershock.semgrep import check_rule_policy

SARIF_SCHEMA = "https://json.schemastore.org/sarif-2.1.0.json"
INFORMATION_URI = "https://github.com/Mohith-c7/Aftershock"
OSV_URL = "https://osv.dev/vulnerability/{}"

# Reference links an LLM-written rule may carry into the pack; anything else is dropped (links in
# a shared rule pack are clicked by other people, so they must point at well-known sources).
TRUSTED_REFERENCE_HOSTS = (
    "github.com", "osv.dev", "nvd.nist.gov", "cve.org", "www.cve.org", "cwe.mitre.org",
    "owasp.org", "cheatsheetseries.owasp.org", "security.snyk.io", "pypi.org", "www.npmjs.com",
)


def _trusted_reference(url: object) -> bool:
    if not isinstance(url, str):
        return False
    parts = urlsplit(url.strip())
    host = (parts.hostname or "").lower()
    return parts.scheme == "https" and any(host == h or host.endswith("." + h) for h in TRUSTED_REFERENCE_HOSTS)


_SEVERITY_LEVELS = {
    "CRITICAL": "error",
    "HIGH": "error",
    "MODERATE": "warning",
    "MEDIUM": "warning",
    "LOW": "note",
}


def pack_rule_id(advisory_id: str, original_id: str) -> str:
    """Stable, globally unique rule id used in the pack and in SARIF."""
    return f"aftershock.{advisory_id.lower()}.{original_id}"


def osv_link(advisory_id: str) -> str:
    """Link to the advisory on osv.dev."""
    return OSV_URL.format(advisory_id)


def normalize_cwe(cwe: str) -> str:
    """Normalize '22', 'cwe-22' or 'CWE-22' to the Semgrep convention 'CWE-22'."""
    cwe = cwe.strip().upper()
    return cwe if cwe.startswith("CWE-") else f"CWE-{cwe}"


def severity_level(severity: str) -> str:
    """Map an advisory severity label to a SARIF level (default: error)."""
    return _SEVERITY_LEVELS.get(severity.strip().upper(), "error")


def _validation_meta(rule: Rule) -> dict:
    v = rule.validation
    if v is None:
        return {"before": None, "after": None, "mutant": None}
    return {"before": v.matches_before, "after": v.matches_after, "mutant": v.matches_mutant}


def _as_list(value: object) -> list:
    """Metadata values may be a scalar or a list; always return a new list."""
    if value is None or value == "":
        return []
    return list(value) if isinstance(value, list) else [value]


def _enrich(sem_rule: dict, rule: Rule, advisory: Advisory | None) -> dict:
    """Return a copy of one Semgrep rule dict with a pack id and Aftershock metadata."""
    out = dict(sem_rule)
    original_id = str(sem_rule.get("id") or rule.rule_id)
    out["id"] = pack_rule_id(rule.advisory_id, original_id)
    adv = advisory or Advisory(id=rule.advisory_id)
    commit_urls = [c.url for c in adv.fix_commits]
    meta = dict(sem_rule.get("metadata") or {})
    meta["aftershock"] = {
        "advisory": adv.id,
        "aliases": list(adv.aliases),
        "package": adv.package,
        "ecosystem": adv.ecosystem,
        "fix_commits": commit_urls,
        "validation": _validation_meta(rule),
    }
    cwes: list[str] = []
    for cwe in [*_as_list(meta.get("cwe")), *adv.cwe_ids]:
        norm = normalize_cwe(str(cwe).split(":")[0])  # "CWE-22: Path Traversal" -> "CWE-22"
        if norm not in cwes:
            cwes.append(norm)
    meta["cwe"] = cwes
    refs = [r.strip() for r in _as_list(meta.get("references")) if _trusted_reference(r)]
    for ref in [osv_link(adv.id), *commit_urls]:
        if ref not in refs:
            refs.append(ref)
    meta["references"] = refs
    meta.setdefault("confidence", "MEDIUM")
    meta.setdefault("category", "security")
    out["metadata"] = meta
    return out


def _rule_sort_key(rule: Rule) -> tuple[str, str, int]:
    # Newest rule first within the same id, so a re-generated rule replaces the older one.
    return (rule.advisory_id, rule.rule_id, -(rule.id or 0))


def _policy_ok(sem_rule: dict) -> bool:
    try:
        check_rule_policy(sem_rule)
    except ValueError:
        return False  # never ship a rule that fetches remote configs or reads non-source files
    return True


def load_rule_pack(path: Path) -> list[dict]:
    """The rules of an existing pack file; an empty list when the file does not exist."""
    path = Path(path)
    if not path.exists():
        return []
    data = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
    rules = data.get("rules") if isinstance(data, dict) else None
    if not isinstance(rules, list) or not all(isinstance(r, dict) and r.get("id") for r in rules):
        raise ValueError(f"{path} is not a Semgrep rule pack (expected a `rules:` list with ids)")
    return rules


def pack_rules(rules: list[Rule], advisories: dict[str, Advisory], status: str = "validated",
               base: list[dict] | None = None, skip: set[str] | frozenset[str] = frozenset()) -> list[dict]:
    """Pack-ready rule dicts for every rule with `status`, on top of the rules of an earlier pack
    (`base`). A rule from the database replaces a base rule with the same pack id, unless its id
    is in `skip` (already proposed once: a person has since kept, changed or removed it). The
    result is sorted by id, so a pack that is regenerated and committed gives small diffs."""
    by_id: dict[str, dict] = {}
    for sem_rule in base or []:
        if _policy_ok(sem_rule):
            by_id[str(sem_rule["id"])] = sem_rule
    fresh: set[str] = set()
    for rule in sorted((r for r in rules if r.status == status and r.superseded_by is None), key=_rule_sort_key):
        config = yaml.safe_load(rule.yaml) or {}
        for sem_rule in config.get("rules") or []:
            if not _policy_ok(sem_rule):
                continue
            enriched = _enrich(sem_rule, rule, advisories.get(rule.advisory_id))
            if enriched["id"] in skip:
                continue
            if enriched["id"] in fresh:
                continue  # an older rule with the same id for the same advisory
            fresh.add(enriched["id"])
            by_id[enriched["id"]] = enriched
    if base is None:
        return list(by_id.values())  # a fresh pack keeps the database order (advisory, rule id)
    return [by_id[k] for k in sorted(by_id)]


def dump_rule_pack(pack: list[dict]) -> str:
    return yaml.safe_dump({"rules": pack}, sort_keys=False, allow_unicode=True)


def build_rule_pack(rules: list[Rule], advisories: dict[str, Advisory]) -> str:
    """Combine all validated rules into one Semgrep config YAML string."""
    return dump_rule_pack(pack_rules(rules, advisories))


def write_rule_pack(rules: list[Rule], advisories: dict[str, Advisory], out_path: Path,
                    merge: bool = False, skip: set[str] | frozenset[str] = frozenset()) -> int:
    """Write the rule pack to `out_path` and return the number of rules in it. With `merge`, the
    rules already in `out_path` are kept and the database's rules are added or replace them.
    Database rules whose pack id is in `skip` are left out."""
    out_path = Path(out_path)
    pack = pack_rules(rules, advisories, base=load_rule_pack(out_path) if merge else None, skip=skip)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(dump_rule_pack(pack), encoding="utf-8")
    return len(pack)


def write_held_pack(rules: list[Rule], advisories: dict[str, Advisory], out_path: Path,
                    published: Path | None = None, skip: set[str] | frozenset[str] = frozenset()) -> int:
    """Write the rules held for review (status `review`) to their own pack, merged with the
    rules already in that file, so a scheduled run never loses them. Rules that have since been
    published in the main pack (`published`) are dropped. Returns the number of held rules; when
    there are none and the file does not exist, nothing is written."""
    out_path = Path(out_path)
    pack = pack_rules(rules, advisories, status="review", base=load_rule_pack(out_path), skip=skip)
    if published is not None:
        live = {str(r["id"]) for r in load_rule_pack(published)}
        pack = [r for r in pack if str(r["id"]) not in live]
    if pack or out_path.exists():
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(dump_rule_pack(pack), encoding="utf-8")
    return len(pack)


def load_seen(path: Path) -> set[str]:
    """Pack ids listed in a "seen" file (one per line, '#' comments allowed); empty if missing."""
    path = Path(path)
    if not path.exists():
        return set()
    lines = path.read_text(encoding="utf-8").splitlines()
    return {ln.strip() for ln in lines if ln.strip() and not ln.strip().startswith("#")}


SEEN_HEADER = ("# Rule ids the rule feed has already proposed. `aftershock export --seen` never adds\n"
               "# these again, so a rule removed in review stays removed. Delete a line to allow it again.\n")


def write_seen(path: Path, ids: set[str]) -> None:
    """Write the "seen" file: a short header, then one pack id per line, sorted."""
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(SEEN_HEADER + "".join(f"{i}\n" for i in sorted(ids)), encoding="utf-8")


def _fingerprint(rule_id: str, path: str, snippet: str) -> str:
    return hashlib.sha256(f"{rule_id}\n{path}\n{snippet}".encode()).hexdigest()


def _descriptor(rule_id: str, rule: Rule, adv: Advisory) -> dict:
    """SARIF reportingDescriptor for one rule."""
    cwes = [normalize_cwe(c) for c in adv.cwe_ids]
    return {
        "id": rule_id,
        "name": rule.rule_id,
        "shortDescription": {"text": adv.summary or adv.id},
        "fullDescription": {"text": rule.explanation or adv.summary or adv.id},
        "helpUri": osv_link(adv.id),
        "defaultConfiguration": {"level": severity_level(adv.severity)},
        "properties": {"tags": ["security", *cwes]},
    }


def findings_to_sarif(
    findings: list[Finding], rules: dict[int, Rule], advisories: dict[str, Advisory]
) -> dict:
    """Convert non-dismissed findings to a SARIF 2.1.0 log with one run."""
    descriptors: list[dict] = []
    index_of: dict[str, int] = {}
    results: list[dict] = []
    # Paths are relative to their scan target. When one log covers several targets, the same
    # relative path can exist in each, so the target becomes part of the fingerprint.
    multi_target = len({f.target for f in findings if f.status != "dismissed"}) > 1
    for f in findings:
        if f.status == "dismissed":
            continue
        rule = rules.get(f.rule_db_id)
        if rule is None:
            continue
        adv = advisories.get(f.advisory_id) or Advisory(id=f.advisory_id)
        rule_id = pack_rule_id(adv.id, rule.rule_id)
        if rule_id not in index_of:
            index_of[rule_id] = len(descriptors)
            descriptors.append(_descriptor(rule_id, rule, adv))
        uri = f.path.replace("\\", "/").lstrip("/")
        results.append(
            {
                "ruleId": rule_id,
                "ruleIndex": index_of[rule_id],
                "level": severity_level(adv.severity),
                "message": {
                    "text": f"Variant of {adv.id} ({adv.package or 'unknown package'}): {adv.summary}"
                },
                "locations": [
                    {
                        "physicalLocation": {
                            "artifactLocation": {"uri": uri},
                            "region": {
                                "startLine": max(f.start_line, 1),
                                "endLine": max(f.end_line, f.start_line, 1),
                                "snippet": {"text": f.snippet},
                            },
                        }
                    }
                ],
                "partialFingerprints": {"aftershock/v1": _fingerprint(
                    rule_id, f"{f.target}::{uri}" if multi_target else uri, f.snippet)},
                "properties": {"target": f.target, "advisory": adv.id},
            }
        )
    return {
        "$schema": SARIF_SCHEMA,
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "Aftershock",
                        "informationUri": INFORMATION_URI,
                        "version": __version__,
                        "rules": descriptors,
                    }
                },
                "results": results,
            }
        ],
    }


def write_sarif(sarif: dict, out_path: Path) -> None:
    """Write a SARIF log as pretty-printed JSON."""
    out_path = Path(out_path)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(json.dumps(sarif, indent=2), encoding="utf-8")
