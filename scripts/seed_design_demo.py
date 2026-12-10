"""Seed a throwaway Aftershock home with data that exercises every dashboard state.

Used to look at the UI while changing it (see docs/DESIGN.md, "Checking a change"):

    python scripts/seed_design_demo.py .aftershock/design-demo
    AFTERSHOCK_HOME=.aftershock/design-demo aftershock serve --port 8766

The data is invented. It covers each severity, rule status and finding status, plus very long
strings, so a screen can be checked sparse, dense and under stress. No accounts are created, so
the dashboard opens without a sign-in on localhost. Pass --empty for a home with no data at all
(the empty states).
"""

from __future__ import annotations

import json
import shutil
import sys
from datetime import UTC, datetime
from pathlib import Path

from aftershock.db import Store
from aftershock.models import Advisory, Finding, FixCommit, Rule, ValidationResult

SHA = "67c4b2cc98ae87cf1fa7df4f97fd81b40c79b895"

RULE_YAML = """\
rules:
  - id: {rule_id}
    languages: [{language}]
    severity: ERROR
    message: >-
      Request-controlled value reaches a filesystem or shell sink without normalisation.
    patterns:
      - pattern: os.path.join($BASE, $USER_INPUT)
      - pattern-not-inside: |
          $USER_INPUT = os.path.normpath(...)
          ...
"""

# Same shape as the explanations Claude writes: "summary: source=...; sink=...; fix=..."
EXPLANATION = (
    "The handler joins a request-controlled path onto a base directory without normalising it, "
    "so .. segments escape the directory: source=request.args in a route handler; "
    "sink=os.path.join followed by open or send_file; "
    "fix=resolving the path and checking it stays under the base directory"
)

CODE = [
    "@app.route('/files')",
    "def serve():",
    "    base = current_app.config['UPLOADS']",
    "    path = os.path.join(base, request.args['name'])",
    "    return send_file(path)",
    "",
    "",
]

ADVISORIES = [
    ("GHSA-xc3p-ff3m-f46v", "Directory traversal in Flask-CORS", "PyPI", "flask-cors", "CRITICAL", ["CWE-22"]),
    ("GHSA-9wx4-h78v-vm56", "Session cookie accepted after logout in requests-toolbelt adapters", "PyPI",
     "requests-toolbelt", "HIGH", ["CWE-613"]),
    ("GHSA-4r6h-8v6p-xvw6", "Prototype pollution in deep-merge helper", "npm", "lodash.mergewith", "MODERATE",
     ["CWE-1321"]),
    ("GHSA-j8r2-6x86-q33q", "Unintended proxy credential forwarding on redirect", "PyPI", "requests", "LOW",
     ["CWE-200"]),
    ("PYSEC-2022-304", "A-very-long-advisory-summary-without-natural-break-points-"
     "that-keeps-going-to-check-how-headings-tables-and-breadcrumbs-wrap-under-stress", "PyPI",
     "an-unusually-long-package-name-for-layout-stress-testing", "", ["CWE-79", "CWE-116", "CWE-20"]),
]


def _validation(kind: str) -> ValidationResult:
    if kind == "pass":
        return ValidationResult(syntax_ok=True, matches_before=2, matches_after=0, matches_mutant=1,
                                pre_locations=["flask_cors/core.py:71", "flask_cors/extension.py:188"],
                                fixed_repo_matches=0, corpus_matches=0, corpus_projects=12)
    if kind == "broad":
        return ValidationResult(syntax_ok=True, matches_before=3, matches_after=0, matches_mutant=2,
                                pre_locations=["lib/merge.js:14", "lib/merge.js:52", "lib/defaults.js:9"],
                                fixed_repo_matches=4,
                                fixed_repo_locations=["src/a/handlers.py:12", "src/b/handlers.py:40",
                                                      "src/c/very/deeply/nested/module/handlers.py:1204"],
                                corpus_matches=7, corpus_projects=12,
                                corpus_locations=["django/django: django/views/static.py:44"])
    return ValidationResult(syntax_ok=True, matches_before=0, matches_after=0, matches_mutant=0,
                            mutant_checked=False,
                            target_error="2 files could not be parsed (syntax error at line 1)")


def seed(home: Path, empty: bool = False) -> None:
    if home.exists():
        shutil.rmtree(home)
    home.mkdir(parents=True)
    store = Store(home / "aftershock.db")
    if empty:
        store.close()
        return

    for adv_id, summary, eco, package, severity, cwes in ADVISORIES:
        store.save_advisory(Advisory(
            id=adv_id, aliases=["CVE-2020-25032"], summary=summary, ecosystem=eco, package=package,
            cwe_ids=cwes, severity=severity, modified="2024-01-01T00:00:00Z",
            details="Longer description of the vulnerable behaviour and the conditions that trigger it.",
            fix_commits=[FixCommit(owner="corydolphin", repo="flask-cors", sha=SHA)],
        ))

    def rule(adv: str, rule_id: str, status: str, kind: str | None, language: str = "python") -> int:
        return store.save_rule(Rule(
            advisory_id=adv, rule_id=rule_id, language=language,
            yaml=RULE_YAML.format(rule_id=rule_id, language=language), status=status, rounds=2,
            explanation=EXPLANATION, validation=_validation(kind) if kind else None,
            commit_url=f"https://github.com/corydolphin/flask-cors/commit/{SHA}",
        ))

    rule(ADVISORIES[0][0], "flask-cors-path-traversal", "validated", "pass")  # v1: superseded by the next one
    active = rule(ADVISORIES[0][0], "flask-cors-path-traversal", "validated", "pass")
    second = rule(ADVISORIES[1][0], "requests-toolbelt-session-reuse-after-logout", "validated", "pass")
    review = rule(ADVISORIES[2][0], "lodash-mergewith-prototype-pollution", "review", "broad", "javascript")
    rule(ADVISORIES[3][0], "requests-proxy-credential-forwarding", "rejected", "fail")
    rule(ADVISORIES[3][0], "requests-proxy-credential-forwarding-v2", "rejected", "pass")
    rule(ADVISORIES[4][0], "a-very-long-rule-identifier-without-break-points-to-check-wrapping-in-"
                           "tables-headings-and-the-rail", "draft", None)

    n = 0
    for target in ("acme/webapp", "acme/billing-service", "an-org-with-a-long-name/a-repository-with-a-long-name"):
        for rule_db_id, adv in ((active, ADVISORIES[0][0]), (second, ADVISORIES[1][0]), (review, ADVISORIES[2][0])):
            for i in range(3):
                n += 1
                line = 42 + i * 7
                store.save_finding(Finding(
                    rule_db_id=rule_db_id, advisory_id=adv, target=target,
                    path=f"app/views/{'deeply/nested/' * (n % 3)}handlers_{n}.py",
                    start_line=line, end_line=line + (n % 2),
                    snippet="path = os.path.join(base, request.args['name'])  # " + "x" * (20 * (n % 4)),
                    context=json.dumps({"start": line - 3, "lines": CODE}),
                ))
    for finding_id, status in ((2, "confirmed"), (5, "confirmed"), (8, "dismissed"), (11, "dismissed")):
        store.set_finding_status(finding_id, status, "maya")

    today = datetime.now(UTC).strftime("%Y-%m-%d")
    store.set_kv("watch:PyPI", "2024-01-01T00:00:00Z")
    store.set_kv("watch:npm", "2024-01-01T00:00:00Z")
    store.set_kv(f"spend:usd:{today}", "1.85")
    store.close()


if __name__ == "__main__":
    args = [a for a in sys.argv[1:] if not a.startswith("--")]
    if len(args) != 1:
        sys.exit("usage: python scripts/seed_design_demo.py <home-dir> [--empty]")
    seed(Path(args[0]), empty="--empty" in sys.argv)
    print(f"Seeded {args[0]}")
