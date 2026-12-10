# QA Findings — end-to-end run, 2026-12-02

Principal-QA pass over a real end-to-end run on Windows 11, Python 3.12, Semgrep 1.186.0,
model `claude-opus-5-5`, fresh data dir (`AFTERSHOCK_HOME=D:/Aftershock-e2e-data`).

## What was exercised

| Area | Result |
|---|---|
| `doctor` (env file, Semgrep, git, data dir, key + model check) | pass |
| `ingest GHSA-xc3p-ff3m-f46v` (OSV, 2 fix commits, aliases) | pass |
| `hunt` with Claude: rule validated in 1 round (pre 1 / post 0 / renamed 1), 45 s | pass |
| `scan` local folder + `flask-cors@3.0.8` (flagged line 178) + `@3.0.9` (clean), SARIF | pass |
| Re-scan does not duplicate findings | pass |
| `export` pack runs unchanged in plain `semgrep --config` (1 result, 0 errors) | pass |
| CLI error paths: unknown rule/finding/advisory, bad status, bad ecosystem, missing path | mostly pass (see QA-02) |
| Dashboard: overview, advisories, rules, rule detail, findings, filters, confirm, dismiss | pass (see UI items) |
| Dashboard security: cross-site POST → 403, `Origin: null` → 403, foreign Host → 400, bad status → 400, unknown id → 404, `next=` redirect stays local, HTML in query params escaped | pass |
| Dashboard exports: rule pack YAML and SARIF (dismissed finding excluded) | pass |
| `watch` first run (records cursor for PyPI and npm, processes nothing) | pass |

## Findings

Severity: **High** = security or wrong results · **Medium** = broken flow, crash, misleading
output · **Low** = polish.

> **Status: all 18 fixed** (regression tests in `tests/test_qa_fixes.py` and `tests/test_web.py`).
> QA-01 `X-Frame-Options: DENY` + CSP `frame-ancestors 'none'`, nosniff, referrer and no-store
> headers on every response · QA-02 missing files are usage errors · QA-03 status and triage share one
> column right after the advisory, the code snippet sits under its location, ids never wrap · QA-04 HTML error pages · QA-05 token
> line shows total input incl. cache and an estimated cost · QA-06 `(new)` / `(known)` / triage tag
> per finding and `--fail-on-new` · QA-07 breadth check over the whole repo at the fix commit,
> warning in CLI and dashboard · QA-08 rules record their fix commit (DB schema v2, migrated in
> place); rule page shows near-fix, rename coverage, target errors · QA-09 busy port detected with a
> hint · QA-10 SDK request logs only with `-v` · QA-11 4 KB form limit (413) · QA-12 local targets
> labelled `name#hash` · QA-13 id format checked before any request, clearer messages · QA-14 HEAD
> on every page, `/healthz` · QA-15 counts inside the links, `aria-label` · QA-16 internal advisory
> page; rules can be retired / re-enabled (only rules that passed validation) · QA-17 only https
> links on well-known hosts survive export; CWE normalised to a list · QA-18 `pytest -n auto`
> (pytest-xdist) locally and in CI: the offline suite went from 36 min (serial, under load) to ~6 min.
>
> **Upgrade notes.** The database moves to schema v2 automatically on first use (rules created
> earlier show "validated against: not recorded"). Local folders scanned before this change were
> labelled by absolute path; under the new `name#hash` label their findings are reported once more
> as new (triage them again or ignore the old rows). The `INFO HTTP Request` leak came from the
> SDK's `httpx2` logger, which is now quiet unless `-v` is given.

| ID | Sev | Area | Finding | How to reproduce | Suggested fix |
|---|---|---|---|---|---|
| QA-01 | High | Dashboard security | **Clickjacking.** No `X-Frame-Options` / `Content-Security-Policy`. A malicious page can frame `http://127.0.0.1:8000` and trick the user into clicking Confirm/Dismiss; the click comes from the framed page itself, so the same-origin check passes. | `curl -D - http://127.0.0.1:8000/findings` → only `server` and `content-type` headers. | Middleware adding `X-Frame-Options: DENY`, `Content-Security-Policy: default-src 'self'; frame-ancestors 'none'`, `X-Content-Type-Options: nosniff`, `Referrer-Policy: same-origin`. |
| QA-02 | Medium | CLI | Raw Python traceback (`FileNotFoundError`) for a missing input file in `bench <seeds>` and `watch --targets <file>`. | `aftershock bench D:/none.txt` | `typer.Argument/Option(exists=True, dir_okay=False)` like `add-rule`. |
| QA-03 | Medium | Dashboard UI | Findings table overflows at ~800 px: Triage buttons are off-screen behind a horizontal scrollbar; the advisory id wraps onto 4 lines. | Open `/findings` in a narrow window. | `white-space: nowrap` on ids, let the snippet column shrink/wrap, keep Triage visible (or stack per row on small screens). |
| QA-04 | Medium | Dashboard UI | Error pages are raw JSON (`{"detail":"rule not found"}`, a pydantic 422 dump for `/rules/abc`, `{"detail":"Not Found"}`). | Open `/rules/999`, `/rules/abc`, `/nope`. | Exception handlers that render an HTML error page with the normal nav. |
| QA-05 | Medium | CLI / cost | Token line is misleading: `tokens: 4 in / 1089 out, cache read 0 / write 7476` — "4 in" leaves out the 7 476 cached input tokens. No cost estimate. | `aftershock hunt GHSA-xc3p-ff3m-f46v` | Show total input (uncached + cache read + cache write) and an estimated $ cost per run. |
| QA-06 | Medium | CLI / CI | `scan` does not say which findings are new vs already known; a re-scan prints the same "1 finding(s)". `--fail-on-findings` fails on findings already *confirmed* in an earlier run. | Scan the same target twice. | Mark `(new)` / `(known: confirmed)` in output; add `--fail-on-new` (baseline mode, ties to roadmap item 1). |
| QA-07 | Medium | Rule quality | The Claude rule's sinks are broad: any `re.match/re.search/re.fullmatch(…, request.path)` or `fnmatch(request.path, …)` without unquote/normpath is flagged. Likely noisy on real apps that match paths for routing/logging. | Read `aftershock show-rule 1`. | Negative corpus check (roadmap item); surface a "breadth" warning on rules whose sinks are stdlib-generic. |
| QA-08 | Medium | Traceability | Neither `hunt` output nor the rule page says **which fix commit** the rule was validated against (advisory has 2). The rule page also doesn't show the P1 validation details (near-fix count, rename-check coverage, target errors). | `aftershock hunt …`; open `/rules/1`. | Store the commit sha on the rule; show it and the extra validation fields in CLI and dashboard. |
| QA-09 | Medium | Dashboard ops | `serve` on a busy port: uvicorn error, exit code 3, no friendly hint. | Run `aftershock serve --port 8765` twice. | Check the port first; "port 8765 is in use, try --port 8766". |
| QA-10 | Low | Logging | `INFO HTTP Request: GET https://api.anthropic.com/v1/models/...` leaks into `doctor` output despite httpx logging being set to WARNING. | `aftershock doctor` | Find which logger emits it (SDK client created before logging config?) and silence it unless `-v`. |
| QA-11 | Low | Dashboard robustness | No request body size limit: a 20 MB POST to `/findings/{id}/status` is read fully into memory. | `curl -X POST --data-binary @20mb.txt …/findings/1/status` | Reject bodies > 4 KB (form has two short fields). |
| QA-12 | Low | Privacy | Local scan targets are labelled with the absolute path (`C:\Users\HP\AppData\Local\Temp\e2e-app`) in the DB, dashboard and SARIF `properties.target` — leaks user names when SARIF is shared. | `aftershock scan <local dir> --sarif x.sarif` | Default label to the folder name (or repo remote); add `--label`. |
| QA-13 | Low | CLI messages | `ingest notanid` says "not found" (no id-format check); `hunt` for an unknown id says "no advisory or no fix commit" (ambiguous); `findings --status confirmed` with no rows prints nothing; "No validated rules yet - run `aftershock hunt` first." should also mention `add-rule`. | Commands as written. | Validate id format; separate messages; print "No findings."; mention both commands. |
| QA-14 | Low | Dashboard ops | `HEAD /` returns 405 and there is no health endpoint (uptime checks, reverse proxies). | `curl -I http://127.0.0.1:8000/` | Allow HEAD on GET routes; add `/healthz`. |
| QA-15 | Low | Accessibility | Overview count badges sit outside their links, so screen readers announce "draft" without the number. | Inspect `/` accessibility tree. | Put the count inside the link or add `aria-label`. |
| QA-16 | Low | Dashboard | Advisory ids link straight to osv.dev; there is no internal advisory page (fix commits, rules, findings for one advisory). Rules can't be rejected/retired from the UI. | Click an advisory id. | Internal `/advisories/{id}`; rule status actions (ties to roadmap "rule lifecycle"). |
| QA-17 | Low | Export trust | LLM-written `metadata.references` URLs are exported into the rule pack as-is (unverified links). `metadata.cwe` arrives as a string. | `aftershock export`; read the pack. | Keep only references from the advisory + an allowlist of hosts; normalise `cwe` to a list. |
| QA-18 | Low | Test suite | Full offline suite took 36 min locally, two Semgrep calls hit the 300 s timeout when the machine was busy (both pass alone in 16 s). | `pytest -m "not network"` while another Semgrep job runs. | Lower per-test timeouts, share Semgrep results across tests, consider `pytest-xdist`; mark slow tests. |

## Not covered by this run (test next)

- Live `hunt` on a **JavaScript/TypeScript** advisory, and a live advisory that needs the repair loop or ends with no valid rule.
- `watch` processing a real new advisory end to end (only the first-run cursor path was run).
- The GitHub Action (`action.yml`) in a real repository with code scanning.
- NVD fallback for advisories without OSV fix commits.
- Two Aftershock processes using the same database at once (watcher + dashboard).
- Performance on a large repository (scan time, memory).


## Benchmark - 20 real advisories, 2026-12-02

`aftershock bench examples/bench-20.txt` (10 PyPI + 10 npm, picked across bug classes: path
traversal, deserialization, XSS, injection, prototype pollution, ReDoS, sandbox escape), model
`claude-opus-5-5`, breadth check on.

| Result | Value |
|---|---|
| Advisories with a validated rule | **20 / 20** (22 rules: two advisories got a JS and a TS rule) |
| Needed repair rounds | 6 (one needed 4 rounds) |
| Claude cost | ~$3.39 total, ~$0.17 per advisory (471 k input tokens, 77 % of them cache writes; 78 k output) |
| Wall time | 38 min (most of it fetching whole repositories for the breadth check) |
| Flagged as possibly too broad | 3 rules: pyyaml (3 extra matches), langchain (8), bleach (1) |
| Rename check skipped | 3 JS rules (minimist, jsonpath-plus, dompurify): the renamed copy did not parse or nothing was renamed |

Spot checks: the ReDoS rules generalise to a regex *shape* (markdown2) or a code structure
(path-to-regexp), not just the one vulnerable literal. The langchain rule is genuinely broad:
`any($X.startswith($P) for $P in $PS)` matches ordinary code (its breadth hits include CI scripts).

| ID | Sev | Area | Finding | Suggested fix |
|---|---|---|---|---|
| B-01 | Medium | Rule quality | **Fixed.** A rule the breadth check flags is now held as **Needs review**: scans, the watcher and the rule pack ignore it until a person accepts it (`aftershock review-rule ID accept\|reject`, or Accept / Reject on its dashboard page, with Undo). Existing databases move flagged rules to review on upgrade (schema v4); on the benchmark data that is pyyaml, langchain and bleach, and the pack drops from 22 to 19 rules. | - |
| B-02 | Medium | Rule quality | **Fixed.** Root cause: the JS renamer renamed regex flags (`/x/i` became `/x/ph_v7`) and the `$` of template `${`, so the renamed copy did not parse, and one unparseable file cancelled the check for the whole commit. Both renamer bugs are fixed, the check now falls back per file (files that still fail are listed as `mutant_skipped`), and a pass without the rename check is shown as a caveat in the CLI and dashboard. Re-validating the benchmark: minimist, jsonpath-plus and dompurify now get the full check and still pass (one minified bundle skipped). | - |
| B-03 | Low | Benchmark | **Fixed.** `aftershock noise-check` runs rules over 8 popular projects pinned to release tags (requests, flask, httpx, click, axios, moment, jquery, zod; none in the benchmark), and `bench --noise` adds a precision line. On the benchmark rules: 19/22 silent; noisy: ejs (3 matches), express redirect XSS (4), dompurify (2), all in jQuery's bundled test/AMD code or an axios example. The breadth check had not caught these three, and its three flagged rules were silent here: the two checks are complementary. | - |
| B-04 | Low | Performance | **Fixed.** One sparse checkout per repository (`cache/breadth/owner__repo`), reused across commits and rules, with only the rule's language files checked out; repositories over 20 000 source files or 200 MB are skipped with the reason shown on the rule. Live: langchain 21 s with 2 520 files checked out, same 8 matches as before; flask-cors 5 s; pyyaml 5 s. | - |
| B-05 | Low | Rule quality | **Fixed.** `noise-check` (and `bench --noise`) records the result on each rule and holds active rules that newly fire in clean projects as **Needs review**; a rule a person already accepted is not held again on later runs, and `--report-only` keeps the old behaviour. The rule page shows a "Quiet on clean projects" check and the clean-code matches. On the benchmark data the ejs, express and dompurify rules are now held: 6 rules wait for review and the pack has 16. | - |
| B-06 | Low | Corpus | **Fixed.** The noise check no longer counts matches in test, example, docs, bundled third-party or built code (`external/`, `examples/`, `vendor/`, `dist/`, ...; `--all-files` counts them), and a corpus line can exclude more paths (`owner/repo@tag exclude=lib/legacy`). A rule held only for matches that no longer count is released automatically, unless the breadth check also flags it. On the benchmark data: express and dompurify released (all their matches were in jQuery's bundled QUnit / RequireJS and an axios example), ejs stays held on `jquery/src/ajax.js:397`; 4 rules wait for review, the pack has 18. | - |
| B-07 | Low | Test suite | **Fixed (with B-08).** Root cause: Semgrep stops a rule after 5 s per file and then silently returns no matches for that file plus a `Timeout` warning, which Aftershock treated like a parse failure. Under load a renamed copy that timed out made the rename check look skipped, so a rule the test expects to fail passed. Now each file gets 30 s, a timeout triggers one re-run with no per-file limit, and timeouts are never reported as parse errors. Checked live: a file that timed out at a 1 s limit returns all 6 000 matches and no errors. Also hardened while chasing a one-off `noise-check` test failure under `-n auto` that did not reproduce in 3 x 288 loaded runs: each Semgrep run now gets its own log/settings file (parallel runs shared `~/.semgrep`), a Semgrep crash without a rule error is retried once (rule errors are not), and the test prints the command output if it ever fails again. | - |
| B-08 | Low | Test suite | **Fixed:** same cause and fix as B-07. | - |

## Security review (OWASP Top 10 2021/2025, OWASP API Security Top 10 2023)

An independent read-only review of the whole product, done while the dashboard login was added.
Each finding was checked against the code before fixing. No Critical or High issues. Checked and
fine: subprocess calls (argument lists, `--`, ref/slug validation, secrets stripped from the
environment), YAML (`safe_load` only), SQL (parameterised), templates/JS (autoescape, no `|safe`,
CSP), redirects, CSRF / Host / framing, request size, path handling, Action expression injection.

| ID | Sev | Area | Finding | Status |
|---|---|---|---|---|
| S-01 | Medium | Sign-in (API4, A07) | Parallel sign-in attempts all passed the throttle before any failure was recorded, and a burst of attempts could occupy every server thread waiting for a password-check slot. | **Fixed.** Attempts are recorded atomically when they start; a sign-in that finds all 4 check slots busy gets "busy, try again" (503) instead of waiting. |
| S-02 | Medium | Action (A08 integrity, API10) | The rule feed (`rules: latest`) and custom packs ran after only `semgrep --validate`, skipping Aftershock's rule policy: whoever could change the feed could ship `generic`/`regex` rules that read `.env` into SARIF, or `join` configs that load remote rules. | **Fixed.** `action/check_pack.py` applies the CLI's policy to every pack (a test keeps both in agreement); a refused feed falls back to the bundled pack, a refused custom pack fails the job. |
| S-03 | Low | Action (A02) | A custom `https://` pack URL could redirect to http. | **Fixed.** Downloads are https-only (`--proto`/`--proto-redir`), with a time and size limit. |
| S-04 | Low | Watcher (injection) | Advisory text went into Slack messages unescaped (`<!channel>` pings, disguised links). | **Fixed.** `&`, `<`, `>` are escaped. |
| S-05 | Low | Sessions behind a proxy (A05) | Behind a remote TLS proxy the cookie lost `Secure`/`__Host-` and all clients shared one throttle key. | **Fixed.** `serve --trust-proxy <IP>` (validated, never `*`) makes forwarded headers count. |
| S-06 | Low | Access control (API5) | Every account can triage and accept / retire rules; there are no roles. | **Fixed** 2026-12-10: roles viewer / triager / admin, checked on the server for every change (403 otherwise); buttons a role cannot use are hidden. `tests/test_roles.py`. |
| S-07 | Low | Resource use (API4) | Every page loads all findings / advisories; cost grows with the database. Only signed-in users can trigger it. | **Fixed** 2026-12-10: lists are filtered, counted and paged in SQL (50 per page, search capped at 200 characters); a test fails if a page loads a whole table. `tests/test_pagination.py`. |
| S-08 | Low | Components (A06) | Dependency floors allowed Starlette < 0.49.1 (StaticFiles Range DoS, reachable without sign-in) and Jinja2 < 3.1.6. | **Fixed.** Floors raised; the CI test workflow now pins Semgrep. |
| S-09 | Low | SSRF-like (API10) | Owner / repo names from advisory links were not restricted, so a crafted advisory could shape the api.github.com path a GitHub token is sent to; the file path was not URL-quoted there. | **Fixed.** Names must be real GitHub names (no `..`, `/`, `%`) before any request, the commit-link pattern only accepts such names, and the path is quoted. |

## Go and Java (live check, 2026-12-09)

Two real advisories, end to end with Claude (about $0.15 in total):

| Advisory | Language | Result |
|---|---|---|
| GHSA-6vm3-jj99-7229 (Gin logger, log injection) | Go | Validated in 1 round: matches the pre-fix code, not the fix, still matches after renaming (rename check ran, nothing skipped); breadth: no other matches in Gin. Noise check: 1 match in `go-chi/chi` `middleware/strip.go:51`, which builds a redirect URL, not a log line: a false positive, so the rule is held for review as designed. |
| GHSA-288c-cq4h-88gq (jackson-databind, XXE) | Java | Validated in 2 rounds (one repair); rename check ran on `DOMDeserializer.java`; breadth: no other matches; silent on all 12 clean projects. |

The clean-project list now has 2 Go (cobra, chi) and 2 Java (gson, commons-lang) projects, and the
noise check skips test files that live next to code (`*_test.go`, `*Test.java`, `*IT.java`,
`*.spec.ts`), not only test folders.
