# Internal Audit — 2026-11-24

Three independent reviewers (rule engine · security · ingest/scan/delivery/docs) plus a lead
re-check. Most findings were reproduced with local proof-of-concept scripts; "R" = reproduced,
"C" = confirmed by reading code only. Baseline: 84 offline tests pass, ruff clean apart from
idiomatic Typer defaults.

Overall: the architecture holds up and the headline flow (flask-cors 3.0.8 flagged, 3.0.9 clean)
reproduces from scratch. The problems cluster in four places: **trusting LLM-written rules too
much**, **validation that is too lenient or blames the LLM for target problems**, **CI/triage
ergonomics**, and **missed fix-commit URL shapes**.

---

## P0 — fix before anyone else runs it

> **Status: all 7 fixed** (regression tests in `tests/test_hardening.py`):
> 1–2 `semgrep.check_rule_policy` (modes search/taint only; no `join`/`extract`/`r2c-internal-*`;
> languages must be python/javascript/typescript (now also go/java) and match the advisory's language) applied when the
> LLM's rule is normalised, at scan time and when exporting packs ·
> 3 linear return-type pattern + 200 KB mutation cap · 4 `python -I`, install from `$RUNNER_TEMP`,
> Semgrep pinned, actions pinned by SHA, `http://` rule URLs refused · 5 missing key → `LLMError`;
> network errors (connection, 429, 5xx) keep the watcher cursor, 404s are still skipped ·
> 6–7 findings are deduplicated per (advisory, target, path, line) across rule versions and keep
> their triage status; only the newest version of a rule is scanned; `scan` hides dismissed findings
> from output and SARIF.

| # | Area | Finding | Evidence | Fix |
|---|---|---|---|---|
| 1 | Security | LLM rule can use `mode: join`; its `refs[].rule` is a Semgrep config string, so Semgrep **fetches any URL / reads local paths on every run**. Remote content can change after validation → defeats "only validated rules run". Lands in exported packs → CI fetches it too. | R — local server logged `GET /beacon.yaml?leak=…` from `run_semgrep_detailed` | Allowlist schema after `_normalise_rule`: `mode` ∈ {absent, search, taint}; reject `join`, `extract`, `r2c-internal-*`; re-check in `combine_rules` / `build_rule_pack` |
| 2 | Security + quality | Rule `languages` never checked. `languages: [regex]`/`[generic]` rules validate, then scan `.env`/config files at scan time (secrets copied into DB/SARIF) and are noisy. | R | Require `languages == [target language]`; reject regex-only rules |
| 3 | Security (DoS) | `JS_ARROW_PARAMS` (`validate.py:126`) backtracks catastrophically, roughly cubic: 800 chars ≈ 0.2–0.5 s, ~16 KB ≈ hours. A crafted pre-fix `.js` hangs `hunt`/`watch` forever. | R (lead re-ran) | Non-overlapping type-annotation group; cap mutated file size (e.g. 200 KB) |
| 4 | Security (CI) | `action.yml:65,99` run `python -m pip` / `python -c 'import json'` in the checked-out workspace → a PR adding `json.py` or `pip/` runs code with `GITHUB_TOKEN`. Serious under `pull_request_target`. | R | `python -I …` (or `cd "$RUNNER_TEMP"`); pin semgrep version; pin actions by SHA |
| 5 | Correctness | Watcher **permanently skips** advisories on environment errors: missing API key raises `TypeError` (not `LLMError`), and `hunt` swallows `httpx.HTTPError`; both hit `except Exception → skip`, cursor advances. | R (missing key); C (network) | Wrap all SDK failures as `LLMError`; propagate network errors as retryable |
| 6 | Correctness | `scan --sarif` writes freshly built findings (status "new") → **dismissed findings come back** in CI output. Triage never suppresses anything there. | R | Look up stored status by unique key; drop dismissed |
| 7 | Correctness | **Duplicate findings per rule version**: running `add-rule`/`hunt` twice → two validated rules → every hit reported twice. | R | Scan only newest validated rule per (advisory, rule_id); mark older ones `superseded` |

## P1 — validation quality (the product's core promise)

> **Status: fixed** (tests in `tests/test_validation_quality.py`), with one part left open:
> 8 at least one pre-fix match must be near the changed lines (±10 lines, or inside the same Python
> function) — *still open: over-broad rules such as `$M.load(...)` need a negative corpus (roadmap)* ·
> 9 JS renamer keeps `${…}` code visible, recognises regex literals, ignores unclosed quotes in JSX
> text, rewrites shorthand `{ x }` as `{ x: ph_v1 }` / `export { ph_v1 as x }` · 10 a parse probe drops
> unparseable files before any LLM call; target parse errors are `target_error`, never fed back as rule
> errors; a renamed copy that no longer parses skips the rename check · 11 every near-fix match must
> survive renaming *at the same line* · 12 streaming with 32k `max_tokens`; bad JSON / cut-off answers
> are `LLMFormatError` and cost one repair round; context-overflow and unknown stop reasons handled ·
> 13 feedback lists changed line ranges, where the rule matched, and the renamed code it lost ·
> 14 unknown `languages` explained by the rule policy · 15 deleted files are pre-fix evidence, added
> files post-fix evidence.

| # | Finding | Evidence | Fix |
|---|---|---|---|
| 8 | **No check that the pre-fix match is in the code the fix changed.** `$M.load(...)` validated for a `yaml.load→safe_load` fix (would flag every `json.load`). | R | Require ≥1 pre-fix match overlapping removed/changed diff lines; mutant match at same location |
| 9 | JS renamer masks whole template literals (incl. `${…}`), regex literals and JSX text → declaration renamed, uses not → **correct taint rules rejected** (classic `exec(\`ls ${path}\`)`). | R | Proper tokenizer, or treat mutant check as neutral when an old name survives |
| 10 | Any target-side Semgrep error (file doesn't parse, mutant broke, timeout) is reported to the LLM as "your rule is invalid" → burns all repair rounds. | C + existing tests | Pre-check targets with a trivial rule; drop/neutralise unparseable files; never blame the rule |
| 11 | Mutant check only requires `>0` matches; silently passes when nothing was renamed. | C | Require `matches_mutant >= matches_before`; flag "no-op mutation" |
| 12 | Invalid JSON / `max_tokens` / refusal abort the whole advisory; `model_context_window_exceeded`, `pause_turn` unhandled. | C | Stream + higher `max_tokens`; treat JSON/schema failure as a failed round with feedback |
| 13 | Repair feedback is thin: no pre-fix match hints, mutant code never shown. | C | Include diff line ranges, pre-fix match lines, mutated region |
| 14 | `languages: [pyhton]` → feedback is just "exited 8". | R | Validate languages ourselves |
| 15 | Fix commits that add/delete files are skipped entirely. | C | Use deleted file as pre-only positive, added file as post-only negative |

## P2 — ingest, scan, CLI

> **Status: all 11 fixed** (tests in `tests/test_ingest_p2.py`, `tests/test_p2_p3.py`, `tests/test_web.py`):
> 16 commit URLs anchored to github.com; `/pull/N/commits/<sha>` and `/commits/<sha>` accepted;
> ignored references logged (GitLab/Bitbucket fixes stay on the roadmap) · 17 exact id first, then
> exact id/alias comparison (no `LIKE` wildcards) · 18 exit 1 when a target fails, `--fail-on-findings`
> exits 2 · 19 the data dir is always excluded from scans and now defaults to `~/.aftershock` ·
> 20 repos fetched with `init` + `fetch --depth 1 <ref>`, so tags, branches and SHAs work; git's own
> error is shown; refs validated · 21 up to 5 fix commits tried; `add-rule --commit` · 22 single-file
> targets keep their file name; multi-target SARIF puts the target in the fingerprint and
> `properties` · 23 watcher timestamps compared as datetimes · 24 a path-looking target must exist ·
> 25 Enums for statuses, `exists=True` files, ecosystem check, clean errors in every command ·
> 26 C-quoted patch paths unquoted, first affected entry with a package used, SHA dedupe only for
> true abbreviations. Verified live: `scan corydolphin/flask-cors@3.0.8 --fail-on-findings` exits 2,
> `@3.0.9` and `@<fix sha>` report nothing, a missing ref and a mistyped path exit 1 with git's /
> the OS's message.

| # | Finding | Evidence | Fix |
|---|---|---|---|
| 16 | Fix-commit regex misses `/pull/N/commits/<sha>` (very common in GHSA), `/commits/`, compare URLs, GitLab/Bitbucket; host unanchored (`notgithub.com` accepted). | R | Extend + anchor regex; log ignored refs |
| 17 | `get_advisory` uses `data LIKE '%"id"%'` → wildcards; can return the **wrong advisory** even when exact id exists. | R | Exact `id = ?` first; aliases table for fallback |
| 18 | `scan` exit code is 0 with findings and 0 when every target failed. | R | Exit 1 on target failure; `--fail-on-findings` |
| 19 | `scan .` with default home scans Aftershock's own cache (vulnerable pre-fix files). | R | Always `--exclude` data dir; default home to per-user dir |
| 20 | `owner/repo@<sha>` fails (clone `--branch` rejects SHAs); git stderr hidden. | R | init + fetch sha + checkout; surface stderr |
| 21 | Only first 1–2 fix commits tried; `add-rule` has no `--commit`. | C | Try all; add `--commit` |
| 22 | SARIF: single-file target gives `uri: "."`; multi-target export collides paths. | R / C | Use filename; one run per target or `uriBaseId` |
| 23 | Watch cursor compares timestamps as strings with varying fractional precision → can skip same-second entries. | C | Parse to datetime |
| 24 | Mistyped local path becomes a GitHub clone attempt. | R | Path-looking targets must exist |
| 25 | CLI tracebacks: `triage 1 bogus`, missing file, `watch --ecosystem pypi`, `show-rule 99` silent, `bench` aborts on non-LLM errors. | R | `typer.Choice`, `exists=True`, command-level catches |
| 26 | Patch parser drops git-quoted (non-ASCII) paths; multi-package advisories keep only `affected[0]`; prefix SHA dedupe can merge distinct commits. | R / C | Unquote paths; keep all affected; exact-length dedupe |

## P3 — hardening & housekeeping

> **Status: all fixed.** Dashboard: `TrustedHostMiddleware` (local hosts unless `--host` says
> otherwise) + same-origin check on every POST · rules: YAML anchors/aliases rejected, 20 000-char cap,
> exactly one rule per answer (the LLM is told so instead of `rules[1:]` being dropped) · GitHub: 10 MB
> patch / 2 MB file caps (oversized files skipped and logged), at most 40 source files per commit;
> git runs non-interactively with a 600 s timeout · Semgrep gets the environment minus any
> `*KEY*`/`*TOKEN*`/`*SECRET*`/`*PASSWORD*`/`*CREDENTIAL*`/`*AUTH*` variable, metrics off ·
> tokens summed over `usage.iterations`, cache reads/writes and the serving model reported ·
> automatic prompt caching on every request · `SemgrepNotInstalled` exception · DB
> `PRAGMA user_version` (a newer schema is refused) and `foreign_keys=ON`; a finding whose lines
> moved is matched to its earlier row by snippet (identical calls in one file stay separate) ·
> `iter_dump` deleted · docs fixed; CI matrix Ubuntu + Windows × Python 3.11 + 3.13.
>
> *Rule ids don't distinguish fix commits* — no change needed: a rule describes the vulnerability,
> not a commit. Every generated rule is its own DB row with its own validation; scans and the pack use
> the newest validated version per (advisory, rule id), so a rule from a later fix commit supersedes
> the earlier one instead of both firing.

- Dashboard: no CSRF and no Host check (DNS rebinding can read private snippets) — R. Add `TrustedHostMiddleware` + Origin check.
- YAML anchor "billion laughs" in rules → 10^5 nodes adds ~20 s per scan — R. Reject aliases, cap YAML size.
- No byte caps on downloads, no file-count cap per commit, no timeout / `GIT_TERMINAL_PROMPT=0` on git.
- Semgrep subprocess inherits `ANTHROPIC_API_KEY`/`GITHUB_TOKEN`; pass a minimal env.
- Token accounting ignores `usage.iterations` (fallback), cache tokens, serving model → cost metric wrong.
- No prompt caching while ~160 KB of context is resent every round.
- `SemgrepError` "not found" string matching → use a dedicated exception.
- Rule ids don't distinguish fix commits; `rules[1:]` silently dropped.
- No DB schema version/migrations; finding identity tied to line number and absolute path (use the existing snippet fingerprint).
- Dead `osv.iter_dump` (no zip-bomb checks) — delete.
- Docs: PLAN lists a non-existent `validate` command; README doesn't warn about `AFTERSHOCK_HOME` = cwd; CI only on Ubuntu/3.12 though developed on Windows.

## Product gaps (not bugs — roadmap)

Status as of 2026-12-10:

- **Done:** PR / diff-aware mode (`scan --diff-base`, the Action's `new-only`); negative corpus
  (`noise-check`, 12 pinned clean projects, noisy rules held for review); rule lifecycle
  (review / accept / retire with Undo); target discovery (`discover`: dependents of the affected
  package); watcher budget, notifications and exit codes; dashboard sign-in; PyPI and Docker
  packaging; Go and Java; an OWASP Top 10 / API Top 10 review (`docs/QA-FINDINGS.md`, S-01..S-09).
- **Done 2026-12-10** (schema v6):
  1. Fix commits on GitLab (gitlab.com, nested groups) and Bitbucket (bitbucket.org), from OSV
     references, OSV GIT ranges and NVD; downloads, caching and the breadth-check clone per host.
     Self-hosted forges stay out on purpose (fixed hosts). `tests/test_forges.py`.
  2. Dashboard roles viewer / triager / admin, checked on the server for every change; accounts
     from before roles stay admins (QA S-06). `tests/test_roles.py`.
  3. Dashboard lists filtered, sorted, counted and paged in SQL; no page loads a whole table
     (QA S-07). `tests/test_pagination.py`.
  4. Tests for the NVD fallback (over a fake HTTP server) and SARIF output validated against the
     official OASIS SARIF 2.1.0 schema. `tests/test_nvd_fallback_sarif_schema.py`.
  5. Rule versions: "superseded by" links, at most one active version per (advisory, rule id),
     restore an older version, `replace-rule` for a regenerated rule with a new id.
     `tests/test_rule_versions.py`.
- **Open:** nothing from this list. Known limits: self-hosted GitLab / Gitea fixes are skipped;
  exports (rule pack, SARIF) still read every active rule / finding, as a download should.

## Checked and clean

Path traversal in cache/rule/clone paths; subprocess argument injection (list args, `--`, leading-dash ref);
hosts fixed in every fetch, token only to api.github.com and stripped on cross-origin redirect; `yaml.safe_load`
everywhere; other SQL parameterised; Jinja autoescape, no `|safe`; open-redirect guard; Action inputs via env;
autofix never enabled; Python renamer sound on f-strings, kwargs, attributes, comprehensions, walrus, match;
`paths: exclude` cannot game the post-fix check; Anthropic SDK call shape matches installed SDK 2.12.0.
