# Aftershock — Architecture & Build Plan

> One security fix in → the same bug found everywhere else.

## 1. Problem
When a vulnerability is fixed, the same mistake usually survives elsewhere (same repo, forks, copy-pasted code,
similar libraries). Finding those *variants* means reading the patch, understanding the bug, writing a static-analysis
rule and scanning — hours per advisory, so almost nobody does it systematically.

## 2. Prior work (researched 2026-11-23) and how we differ
| Work | What it does | Gap we fill |
|---|---|---|
| Autogrep (Lambda Security, 2025, OSS) | LLM turns patches → Semgrep rules, keeps those matching pre-fix & not post-fix | One-off batch; no repair loop (retries only); no variant scanning, watcher, or CI delivery; 71% of rules discarded as project-specific |
| QLCoder (2025, OSS) | Agentic CodeQL query synthesis from CVE + patch, validated pre/post | Java + CodeQL only, research prototype |
| IRIS / MoCQ / QLPro | LLM-assisted CodeQL taint specs / query synthesis | Not patch- or advisory-driven; Java/C |
| Big Sleep, GitHub Taskflow agent | LLM variant analysis | No reusable, validated rule as output |

**Aftershock's differentiators**
1. **Feedback-repair loop** — Semgrep's actual match/no-match results go back to the LLM to fix the rule (not blind retries).
2. **Taint-mode rules first** (source → sink, with sanitizers) — the main defence against rules overfitting to the exact code.
3. **Generality check** — besides before/after, the rule must still fire on *mutated* vulnerable code (renamed identifiers).
4. **End-to-end**: advisory → rule → variant scan → triage → SARIF / GitHub Action / rule pack, plus an advisory **watcher**.

## 3. Architecture (deliberately small)
Single Python package, SQLite, Semgrep CLI as a subprocess, Claude via the official SDK. No queues, no async, no SPA.

```
             ┌──────────── ingest ────────────┐      ┌────────── generate ──────────┐
advisory id ─► sources/osv.py (+ nvd.py fallback) ─► github.py ─► generate.py ◄──► llm.py (Claude)
OSV dump    ─►  merge aliases, extract fix SHAs     .patch + raw     │  draft rule
                                                    before/after     ▼
                                                                validate.py ◄─► semgrep.py
                                                                │ pre must match, post must not,
                                                                │ mutant must match → else repair
                                                                ▼
                                                       db.py (SQLite): advisories, rules, findings
                                                                │
                      ┌──────────────── deliver ────────────────┼──────────────────────┐
                      ▼                     ▼                   ▼                      ▼
                 scan.py (local dirs,   export.py (rule pack  watch.py (OSV        web/ (FastAPI +
                 git repos → findings)  YAML, SARIF)          modified feed)       Jinja triage UI)
                                         action.yml (GitHub Action: run pack, upload SARIF)
```

### Modules
| Module | Responsibility |
|---|---|
| `config.py` | Paths (data dir, cache), model id, env vars (`ANTHROPIC_API_KEY`, `GITHUB_TOKEN`) |
| `models.py` | Plain dataclasses shared by every module (the contracts) |
| `db.py` | SQLite store: advisories, fix commits, rules, validation runs, findings |
| `sources/osv.py` | Fetch one advisory, bulk zip sync, alias merge, fix-commit extraction (all `references[]` + GIT `fixed`) |
| `sources/nvd.py` | Fallback: commit URLs from NVD references for a CVE |
| `github.py` | `.patch` → changed files; raw before (`sha~1`) / after (`sha`) content; disk cache |
| `semgrep.py` | Run Semgrep on a rule + paths, parse JSON results, check rule syntax |
| `validate.py` | Pre/post/mutant validation of a rule; identifier-renaming mutator |
| `llm.py` | Claude client wrapper (structured JSON output, refusal handling) |
| `generate.py` | Analyze patch → draft taint rule → validate → repair loop (max N rounds) |
| `scan.py` | Scan local dirs / cloned repos with validated rules → findings |
| `export.py` | Rule-pack export (Semgrep YAML with advisory metadata) and SARIF 2.1.0 |
| `watch.py` | Poll OSV `modified_id.csv`; new PyPI/npm advisories → hunt pipeline |
| `cli.py` | `aftershock ingest | hunt | add-rule | rules | show-rule | scan | findings | triage | export | watch | bench | serve` |
| `web/` | Minimal triage dashboard (list findings, confirm / dismiss) |

### Scope (v1)
- Ecosystems: **PyPI, npm**. Languages: **Python, JavaScript/TypeScript**.
- Bug classes: injection-style taint bugs (SQLi, command injection, path traversal, SSRF, XSS, code injection, prototype pollution).
- Rule engine: **Semgrep OSS** (CodeQL = future).
- Not in v1: auto-disclosure, multi-user auth, cloud hosting.

## 4. Phases
| Phase | Deliverable | Done when |
|---|---|---|
| 0. Setup | Repo skeleton, venv, contracts (`models.py`, `config.py`, `db.py`), plan | `pytest` runs, CLI prints help |
| 1. Ingest | `sources/osv.py`, `sources/nvd.py`, `github.py` | `aftershock ingest GHSA-xc3p-ff3m-f46v` stores advisory + fix commit + before/after files |
| 2. Rule engine | `semgrep.py`, `validate.py`, `llm.py`, `generate.py` | Given an advisory, produces a rule that passes pre/post/mutant validation (or reports why not) |
| 3. Hunt & triage | `scan.py`, findings in DB, CLI triage | `aftershock scan` finds the original bug in an old checkout and reports variants |
| 4. Deliver | `export.py` (pack + SARIF), `action.yml`, `watch.py`, `web/` | SARIF validates; Action runs pack; watcher picks up new advisories; dashboard triages |
| 5. Prove it | E2E run on real advisories, metrics, README | Documented yield/precision on a seed set; quick-start works from a clean venv |

Parallelisation: after Phase 0 contracts exist, independent modules are built by parallel sub-agents with disjoint files
(ingest ‖ semgrep/validate ‖ export), then integrated and tested centrally.

## 5. Key design decisions
- **OSV first, NVD fallback.** GHSA records carry fix commits as `WEB` references (never `FIX`), PYSEC uses `FIX`/GIT ranges, so we
  extract every GitHub commit URL from all references, merged across aliases. NVD stopped broad enrichment in Apr 2026.
- **No GitHub API quota needed**: `github.com/{o}/{r}/commit/{sha}.patch` + `raw.githubusercontent.com/{o}/{r}/{sha}~1/{path}`.
  API (with token) only as a fallback.
- **Only validated rules are ever used for scanning.** Unvalidated drafts are stored but never exported.
- **LLM is replaceable and optional**: you can also hand-write a rule and run `add-rule`/`scan` without any API key.
- **Model**: `claude-opus-5-5` (overridable via `AFTERSHOCK_MODEL`).

## 6. Metrics
- *Rule yield* = advisories with a validated rule / advisories attempted.
- *Repair gain* = rules validated only thanks to the repair loop.
- *Precision* = confirmed findings / triaged findings.
- *Cost* = tokens per validated rule.

## 7. Ethics
Findings in third-party code are reported privately (GitHub private vulnerability reporting / maintainer security contact)
and never published before a fix. The tool never auto-files public issues on third-party repos.

## 8. Status (2026-11-23)
All five phases are implemented. 88 tests pass (offline + live OSV/NVD/GitHub).
Verified end to end on a real advisory without an LLM: GHSA-xc3p-ff3m-f46v (flask-cors) →
rule validated against the real fix (pre 1 / post 0 / renamed 1) → flask-cors 3.0.8 flags
`flask_cors/extension.py:178`, 3.0.9 is clean → SARIF + rule pack (runs in plain Semgrep) → dashboard triage.

An independent review found 9 bugs, all fixed with regression tests (incl. parse errors silently
counting as "no match", watcher cursor loss, path traversal from advisory data).

**Not yet verified:** automatic rule generation against the live Claude API (no API key on the
build machine). The loop itself is tested with a scripted LLM and real Semgrep. First real step:
`aftershock bench examples/seeds.txt`.

**Known limitations (next iterations)**
- The rename check requires *a* match on renamed code, not the *same* location.
- Only the 6 largest changed source files are sent to the LLM / used for validation.
- Semgrep's prefilter skips files without the rule's key tokens, so a broken file that never
  mentions them is not reported as a parse error (harmless: it cannot match either).
- No CodeQL backend yet; Python and JS/TS only.
