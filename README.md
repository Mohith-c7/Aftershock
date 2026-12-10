# Aftershock

**One security fix in → the same bug found everywhere else.**

When a vulnerability gets fixed, the same mistake usually survives somewhere else: in another file,
a fork, or a library that copied the code. Aftershock reads a public advisory, studies the commit
that fixed it, writes a [Semgrep](https://semgrep.dev) rule for the vulnerable pattern, **proves the
rule is right**, and then hunts for *variants* in any code you point it at.

```
advisory (OSV / GitHub / NVD)
   → fix commit (before & after code)
   → Claude drafts a Semgrep rule
   → Semgrep validates it:  ✔ matches the vulnerable code
                            ✔ does NOT match the fixed code
                            ✔ still matches after local names are renamed (not overfitted)
     └─ if any check fails, the exact failure is fed back and the rule is repaired
   → scan your repos / other projects → triage → SARIF, rule pack, GitHub Action
```

## Why it's different
Existing work (e.g. Autogrep, QLCoder) proves patch → rule generation is possible, but stops at a
batch of rules. Aftershock closes the loop: a **feedback-repair loop** instead of blind retries,
**taint-mode** rules that generalise, an **overfitting check** on renamed code, plus a live
**advisory watcher**, **variant scanning**, a **triage dashboard**, **SARIF** and a **GitHub Action**.
Languages: Python, JavaScript / TypeScript, Go and Java.
Details and design decisions: [docs/PLAN.md](docs/PLAN.md).

## Install
```bash
pipx install "aftershock-sec[all]"   # or: pip install "aftershock-sec[all]"  (the command is `aftershock`)
aftershock doctor                    # checks Semgrep, git, the data dir and the key (never prints it)
```
`[all]` brings the dashboard and Semgrep; `aftershock-sec` alone is the CLI if you already have
Semgrep. Put your `ANTHROPIC_API_KEY` in the environment or in `~/.aftershock/.env`.

**Docker** (Semgrep and git included; runs as an unprivileged user; data in the `/data` volume):
```bash
docker run --rm -v aftershock:/data -e ANTHROPIC_API_KEY ghcr.io/mohith-c7/aftershock hunt GHSA-xxxx-xxxx-xxxx
docker run --rm -v aftershock:/data -v "$PWD:/src:ro" ghcr.io/mohith-c7/aftershock scan /src
docker run --rm -it -v aftershock:/data ghcr.io/mohith-c7/aftershock user add alice
docker run --rm -p 8000:8000 -v aftershock:/data ghcr.io/mohith-c7/aftershock serve --host 0.0.0.0
```

**From a checkout** (development): `pip install -e ".[web]"`, Semgrep in its own venv or pipx,
and `cp .env.example .env`.
Settings come from environment variables or a `.env` file. Only trusted files are read:
`$AFTERSHOCK_ENV_FILE`, `.env` in a source checkout of Aftershock, then `~/.aftershock/.env`. A `.env` in the
directory you happen to scan is never loaded. Real environment variables always win, and `.env` is
git-ignored. The API key is only needed for automatic rule generation (`hunt`, `watch`, `bench`).

| Variable | Default | Meaning |
|---|---|---|
| `AFTERSHOCK_HOME` | `~/.aftershock` | Database, cache, generated rules (never scanned) |
| `AFTERSHOCK_MODEL` | `claude-opus-5-5` | Claude model used to draft rules |
| `AFTERSHOCK_MAX_REPAIRS` | `3` | Repair rounds after the first draft (0–10) |
| `AFTERSHOCK_SEMGREP` | `semgrep` on `PATH` | Path to the Semgrep executable |
| `AFTERSHOCK_ENV_FILE` | – | Extra `.env` file to read first |
| `GITHUB_TOKEN` | – | Optional; only used as a fallback for GitHub API calls |
| `NVD_API_KEY` | – | Optional; higher NVD rate limit |

## Quick start
```bash
# 1. Look at an advisory and its fix commits
aftershock ingest GHSA-xc3p-ff3m-f46v

# 2. Generate + validate a rule automatically (needs ANTHROPIC_API_KEY)
aftershock hunt GHSA-xc3p-ff3m-f46v

#    ...or validate a rule you wrote yourself (no LLM needed)
aftershock add-rule examples/rules/flask-cors-unnormalized-path.yaml --advisory GHSA-xc3p-ff3m-f46v

#    a rule for one specific fix commit (advisories can list several)
aftershock add-rule my-rule.yaml --advisory GHSA-xc3p-ff3m-f46v --commit 2fbd2b2c

# 3. Hunt for variants: local folders, owner/repo, owner/repo@tag or owner/repo@<commit sha>
aftershock scan ./my-service corydolphin/flask-cors@3.0.8 --sarif findings.sarif
aftershock scan . --fail-on-findings      # for CI: exit code 2 when there are findings
aftershock scan . --fail-on-new           # for PRs: exit 2 only for findings not seen before

# 4. Triage - in the terminal or in the dashboard
aftershock findings
aftershock triage 1 confirmed
aftershock serve                       # dashboard at http://127.0.0.1:8000

# 5. Share
aftershock export --out aftershock-rules.yaml   # plain Semgrep config, works anywhere
```

Real result from the example above: the rule validates against the real fix (pre-fix 1 match,
post-fix 0, renamed 1); scanning flask-cors **3.0.8** reports `flask_cors/extension.py:178`
(the original bug) and **3.0.9** (fixed) reports nothing.

## Use it in your applications

**1. In CI on every pull request (no install, no API key)**: the GitHub Action runs the public
Aftershock rule feed and shows findings in GitHub code scanning:
```yaml
# .github/workflows/aftershock.yml
on: [push, pull_request]
permissions: { contents: read, security-events: write }
jobs:
  variants:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: Mohith-c7/Aftershock@main
```
`rules:` chooses the pack: `latest` (default, the newest published feed, falling back to the
bundled pack if the download fails), `bundled` (the pack in the Action version you pinned, for
reproducible runs), or a path / `https://` URL to your own pack from `aftershock export`.
Other inputs: `paths`, `fail-on-findings`, `upload`, `sarif-file`, `new-only`.

**PR mode.** In pull requests the Action reports only the findings the pull request *adds*
(`new-only: auto`, the default): a bug that was already in the base branch, even if the PR moves
it, is not blamed on the PR. It fetches the git history it needs; if it cannot find where the PR
branched off, it scans everything and says so. Locally the same works with
`aftershock scan . --diff-base origin/main` (findings are not stored for triage unless `--save`).

**2. With the Semgrep you already run** — `aftershock export` produces a normal Semgrep config:
`semgrep scan --config aftershock-rules.yaml .`

**3. As an advisory watcher** — follow new PyPI, npm, Go and Maven advisories (`--ecosystem Go --ecosystem Maven`; PyPI and npm by default) and scan your own repos as soon
as a rule validates (run it from cron or a scheduled CI job):
```bash
echo "acme/payments-api" >> targets.txt
aftershock watch --targets targets.txt              # once
aftershock watch --targets targets.txt --interval 3600
```
The first run only records the current position; later runs process new advisories.

Built for running unattended:
- **Daily budget** - Claude spend is capped per UTC day (`AFTERSHOCK_MAX_DAILY_COST`, default `$5`,
  or `--max-cost-per-day`). When it is reached the watcher stops, keeps its place and resumes the next
  day. Models without a known price are capped by tokens instead (`AFTERSHOCK_MAX_DAILY_TOKENS`).
- **Alerts** - set `AFTERSHOCK_NOTIFY_WEBHOOK` (or `--notify`) to a Slack-compatible https webhook to
  get new findings as a message; the JSON body also carries the findings for other receivers.
- **Cron / CI** - `aftershock watch --targets targets.txt --fail-on-new` runs once and exits `2` when
  there are new findings.
- **Shared database** - the watcher, scans and the dashboard can run at the same time (SQLite WAL
  mode with a 30 s wait instead of "database is locked").

**4. Wider: the projects that depend on a vulnerable package** — the same mistake often lives in
code that uses the library. `discover` lists the GitHub projects of packages that depend on it,
most used first (from the open [ecosyste.ms](https://ecosyste.ms) index, no API key), as a
targets file:
```bash
aftershock discover GHSA-xxxx-xxxx-xxxx -o targets.txt     # or: discover flask-cors --ecosystem PyPI
aftershock scan --targets targets.txt --no-save            # clones each one (shallow) and scans it
```
Only report what you have confirmed, and report it privately to the project (see *Responsible use*).

## The rule feed
[`rules/aftershock-rules.yaml`](rules/aftershock-rules.yaml) is the published pack the Action
uses. A scheduled workflow ([rule-feed.yml](.github/workflows/rule-feed.yml)) keeps it growing:
```
every 6 hours: new PyPI / npm advisories → aftershock watch (Claude drafts, Semgrep proves)
   → aftershock export --merge → one pull request "Rule feed: new validated rules"
   → a maintainer reviews and merges → every repository using the Action gets the rules
```
- Nothing is published without review. Rules that the breadth check finds too broad go to
  `rules/held-for-review.yaml` instead; moving a rule's block into the main pack publishes it.
- To reject a rule, delete its block in the pull request (or later on main). Its id stays in
  `rules/feed-seen.txt`, so the feed never proposes it again; delete that line to allow it.
- While the feed pull request is open, later runs add commits on top of it (never a force
  push), so edits you push to `rule-feed/updates` are kept.
- `export --merge` keeps the rules already in the file, so the published pack never shrinks
  when the workflow's database is lost.
- To run it: add the `ANTHROPIC_API_KEY` repository secret, allow GitHub Actions to create pull
  requests (Settings → Actions → General), and optionally set the `AFTERSHOCK_MAX_DAILY_COST`
  variable (default `2` USD per day). The first run only records the watcher's position.
- Pull requests opened by the workflow do not trigger other workflows (a GitHub rule for
  `GITHUB_TOKEN`), so the tests run when you push to the branch or after the merge.

## Dashboard
`aftershock serve` opens a local dashboard: an overview with what needs triage and the watcher's
budget, a findings inbox (search, sort, severity, confirm / dismiss), and detail pages that show the
matched code, why a rule fired, and every validation check a rule passed. It works offline (no fonts
or scripts from the network), follows your light / dark setting, and works down to phone width.

**Sharing it with a team.** Create accounts, then serve on a network address:
```bash
aftershock user add alice            # asks for a password (15+ characters; a few words work well)
aftershock user add bob --role triager
aftershock serve --host 0.0.0.0      # now everyone signs in; triage records who changed what
aftershock user role bob viewer      # applies to bob's open sessions at once
aftershock user passwd alice         # new password, signs alice out everywhere
aftershock user remove alice
```
Each account has a role, and the dashboard checks it on every change:

| Role | Can |
|---|---|
| `viewer` | read everything, download the rule pack and SARIF report |
| `triager` | also confirm, dismiss and reopen findings |
| `admin` | also accept, retire and restore rules (what scans and CI enforce) |

The first account is an admin; later ones are viewers unless you pass `--role`. Accounts made
before roles existed stay admins. Accounts and roles are managed with the CLI only, so no
dashboard account can create accounts or raise its own role.
Without accounts `serve` refuses a network address. Put the dashboard behind an https reverse proxy
before using it beyond a trusted network: over plain http passwords travel unencrypted. If the
proxy runs on another machine, pass its address with `--trust-proxy 10.0.0.5` so the dashboard
sees real client addresses and marks the cookie `Secure`.

How sign-in is protected (following the OWASP authentication, session and password-storage cheat
sheets and NIST SP 800-63B rev 4):
- Passwords are hashed with scrypt at OWASP's recommended strength, with a random salt per account.
  Older, weaker hashes are upgraded at the next sign-in. Passwords need 15+ characters; common
  ones and ones built from the username or this tool's name are refused. There are no "must
  contain a symbol" rules.
- A sign-in gets a fresh random session token; the database stores only its SHA-256, so a copy of
  the database cannot be used to sign in. The cookie is HttpOnly, SameSite=Strict, ends when the
  browser closes, and over https is `Secure` with the `__Host-` prefix. Sessions end after 30
  minutes idle or 8 hours in total, enforced on the server. Signing out or a password change ends
  them at once.
- Wrong username and wrong password get the same message and take the same time. Repeated
  failures from one client are slowed down, without locking the real user out. Sign-ins,
  failures and sign-outs are logged; passwords never are.

## Measure it
On 20 real advisories (`examples/bench-20.txt`, 10 PyPI + 10 npm) Claude produced a validated rule
for all 20, 6 after repair rounds, for about $3.40 in total; the breadth check flagged 3 of the 22
rules as possibly too broad (details in `docs/QA-FINDINGS.md`).
```bash
aftershock bench examples/bench-20.txt --noise
aftershock noise-check        # rules vs 12 clean, popular projects; ones that fire wait for review (exit 2)
# per advisory: validated in N round(s) / no valid rule
# yield: 2/3 (67%)   needed repair: 1   tokens: ...
```

## Commands
`doctor` · `ingest` · `hunt` · `discover` · `review-rule` · `replace-rule` · `noise-check` · `add-rule` · `rules` · `show-rule` · `scan` · `findings` · `triage` · `export` · `watch` · `bench` · `serve` · `user`
— see `aftershock <command> --help`.

Exit codes: `0` success · `1` an error (network, a scan target that could not be fetched or
scanned) · `2` usage error (bad advisory id, missing file) or findings reported with
`--fail-on-findings` / `--fail-on-new`.

Every new rule records the fix commit it was validated against, and (unless
`AFTERSHOCK_BREADTH_CHECK=0` / `--no-breadth-check`) is run once over the whole repository *at the
fix commit*: matches there are either more unfixed instances or a sign the rule is too broad, and
are shown as a warning in the CLI and the dashboard. Such a rule is held as **Needs review**: scans,
the watcher and the rule pack ignore it until you accept it (`aftershock review-rule <id> accept`
or `reject`, or the buttons on its dashboard page). `hunt` and `bench` print tokens used and an
estimated cost (first-party API prices; override with `AFTERSHOCK_PRICE_PER_MTOK`).

**Rule versions.** Hunting an advisory again, or adding a rule with the same id, creates a new
version. Once it is active it replaces the older one, which is kept as **Superseded** with a link
to its replacement, so at most one version of a rule is ever in use. To go back, restore an older
version (`aftershock review-rule <id> accept`, or *Restore this version* on its dashboard page).
Retiring the active version leaves no version of that rule in use (there is no silent fallback
to an older, possibly weaker one); restore an older version if you want it back.
If a regenerated rule got a different id, link the two yourself:
`aftershock replace-rule <old id> --with <new id>`. The rule page lists every version.

**Where fixes come from.** Fix commits on GitHub, GitLab (gitlab.com, including nested groups)
and Bitbucket (bitbucket.org) are used, from OSV and from NVD. Self-hosted forges are not fetched:
the hosts are fixed, so advisory data cannot point Aftershock at another server. Your GitHub
token is only ever sent to GitHub.

Local scan targets are labelled `folder-name#hash` rather than by absolute path, so SARIF files
you share don't contain your home directory.

Findings are remembered per advisory, target, file and line. A finding whose code moved (lines
added above it) keeps its triage status: it is matched to the earlier finding by its snippet.
`aftershock serve` binds to 127.0.0.1, refuses other Host headers and cross-site form posts, forbids
framing (clickjacking), and has `/healthz` for uptime checks. Rules can be retired or re-enabled
from their page. Once an account exists it asks for a sign-in (see *Sharing it with a team*).

## Project layout
```
src/aftershock/
  sources/osv.py, sources/nvd.py   advisories + fix commits (merged across aliases)
  github.py                        fix commit → before/after files: GitHub, GitLab, Bitbucket (no API quota needed)
  llm.py                           Claude wrapper (structured JSON, refusal handling)
  generate.py                      draft → validate → repair loop
  semgrep.py, validate.py          Semgrep runner; pre/post/renamed validation
  scan.py                          variant scanning of dirs and GitHub repos
  export.py                        rule pack + SARIF 2.1.0
  watch.py, pipeline.py, cli.py    watcher, orchestration, CLI
  web/                             triage dashboard (FastAPI + Jinja, no JS)
action.yml                         GitHub Action
rules/aftershock-rules.yaml        published rule pack (the Action's default)
.github/workflows/rule-feed.yml    scheduled rule feed: new advisories → reviewed pull request
```

## Tests
```bash
pip install -e ".[web,dev]"
pytest -q -m "not network"     # offline (Semgrep required for the rule tests)
pytest -q                      # + live OSV / NVD / GitHub checks
```

## Responsible use
Findings in other people's code are **reported privately** (GitHub private vulnerability
reporting or the project's security contact) and never published before a fix is available.
Aftershock never files public issues on third-party repositories.

## License
Apache-2.0
