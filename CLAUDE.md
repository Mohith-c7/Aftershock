# Aftershock

Turns one security fix into validated Semgrep rules and hunts for variants of the same bug.
Python 3.11+, package in `src/aftershock`, CLI entry point `aftershock` (`aftershock.cli:app`).

## Commands

- Install for development: `python -m pip install -e ".[web,dev]"`
- Tests (what CI runs): `python -m pytest -q -n auto -m "not network"`
- Dashboard tests only (fast): `python -m pytest tests/test_design_system.py tests/test_web.py tests/test_auth.py -q`
- Run the dashboard: `aftershock serve` (needs the `web` extra)

## Dashboard UI

- Lives in `src/aftershock/web`: `app.py` (routes), `templates/` (Jinja2), `static/app.css`,
  `static/app.js`. Server-rendered, no build step, works without JavaScript.
- The design system is `docs/DESIGN.md`; path-scoped rules are in `.claude/rules/ui.md`.
- `tests/test_design_system.py` fails on off-system changes: colours or sizes that are not
  tokens, inline styles, undefined classes, low contrast, broken heading outlines.
- To look at a change, seed demo data with `python scripts/seed_design_demo.py
  .aftershock/design-demo` and serve it with `AFTERSHOCK_HOME=.aftershock/design-demo aftershock
  serve --port 8766`. A UI change is not done until it has been looked at in a browser.
