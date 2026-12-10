---
paths:
  - "src/aftershock/web/**"
  - "tests/test_design_system.py"
  - "docs/DESIGN.md"
---

# Dashboard UI rules (index; the full system is docs/DESIGN.md)

Stack: FastAPI + Jinja2 templates + one stylesheet + one script. No build step, no framework,
no network assets. Keep it that way.

- **Read first**: `docs/DESIGN.md` (journeys, tokens, component table) and
  `src/aftershock/web/templates/_macros.html` (the components).
- **Reuse components.** Import the macro (`findings_table`, `sev`, `finding_status`,
  `rule_status`, `empty`, `command`, `copy_button`, `icon`, `state_icon`, `ago`) or use an
  existing class pattern. Do not hand-write a second version of a badge, table, menu or toast.
- **Tokens only.** In `app.css`, colours appear only in the `:root` block as
  `light-dark(light, dark)`. Everything else uses `var(--…)`: `--text-*` sizes with their
  `--lh-*`, `--space-*`, `--radius*`, `--z-*`, weights 400/500/600.
- **Type**: Geist and Geist Mono ship in `web/static/` (no system fonts, no CDN). Monospace is
  for code only: code lines, YAML, commands, commit hashes. Paths, rule names and ids are sans.
- **Surfaces**: the page is tinted (`--bg-page`); content sits in cards (`.card`, `.table-wrap`,
  `.list`, `.checks`, `.panel`). Headings sit on the page above their card. No card in a card.
- **No inline styles**, `<style>` blocks or inline handlers in templates; no `el.style.x = …` in
  `app.js` (toggle a class). Only a data-carrying custom property is allowed: `style="--value: 37%"`.
- **Every screen ships**: empty, loading/busy, error, sparse, dense and very long content; light
  and dark; phone width; keyboard-only use with a visible focus ring.
- **Semantics**: one `h1` per page, no skipped heading levels; `<a>` navigates, `<button type>`
  acts; icon-only controls have `aria-label`; inputs have a label; state is never colour alone.
- **Copy**: sentence case, plain verbs, the same word in the button and its toast, `…` not `...`,
  `translate="no"` on ids, paths, package names and commands.
- **`app.js` mirrors markup** from `triage_actions` and `finding_status` (see `swapActions`,
  `STATUS_TEXT`). Change the macro and the script together.
- **State lives in the URL** (status, q, sort, page). Actions are reversible with Undo, not
  guarded by confirmation dialogs.

Done means:

1. `python -m pytest tests/test_design_system.py tests/test_web.py tests/test_auth.py -q` passes.
2. You looked at the changed screen in a browser: `python scripts/seed_design_demo.py
   .aftershock/design-demo`, serve with `AFTERSHOCK_HOME=.aftershock/design-demo aftershock serve
   --port 8766`, and checked phone, laptop and wide widths in light and dark. Say so, with what
   you saw; if you could not look, say that instead.
3. For a larger change, review it with the `web-design-guidelines` skill and walk the journey
   from docs/DESIGN.md that the change belongs to.
