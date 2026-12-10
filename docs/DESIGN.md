# Aftershock dashboard: design system

The dashboard is a work tool. People open it to decide whether a finding is real and whether a
rule can be trusted, then leave. It should feel like the tools they already live in (Vercel,
Linear, GitHub): quiet, dense, fast, keyboard-first.

This file is the source of truth for how the UI is built. `tests/test_design_system.py` enforces
the parts that can be checked by a machine, so a change that leaves the system fails the tests.

## Who it is for, and the five journeys

One user: a security engineer or maintainer who runs Aftershock against their own code.

| # | Journey | Where | Done when |
|---|---|---|---|
| 1 | Clear the triage queue | Overview, Findings | Every new finding is confirmed or dismissed, mostly from the keyboard (`j` `k` `c` `d` `u`). |
| 2 | Judge one finding | Finding | They have seen the matched code and why it was flagged, decided, and moved to the next one (`j`). |
| 3 | Review a rule that may be too broad | Rule | They have read the evidence under each check and accepted or rejected the rule. |
| 4 | Check coverage and health | Overview, Rules, Advisories | They know which advisories have active rules, what the watcher last picked up, and today's spend against the budget. |
| 5 | Take results elsewhere | Export menu | They have the Semgrep rule pack or the SARIF report. |

When adding a screen or a control, name the journey it serves. If it serves none, it does not ship.

## Principles

1. **Show what differs.** Findings are grouped under their advisory, so a row carries only the
   location, project and age. Do not repeat a value down a column when a heading can say it once.
2. **Two planes.** The page is tinted (`--bg-page`); content sits on it in cards (`--bg`, a
   border, `--radius-lg`): tables, lists, checks, property blocks, code panels. Section headings
   sit on the page, above their card. No cards inside cards, no shadows on content; shadows mean
   "floating" (menus, toasts, dialogs).
3. **Colour means something.** Neutral text and surfaces; ink (black on light, white on dark) for
   the one primary action; blue for links, selection and focus; red, amber and green only for
   state. Severity is a magnitude gauge (bars filled) plus the word, never colour alone.
4. **Every screen ships its states.** Empty, sparse, dense, very long strings, error, busy,
   hover, focus, selected, disabled, light, dark, phone. The demo data exists to show them.
5. **Reversible, not confirmed.** Triage and rule changes happen at once and offer Undo. No
   confirmation dialogs.
6. **Works without JavaScript.** Every action is a link or a form. The script only removes the
   page reload and adds the keyboard.

Banned because they read as generated or decorative: gradients, tiles that are only a big number
and a label (counts go in a sentence, a tab or a properties list that links somewhere), uppercase
labels, eyebrow labels above headings, chips on every value, emoji,
identical rounded cards, entrance animations, copy that sells ("Supercharge", "insights").

## Tokens

All tokens live in the one `:root` block at the top of `src/aftershock/web/static/app.css`.
Colours are written once as `light-dark(light, dark)`; the theme switch only sets `color-scheme`.
Outside that block the stylesheet may not contain a colour, and sizes come from the scales below.
`light-dark()` sets the browser floor: Chrome and Edge 123, Firefox 120, Safari 17.5 (all 2024).

| Group | Tokens | Use |
|---|---|---|
| Surfaces | `--bg-page`, `--bg`, `--bg-subtle`, `--bg-raised` | The page; cards and the top bar; bands inside a card (group headers, panel headers, evidence); floating layers. |
| Text | `--text`, `--text-2`, `--text-3`, `--text-disabled` | Body and headings; secondary; metadata (still 4.5:1); disabled only. |
| Lines | `--border`, `--border-control` | Hairlines; input outlines (3:1 against the page). |
| State layers | `--layer-hover`, `--layer-press`, `--layer-neutral` | Translucent, so they work on any surface. |
| Action | `--ink`, `--ink-hover`, `--ink-text` | The primary button and the active tab underline. |
| Accent | `--accent`, `--accent-bg` | Links, focus ring, selected row, the "to triage" dot. |
| Meaning | `--success*`, `--danger*`, `--warning*` | Solid for icons and status dots; `-bg` + `-text` for callouts, the sign-in error and the review count. |
| Severity | `--sev-critical`, `--sev-high`, `--sev-medium`, `--sev-low`, `--sev-off` | The gauge only. |
| Type | `--text-xs` 12, `--text-sm` 13, `--text-base` 14, `--text-lg` 16, `--text-xl` 20, `--text-2xl` 24, each with a `--lh-*` | Geist (`--font`) and Geist Mono (`--mono`), bundled. Weights 400, 500, 600. See Typeface below. |
| Space | `--space-0h` 2, `-1` 4, `-1h` 6, `-2` 8, `-2h` 10, `-3` 12, `-4` 16, `-5` 20, `-6` 24, `-8` 32, `-10` 40, `-12` 48, `-16` 64, `-24` 96 | 4px grid; the half steps are for icon-to-label gaps. |
| Shape | `--radius-sm` 4 (keys, small buttons), `--radius` 6 (controls), `--radius-lg` 8 (panels, menus), `--radius-full` (counts, the meter) | |
| Controls | `--control` 32, `--control-sm` 28, `--control-lg` 40 | Heights. On touch screens buttons, inputs, tabs and nav items grow to 44px; the three-way theme switch stays at 36px so the top bar fits a phone. |
| Motion | `--fast` 120ms, `--medium` 200ms, `--ease` | Only in answer to an action. Off under `prefers-reduced-motion`. |

### Typeface

The dashboard ships its own fonts so it looks the same on every machine and never asks another
server for one: `Geist-Variable.woff2` and `GeistMono-Variable.woff2` in `web/static/` (SIL Open
Font License, `Geist-LICENSE.txt` beside them), declared with `@font-face` at the top of `app.css`.
Before this the UI used whatever the machine had (Segoe UI and Cascadia Mono on Windows) and set
paths, rule names and key hints in bold monospace, which made it read as a terminal.

- Monospace is for code only: code lines, YAML, shell commands and commit hashes. File paths,
  rule names, project names, ids and key hints are sans.
- Headings tighten: `h1` is -0.04em, `h2` -0.02em. Body text is not tracked.
- Numbers that line up in a column use `.num` (tabular figures).

To add a token: add it to the block with both a light and a dark value, use it, and if it is a
text or icon colour add its pairing to the contrast lists in `tests/test_design_system.py`.

## Components

Markup for these lives in `src/aftershock/web/templates/_macros.html` (import the macro) or is a
small class pattern from `app.css`. Reuse them; a class that the stylesheet does not define fails
the tests.

| Component | How | Notes |
|---|---|---|
| Page header | `header.page-head` > `.page-head-main` (optional `nav.crumbs`, `h1`, `p.page-sub` or `.meta-row`) + `.actions` | Exactly one `h1` per page. |
| Buttons | `.btn`, plus `.btn-primary` (one per view), `.btn-ghost`, `.btn-sm`, `.btn-lg`, `.btn-icon` | `<a>` to navigate, `<button type=…>` to act. Icon-only needs `aria-label`. `aria-busy="true"` shows the spinner. |
| Icon | `icon(name, size)` | Stroke icons, always `aria-hidden`. Add new paths to the macro. |
| Severity | `sev(severity)` | Gauge + word. |
| Status | `finding_status(value)`, `rule_status(rule)`, `result_badge("pass"\|"fail")` | A coloured dot and the word, never a tinted capsule. `.badge` variants: `-new`, `-confirmed`, `-good`, `-bad`, `-warn`; without a variant (draft, retired, superseded, dismissed) the dot is hollow and the text quieter. |
| Count | `.count`, `.count-accent`, `.count-warn` | Numbers in tabs and the top bar. `data-count="new"` keeps it live. |
| Findings table | `findings_table(findings, advisories, here, filter, grouped, triage)` | Grouped by advisory; keyboard selection; rows leave a filtered list when triaged. Pass `triage=can_triage`: an account that may only look gets no action column. |
| Pager | `pager(path, query, page_no, pages, shown, total, page_size)` inside `.table-foot` (`.table-foot-end` when it stands alone) | "1–50 of 230" and Previous / Next links that keep the page's filters. Every list is paged in SQL. |
| Triage buttons | `triage_form(...)`, `triage_actions(f, here)` | `app.js` rebuilds the same markup after a change (`swapActions`): change both together. |
| Tabs + toolbar | `.toolbar` > `nav.tabs` > `a.tab[aria-current]`, `form.toolbar-form` | Tabs are links; the URL holds status, search, sort and page. |
| Table | `.table` (+ `.cards` to stack rows below 760px), `.cell-main`, `.title`, `.meta`, `.col-num`, `.col-actions` | The identifying cell is `<th scope="row">`. Numbers are right-aligned with tabular figures. Other cells carry `data-label`, shown on phones where the header row is hidden. |
| Card | `div.card` | The surface for a block that is not a table or list, such as a property block with its lead sentence. Tables (`.table-wrap`), lists, checks, panels and empty states are already cards. |
| List | `.list` > `a.list-row` > `.list-main` (`.list-title`, `.list-sub`) + trailing badge | Short lists in the right rail. |
| Properties | `dl.props` (`.props-wide` for long labels, `.props-stack` to put each label above a long value in the rail), inside a `.card` | Label and value pairs. |
| Panel | `section.panel` > `.panel-head` + `pre.code` or `pre.yaml` | Code only. `pre` is focusable so it scrolls from the keyboard. |
| Checks | `ul.checks` with the `check(...)` macro in `rule.html` | Evidence goes under the check it belongs to (`ul.evidence`). |
| Callout | `.callout`, `.callout-warn` with `state_icon(kind)` | At most one per view; it must say what to do. |
| Empty state | `empty(title, text, command_text, action_href, action_label, plain)` | Says what belongs here and the one next step. |
| Command | `command(text)` | A shell command with a copy button. |
| Copy | `copy_button(text, label)` | Label turns to "Copied" for 1.5s. |
| Time | `ago(ts)` | Relative, exact UTC on hover, refreshed every minute. |
| Menu | `details.menu[data-menu]` > `summary` + `.menu-list` > `.menu-item` | Closes on outside click and `Esc`. |
| Toast | `flag({title, text, actions, error})` in `app.js` | One at a time, 6s, pauses on hover or focus; errors stay. |
| Long paths | `.clip-start` with the text in `<bdi>` | Cuts the start so the file name and line stay visible; put the full value in `title`. |

Text helpers: `.text-2`, `.text-3`, `.small`, `.mono`, `.num`, `.nowrap`, `.break`, `.clip`,
`.prose`, `.sr-only`. There are no spacing utility classes: spacing belongs to components
(`.section`, `.page`, `.split` set the gaps).

## Rules

- **No inline styles**, no `<style>`, no inline event handlers. The one exception is a custom
  property that carries data, such as `style="--value: 37%"` on the budget meter.
- **Headings**: one `h1`, then `h2` for sections, never skipping a level. Empty-state titles are
  paragraphs, not headings.
- **Keyboard**: everything reachable by Tab with a visible focus ring; new shortcuts go in the
  `?` dialog in `base.html` and must not fire while typing.
- **Targets** at least 24px; 44px on touch screens (see Controls for the one exception). Inputs
  are 16px on touch screens.
- **Needs the script?** Mark it `data-needs-js` so it is hidden when the script has not run
  (theme switch, copy buttons, keyboard hints). Everything else must work as a link or a form.
- **Contrast**: text 4.5:1, controls and meaningful icons 3:1, in both themes (tested).
- **Writing**: sentence case; plain verbs that name what happens ("Confirm", "Retire this rule")
  and keep the same word in the toast ("Finding #3 confirmed"); numerals for counts; `…` not
  `...`; errors say what failed and that nothing changed. Mark ids, paths, package names and
  commands `translate="no"`.
- **Long content**: every text container either wraps (`.break`), truncates (`.clip`,
  `.clip-start` + `title`) or scrolls (`pre`). Flex and grid children that hold text need
  `min-width: 0`.
- **Motion**: movement animates `transform` and `opacity` only; hover and focus feedback may
  fade a colour, border or shadow over `--fast`. Never `transition: all`.
- **State in the URL**: filters, tabs, search, sort and pages are query parameters.

## Checking a change

1. `python -m pytest tests/test_design_system.py tests/test_web.py -q` (tokens, contrast, classes,
   inline styles, heading outline, labels, plus the page tests).
2. Look at it. Seed the demo data and serve it:
   `python scripts/seed_design_demo.py .aftershock/design-demo`, then
   `AFTERSHOCK_HOME=.aftershock/design-demo aftershock serve --port 8766`
   (add `--empty` to the seed command for the empty states).
   Check the changed screen at phone, laptop and wide widths, in light and dark, with the long
   demo strings, and walk it with the keyboard only.
3. Walk the journey the change belongs to from start to finish, as the user would.

Automated checks find only part of what is wrong with an interface: the tests above do not judge
whether a flow makes sense. Step 3 is not optional.
