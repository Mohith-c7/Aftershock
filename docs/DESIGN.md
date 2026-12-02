# Aftershock dashboard: design principles

The dashboard is a work tool: people open it to triage findings and check rules. It should feel
like Jira, Azure DevOps or GitHub, calm, dense and fast, not like a generated landing page.

## What reads as "AI slop" (and is banned here)

Practitioner write-ups agree on the tells ([uxdesign.cc][deslop], [Built In][builtin],
[DEV: AI purple problem][purple], [Impeccable anti-patterns][impeccable]):

| Tell | Why it reads as generated | Our rule |
|---|---|---|
| Purple/indigo gradients, gradient text | Statistical default of training data | Solid colours from tokens only. No gradients. |
| "Hero metric" tiles: big number, tiny label, repeated in a grid | Says nothing about what to do next | Counts live inline where they lead somewhere (tabs, the queue header). No KPI tile wall. |
| Everything in identical rounded cards with the same shadow | No hierarchy; every block shouts equally | One surface per region. Lists and tables sit on the page, separated by rules, not boxes in boxes. |
| Chips and pills on every value | Colour noise; nothing stands out | A lozenge only for *status*. Severity gets an icon + word. Everything else is plain text. |
| Tiny grey uppercase labels everywhere, low-contrast grey text | Looks "designed", fails WCAG | Three text tiers with ≥4.5:1 contrast. Uppercase only in status lozenges. |
| Emoji / decorative icons | Ornament without meaning | Icons only where they label an action or a state. |
| Generic copy ("Get insights", "Supercharge") | Not about this product | Say what the thing is and what happens: "Confirm", "3 to triage". |
| No states: no hover, focus, pressed, loading, empty, error | Static mock-up, not a product | Every interactive element has all of them (below). |

## Colour: neutrals first, one brand colour, semantics for meaning

Following Atlassian's token model ([Atlassian color][atl]): three text tiers
(`text`, `text.subtle`, `text.subtlest`), a neutral surface stack, and colour only for *meaning*
(brand for primary action and selection; danger / warning / success / information for state).
Fluent 2 uses the same structure: neutral foreground 1-3, background 1-3, stroke 1-2 and one brand
ramp ([Fluent 2 color tokens][fluent]).

| Token | Light | Dark | Use |
|---|---|---|---|
| `--text` | `#172B4D` | `#DEE4EA` | Headings, body |
| `--text-subtle` | `#44546F` | `#9FADBC` | Secondary text, labels |
| `--text-subtlest` | `#626F86` | `#8C9BAB` | Metadata, timestamps, placeholders |
| `--surface` | `#FFFFFF` | `#1D2125` | Content surface |
| `--surface-sunken` | `#F7F8F9` | `#161A1D` | Page behind surfaces, code |
| `--surface-hover` | `#091E420F` (6%) | `#A1BDD914` | Row and item hover (state layer) |
| `--border` | `#DCDFE4` | `#2C333A` | Dividers, inputs |
| `--brand` | `#0C66E4` | `#579DFF` | Primary buttons, links, selection, focus |
| `--selected-bg` | `#E9F2FF` | `#092957` | Selected nav item / row |

Status lozenges use the *subtle* semantic backgrounds (non-interactive, per Atlassian):
success `#DCFFF1`/`#216E4E`, danger `#FFECEB`/`#AE2E24`, warning `#FFF7D6`/`#A54800`,
information `#E9F2FF`/`#0055CC`, neutral `#091E420F`/`#44546F`.

## Type and density

- System UI font (Segoe UI Variable on Windows, SF Pro on macOS): native, fast, and works offline.
  Code in a non-ligature mono (Cascadia Mono / SF Mono / Consolas).
- 14 px / 20 px body; 20 px page titles, 16 px section titles; weights 400, 500, 600 only.
- 8 px grid. Rows 40-48 px. Buttons 32 px (28 px compact). Radius 4 px controls, 8 px surfaces.

## Micro-interactions

A microinteraction is a trigger-feedback pair; feedback sits next to the trigger, shows system
status, and makes actions reversible ([NN/g][nng]). What that means here:

| Trigger | Feedback |
|---|---|
| Hover / press any control | State layer: +6 % neutral on hover, +12 % on press, 100 ms. Buttons sink 1 px on press. |
| Keyboard focus | 2 px brand focus ring, offset 2 px, only for keyboard (`:focus-visible`). |
| Confirm / dismiss a finding | Instant: button shows busy state, row slides out of a filtered list (200 ms), tab and sidebar counts update, toast "Finding #3 confirmed - Undo" for 6 s (pauses on hover/focus). No page reload. |
| Undo | Restores the row and the counts; toast confirms "Restored". |
| Copy a path, rule id or command | Icon swaps to a check and says "Copied" for 1.5 s. |
| Search | `/` focuses it, `Esc` clears; sort applies on change (no Apply button). |
| Keyboard triage | `j`/`k` move the selected row, `Enter` opens, `c` confirm, `d` dismiss, `u` undo, `?` shows all shortcuts. |
| Retire a rule | Happens at once with an Undo toast, instead of a confirmation dialog. |
| Server error | Toast in danger colour with what failed; the row stays as it was. |
| Times | "18 min ago" with the exact UTC time on hover; refreshes every minute. |

Motion uses one curve, `cubic-bezier(0.2, 0, 0, 1)` (Material 3 standard/emphasized-decelerate
family, [M3 motion][m3]), 100-200 ms, and is switched off under `prefers-reduced-motion`.
Everything works without JavaScript: the script only enhances the plain HTML forms.

[deslop]: https://uxdesign.cc/how-to-de-slopify-your-designs-4c40c57c1dc9
[builtin]: https://builtin.com/articles/ai-design-slop-era
[purple]: https://dev.to/jaainil/ai-purple-problem-make-your-ui-unmistakable-3ono
[impeccable]: https://www.mintlify.com/pbakaus/impeccable/concepts/anti-patterns
[atl]: https://atlassian.design/foundations/color
[fluent]: https://fluent2.microsoft.design/color-tokens
[nng]: https://www.nngroup.com/articles/microinteractions/
[m3]: https://github.com/material-components/material-components-android/blob/master/docs/theming/Motion.md
