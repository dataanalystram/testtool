# Axiom design system (v2)

Status: adopted for the web console (apps/web, packages/ui). Research: docs/research/design/PRODUCT_UI_NOTES.md.
Inspired by patterns in Linear, Attio, Stripe, Vercel Geist, Foundry/Blueprint, Superhuman and Macro; no code,
CSS, icons or assets were reused from any of them (Macro is AGPL-3.0).

## 1. Subject, audience, job
- **Subject:** governed enterprise intelligence. Every number on screen comes from a source system, a
  deterministic formula, a rule, or a model, and the analyst must always know which.
- **Audience:** finance and operations analysts and approvers who live in the console for hours: reading
  exposure, triaging risks, approving agent drafts, checking outcomes against a ledger.
- **Primary job:** decide quickly and defensibly. The design serves *scanning dense lists*, *reading one
  record deeply*, and *seeing provenance at a glance*.
- **Character:** an audited ledger, not a marketing dashboard. Calm neutrals, one working accent, exact
  figures, nothing that looks like decoration.

## 2. Palette (named, subject-derived)
Ledger vocabulary: ink on folio paper, a verdigris working colour (the patina of old brass seals and the
green of accountants' tick marks), ochre for "estimated, not booked", vermilion for the red-ink of risk.

| Name | Light | Dark | Role |
|---|---|---|---|
| Ledger ink | `#1B2320` | `#E3E8E5` | primary text, icons, fact marks |
| Folio | `#F4F5F3` | `#141A18` | app background (chrome, sidebar) |
| Sheet | `#FFFFFF` | `#1A2220` | reading surfaces: panes, tables |
| Slate | `#56615C` | `#9DA9A3` | secondary text, meta, muted icons |
| Verdigris | `#1D6B5F` | `#6CC3B0` | the one accent: selection, focus, primary action, links on hover |
| Ochre | `#8A5A0B` | `#E3AE5C` | inferred / predicted values, caution |
| Vermilion | `#A7362C` | `#F08A7F` | risk, refusal, destructive |

Support steps (not brand colours): rule `#DDE2DE`/`#2C3733` (hairlines), rule-strong `#C4CCC7`/`#3A4743`,
raised `#EEF0EE`/`#212B28` (hover, code), selection wash = verdigris at 9% (light) / 16% (dark).
All text pairs meet WCAG 2.2 AA (≥ 4.5:1) on Sheet and Folio in both themes.
No tinted near-black: the dark theme is a green-slate ramp (#141A18 → #1A2220 → #212B28) chosen so panes
step up in lightness the way they step up in elevation.

## 3. Type
- **Public Sans** (OFL 1.1, variable 100–900, self-hosted woff2, latin subset 27 KB) for everything a person
  reads: labels, copy, headings, amounts. Why: a neutral grotesque with civic/government heritage
  (trustworthy, unbranded), true tabular + lining figures (`tnum`, `lnum`) so columns of money align, and it
  is not the default Inter/system stack every generated dashboard uses.
- **Atkinson Hyperlegible Mono** (OFL 1.1, variable 200–800, 17 KB) *only* for machine identifiers: ids,
  formula ids, rule ids, property keys, code. Why: designed by the Braille Institute for character
  disambiguation (0/O, 1/l/I), which is exactly what matters when an analyst copies an id into an audit
  query. It is never used for decorative labels.

Scale (base 14 px, steps ≈ 1.2): 12 meta · 13 secondary/table · 14 body · 16 section · 20 pane title ·
26 page title. Weights: 400 body, 500 labels/row titles, 600 section headings, 650 page titles.
Headings: line-height 1.25, tracking −0.01 em at ≥ 20 px. Body 1.45. Tables and amounts use
`font-variant-numeric: tabular-nums lining-nums`. Reading measure ≤ 72ch.
**Sentence case everywhere** (nav groups, headings, buttons, table headers). No all-caps, no tracked eyebrows.

## 4. Space, radius, elevation
- Spacing ladder (px): 2 · 4 · 8 · 12 · 16 · 24 · 32. Rows: 32 (dense table) / 56 (feed, two lines) /
  48 min on touch.
- **Radius by role, never one radius for all:** 2 px marks, tags, kbd · 4 px controls (buttons, inputs,
  tabs) · 8 px floating surfaces (menus, palette, previews, dialogs) · 0 px panes and tables inside the shell
  (they are regions of one window, separated by rules).
- **Elevation:** level 0 in-flow content has no shadow and no box; level 1 sticky chrome is separated by a
  rule only; level 2 floating surfaces get `0 1px 0 rule` + `0 12px 32px -8px` ink at 22% and an 8 px radius.
  No card shadows anywhere.
- Borders are drawn once: a pane edge is one rule; tables drop outer and vertical borders.

## 5. Layout
```
┌ Axiom ─ [ Search or run a command  Ctrl K ] ──────────── Synthetic dataset  ◐  (E) ┐  44 px, Folio
├──────────────┬──────────────────────────────────────────────────────────────────────┤
│ Home         │ Home                                            Signal 6 · Noise 4   │
│              │ ┌ feed ───────────────┬ record ──────────────────┬ inspector ──────┐│
│ Overview     │ │▲ Renewal risk high  2h│ Renewal risk high        │ Agent draft     ││
│  Outcomes    │ │  F-RISK-RENEWAL  ○   │ ■ Fact … [Done E][Remind H] │ diff cards     ││
│ Ontology     │ │▲ Financial exposure 2h│ summary (≤72ch)          │ decision        ││
│  …           │ └─────────────────────┴──────────────────────────┴────────────────┘│
│              │ j k move   e done   h remind   a agent                               │
└──────────────┴──────────────────────────────────────────────────────────────────────┘
```
Left-aligned throughout (F-pattern). Sidebar 224 px on Folio; content on Sheet panes. On ≤ 900 px the
sidebar becomes a drawer, panes stack, a bottom action bar appears (touch rows ≥ 48 px).

## 6. The memorable element: certainty marks
One provenance language used in tables, the feed, the inspector **and** the graph. Certainty is encoded by
how *filled* the mark is, so it reads in greyscale and for every colour-vision type; colour is a second,
redundant channel (fact-based = ink, estimated = ochre).

| Label | Mark | Edge in graph | Counts in totals |
|---|---|---|---|
| Fact — stated by a source system | ■ solid square | solid line | yes |
| Derived — deterministic formula over facts | ◩ half-filled square | solid, lighter | yes |
| Inferred — rule whose premise is a judgement | □ outlined square (ochre) | dashed (ochre) | never |
| Predicted — model output | ⬚ dotted outline (ochre) | dotted (ochre) | never |

The word always accompanies the mark (sentence case, 12 px, no pill, no background). `data-label` carries
the machine value for tests and assistive tech.

**Markings** (access classifications such as `finance`) are a different kind of thing and look different:
an outlined 2 px box with a small lock notch, ink text, no fill, so they never read as provenance or status.
**Status** (in progress, pending approval, refused) = 7 px dot + sentence-case text. **Kind** in the feed
(risk, approval, task, agent draft) = a small glyph column, coloured only for risk.
**Tags** are neutral text (`#renewal_risk` in Slate), no rainbow; hover shows a 2 px outline.

## 7. Data formatting rules (apps/web/src/live/format.ts, live/common.tsx)
- **Dates:** relative in lists ("2 h ago", "Yesterday", "31 Dec") via `Intl.RelativeTimeFormat`; absolute
  on hover/`title` via `Intl.DateTimeFormat` (medium date + short time, user locale); always a `<time
  dateTime>`. Date-only instants (midnight UTC) show the date only. Raw ISO strings never appear in chrome.
- **Money:** exact from integer minor units (no floats), grouped, ISO 4217 code first in Slate
  ("EUR 480,000.00"): codes avoid the $-ambiguity of symbols in multi-currency books. Never converted,
  never summed across currencies or buckets. Tabular figures.
- **Ids:** first 8 characters in mono with a copy button; the full id is in `title` and read by screen
  readers. UUIDs and tenant ids never appear untruncated in chrome.
- **Names:** the synthetic dataset suffix "(synthetic)" is stripped from display names; one "Synthetic
  dataset" marker in the top bar states it once for the whole console.
- **Empty values:** an em dash; where absence is itself the finding, say it in words ("Not measured yet",
  "none" for markings/hidden types) instead of a pair of dashes.

## 8. Copy rules
- No helper sentence under page titles. A sentence earns its place only if it states a rule the analyst
  must act on (e.g. "Only fact and derived values feed totals"), and then it sits next to the thing it
  governs, once.
- Sentence case; verbs on buttons ("Approve draft", "Mark done"); the same verb in the toast.
- No "A · B · C" meta strings: meta is laid out in columns or separated by space.
- Errors say what happened and what to do; no apology. Empty states say why and offer the next step.
- Keyboard hints sit on the control (`Done E`) and in one footer strip, not in prose.

## 9. Components (packages/ui)
Button (primary = Verdigris fill, secondary = Sheet + rule, ghost), Kbd (2 px, mono 11 px), Icon (own
16 px stroke set), Badge (rendered as status dot + text), Card (rendered as a section: heading + content, no
box), TagList (neutral), DataTable (no outer/vertical borders, counts in caption), SplitPane (1 px rule
handle, verdigris on focus), Menu/ContextMenu/Palette (level 2). In apps/web `live/common.tsx`: LabelBadge
(certainty mark), Markings, Money/MoneyCell, When, IdText, IdsInText.

## 10. Motion & accessibility
Motion only answers an action (pane open 120 ms, menu fade 80 ms); none on load; `prefers-reduced-motion`
removes all. Focus ring: 2 px Verdigris outline + 2 px offset, always visible on keyboard focus. Targets
≥ 24 px desktop, ≥ 44 px touch. axe must stay clean in both themes.

## 11. Plan review against the anti-slop list (what changed before building)
| First draft | Problem | Revised to |
|---|---|---|
| Source Sans 3 + Source Serif 4 display headings | Serif display headlines are half of the "cream + serif" generated look and add nothing to a dense tool | One sans (Public Sans) for all reading; weight and size carry hierarchy |
| Atkinson Hyperlegible Next for everything | Its slashed zero makes every amount read like code | Atkinson only in its Mono cut, only for identifiers |
| Flat zero-radius hairline layout everywhere | That is the "broadsheet" default | Radius by role: 0 panes, 4 controls, 8 floating, 2 marks |
| Coloured provenance pills (green/blue/amber) | Pastel pills are the exact slop being removed; colour-only encoding fails colour-blind users | Certainty marks encoded by fill, colour redundant |
| Big-number KPI strip atop Intelligence | The default "big number + small label" hero | Tables lead; the rule about totals sits beside them |
| Teal accent on #111 near-black dark theme | Tinted near-black is a listed tell | Green-slate dark ramp whose steps mean elevation |
| Tracked small-caps section labels in the inspector | All-caps eyebrows | 13 px semibold sentence-case headings |
| "Kind · source · time" meta lines | Middle-dot meta strings | Time right-aligned in its own column; source on line two |
| Rainbow hashed tag colours | Decorative colour with no meaning | Neutral tags; colour reserved for risk, caution, accent |
