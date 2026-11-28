---
name: minusgateway Perk Console
description: Flat editorial control-plane design system pairing electric lime accents on warm parchment paper with high-contrast dark charcoal islands and self-hosted Sono typography.
colors:
  electric-lime: "#beff50"
  warm-parchment: "#f5f5eb"
  pure-white: "#ffffff"
  off-black-ink: "#14140f"
  deep-charcoal: "#30302a"
  graphite-parchment: "#595950"
  warm-graphite: "#6e6e64"
  ash-divider: "#d2d2c8"
  stone-border: "#919183"
  smoke-muted: "#b9b9b7"
typography:
  display:
    fontFamily: "Inter, ui-sans-serif, system-ui, -apple-system, BlinkMacSystemFont, sans-serif"
    fontSize: "26px"
    fontWeight: 500
    lineHeight: 1.15
    letterSpacing: "-0.028em"
  display-lg:
    fontFamily: "Inter, ui-sans-serif, system-ui, -apple-system, BlinkMacSystemFont, sans-serif"
    fontSize: "21px"
    fontWeight: 500
    lineHeight: 1.2
    letterSpacing: "-0.024em"
  headline:
    fontFamily: "Inter, ui-sans-serif, system-ui, -apple-system, BlinkMacSystemFont, sans-serif"
    fontSize: "16px"
    fontWeight: 500
    lineHeight: 1.3
    letterSpacing: "-0.014em"
  title:
    fontFamily: "Inter, ui-sans-serif, system-ui, -apple-system, BlinkMacSystemFont, sans-serif"
    fontSize: "15px"
    fontWeight: 500
    lineHeight: 1.32
    letterSpacing: "-0.012em"
  title-sm:
    fontFamily: "Inter, ui-sans-serif, system-ui, -apple-system, BlinkMacSystemFont, sans-serif"
    fontSize: "14px"
    fontWeight: 500
    lineHeight: 1.35
    letterSpacing: "-0.01em"
  body:
    fontFamily: "Inter, ui-sans-serif, system-ui, -apple-system, BlinkMacSystemFont, sans-serif"
    fontSize: "14px"
    fontWeight: 400
    lineHeight: 1.48
    letterSpacing: "-0.008em"
  body-sm:
    fontFamily: "Inter, ui-sans-serif, system-ui, -apple-system, BlinkMacSystemFont, sans-serif"
    fontSize: "13px"
    fontWeight: 400
    lineHeight: 1.44
    letterSpacing: "-0.004em"
  label:
    fontFamily: "Inter, ui-sans-serif, system-ui, -apple-system, BlinkMacSystemFont, sans-serif"
    fontSize: "11px"
    fontWeight: 500
    lineHeight: 1.3
    letterSpacing: "0.05em"
  brand:
    fontFamily: "Sono, Inter, ui-sans-serif, system-ui, sans-serif"
    fontSize: "16px"
    fontWeight: 500
    lineHeight: 1.2
    letterSpacing: "-0.03em"
  mono:
    fontFamily: "ui-monospace, SFMono-Regular, Menlo, Consolas, monospace"
    fontSize: "12.5px"
    fontWeight: 400
    lineHeight: 1.45
    letterSpacing: "0em"
rounded:
  cards: "12px"
  buttons: "28px"
  controls: "8px"
  inner: "8px"
  inputs: "6px"
  pills: "9999px"
spacing:
  xs: "8px"
  sm: "12px"
  md: "16px"
  lg: "24px"
  xl: "36px"
  section: "56px"
components:
  button-primary:
    backgroundColor: "{colors.electric-lime}"
    textColor: "{colors.off-black-ink}"
    typography: "{typography.body}"
    rounded: "{rounded.buttons}"
    padding: "12px 22px"
    height: "46px"
  button-primary-hover:
    backgroundColor: "{colors.off-black-ink}"
    textColor: "{colors.electric-lime}"
  button-secondary:
    backgroundColor: "{colors.pure-white}"
    textColor: "{colors.off-black-ink}"
    typography: "{typography.body-sm}"
    rounded: "{rounded.buttons}"
    padding: "9px 16px"
    height: "40px"
  button-secondary-active:
    backgroundColor: "{colors.off-black-ink}"
    textColor: "{colors.electric-lime}"
  button-tertiary:
    backgroundColor: "transparent"
    textColor: "{colors.off-black-ink}"
    typography: "{typography.body-sm}"
    rounded: "{rounded.buttons}"
    padding: "8px 14px"
    height: "40px"
  button-revoke:
    backgroundColor: "{colors.deep-charcoal}"
    textColor: "{colors.warm-parchment}"
    typography: "{typography.label}"
    rounded: "{rounded.buttons}"
    padding: "6px 12px"
    height: "32px"
  card-surface:
    backgroundColor: "{colors.pure-white}"
    textColor: "{colors.off-black-ink}"
    rounded: "{rounded.cards}"
    padding: "26px 28px"
  card-tile:
    backgroundColor: "{colors.warm-parchment}"
    textColor: "{colors.off-black-ink}"
    rounded: "{rounded.cards}"
    padding: "22px"
  card-tile-selected:
    backgroundColor: "{colors.electric-lime}"
    textColor: "{colors.off-black-ink}"
  dark-island:
    backgroundColor: "{colors.deep-charcoal}"
    textColor: "{colors.warm-parchment}"
    rounded: "{rounded.cards}"
    padding: "24px 28px"
  input-field:
    backgroundColor: "{colors.pure-white}"
    textColor: "{colors.off-black-ink}"
    typography: "{typography.body}"
    rounded: "{rounded.inputs}"
    padding: "10px 14px"
    height: "44px"
  chip-filter:
    backgroundColor: "{colors.pure-white}"
    textColor: "{colors.off-black-ink}"
    typography: "{typography.body-sm}"
    rounded: "{rounded.pills}"
    padding: "7px 14px"
    height: "36px"
  chip-filter-selected:
    backgroundColor: "{colors.off-black-ink}"
    textColor: "{colors.electric-lime}"
  top-nav:
    backgroundColor: "{colors.warm-parchment}"
    textColor: "{colors.off-black-ink}"
    padding: "0 36px"
    height: "62px"
---

# Design System: minusgateway Perk Console

## Overview

**Creative North Star: "The Tinted Telemetry Press"**

The `minusgateway` web console implements the Perk visual language: a flat, high-contrast editorial ledger built on warm parchment paper (`warm-parchment`) and crisp pure white (`pure-white`) cards, punctuated sparingly by electric lime (`electric-lime`) and anchored by deep charcoal (`deep-charcoal`) and off-black ink (`off-black-ink`) dark islands. Rather than decorative dashboards with glass blurs or stacked drop shadows, the interface treats API quotas, provider slots, and bearer credentials as precision print artifacts with hairline boundaries and strict weight restraint.

Visual hierarchy emerges from alternating section bands (warm parchment alternating with pure white), generous pill-rounded outer containers (`cards` at 28px), and flat hairline-divided data zones inside cards. Motion is restrained to a single snappy cubic-bezier transition (`0.16s cubic-bezier(0.2, 0.8, 0.2, 1)`) for background, border, and ink shifts, and is disabled automatically under `prefers-reduced-motion`.

**Key Characteristics:**
- Monochromatic paper-and-ink foundation with a single high-voltage electric lime (`electric-lime`) accent.
- Strictly zero `box-shadow` declarations and zero CSS gradients across the entire console.
- Self-hosted `Sono` typography restricted to weights `400` (regular) and `500` (medium), paired with system monospace for IDs, CLI commands, and secrets.
- Tactile dark islands (`deep-charcoal` and `off-black-ink`) reserved for one-time secret reveals, code blocks, error states, and the closing footer.

## Colors

A disciplined warm-neutral palette calibrated for editorial contrast, using a single electric lime accent and eliminating traditional blue, red, or purple semantic hues.

### Primary
- **Electric Lime** (`electric-lime`): Reserved for primary call-to-action fills, selected provider tiles, selected catalog rows, live status pills, the hero control-plane summary panel, active dark-surface text highlights, and `:focus-visible` outlines inside dark islands. Always paired with off-black ink (`off-black-ink`) when used as a background.

### Neutral
- **Warm Parchment** (`warm-parchment`): Primary page canvas, sticky top navigation bar, tinted section bands, table header/footer bars, provider tiles at rest, and light text inside dark islands and footer links.
- **Pure White** (`pure-white`): Elevated content cards (workspace key drawer, model catalog table, model inspector, playground workbench, token builder, token table, live event stream), text inputs, and secondary buttons.
- **Off-Black Ink** (`off-black-ink`): Primary body and heading text, primary structural borders on active/selected elements, dark hover inversions for primary buttons, code snippet blocks, footer background, and active chip/segmented-button backgrounds.
- **Deep Charcoal** (`deep-charcoal`): Dark islands for one-time secret reveals (`token-reveal-island`), dark error feedback pills and error output surfaces, token revoke buttons, and selected provider chip variants.
- **Graphite on Parchment** (`graphite-parchment`): Secondary/muted copy, table headers, and sublines when rendered over `warm-parchment` surfaces (`#595950`, tuned darker than white-surface muted text to preserve contrast on tinted paper).
- **Warm Graphite** (`warm-graphite`): Secondary/muted copy, placeholders, KPI labels, and empty-table messages when rendered inside `pure-white` cards (`#6e6e64`).
- **Ash Divider** (`ash-divider`): Standard `1px` structural hairline borders, table row rules, band dividers, KPI dividers, and scrollbar thumbs on light surfaces.
- **Stone Border** (`stone-border`) & **Smoke Muted** (`smoke-muted`): Hover border progression on text inputs (`stone-border`) and secondary muted neutral support (`smoke-muted`).

### Named Rules
**The One Chromatic Accent Rule.** Electric lime (`electric-lime`) is the only chromatic hue in the system. Never introduce red, blue, green, or purple status colors; encode warnings, errors, and provider chips strictly through ink/parchment/charcoal inversion paired with explicit text prefixes (`WCAG SC 1.4.1`).

**The Surface-Matched Muted Ink Rule.** Secondary prose adapts its gray stop to its backing surface: use `graphite-parchment` (`#595950`) on warm parchment and `warm-graphite` (`#6e6e64`) on pure white cards.

## Typography

**Display & Body Font:** `"OTSono"` followed by self-hosted `"Sono"` (`sono-latin.woff2` and `sono-latin-ext.woff2`, variable/dual-weight `400 500`, `font-display: swap`), falling back to `"Inter", ui-sans-serif, system-ui, -apple-system, BlinkMacSystemFont, sans-serif`.
**Label / Mono Font:** `ui-monospace, SFMono-Regular, Menlo, Consolas, monospace` with zero letter spacing (`0em`) for model IDs, code snippets, bearer prefixes, and CLI commands.

**Character:** Rounded, technical, and compact-tracked (`-0.03em` on headings, `-0.012em` on body copy) so dense telemetry tables and editorial headlines share a unified mechanical rhythm without ever needing heavy bold weights.

### Hierarchy
- **Display** (`500`, `clamp(28px, 3.1vw, 40px)`, `1.08` line-height, `-0.03em` tracking): Broadsheet header statement (`broadsheet-title`, "Gateway Control Plane") with `text-wrap: balance`.
- **Display Medium** (`500`, `clamp(22px, 2.3vw, 28px)`, `1.14` line-height): Route workbench headings (`Model Catalog & Capacity`, `Short-Lived & Long-Lived API Tokens`, `Live Gateway Event Stream`).
- **Title / Title Small** (`500`, `20px` / `16px`, `1.24` / `1.3` line-height): Panel headings, inspector model title, ledger headers, and toolbar titles.
- **Body / Body Small** (`400`, `16px` / `14px`, `1.5` / `1.46` line-height): Workspace descriptions, helper text, form labels, and table controls (`text-wrap: pretty`, `max-width` capped around `54ch`-`64ch` on prose blocks).
- **Label** (`500`, `11px`-`12px`, `0.06em`-`0.1em` tracking, uppercase): Header accent pill `GATEWAY` (`badge-accent`), playground turn role toggles, and footer column headings (`footer-heading`). Zero eyebrows or marketing kickers appear above section headings.
- **Tabular Telemetry & Mono** (`tabular-nums`, `12px`-`22px`): Enforced via `.tabular-num` on KPI counters, quota meters, TTFT columns, latency timing readouts, token timestamps, and pagination indicators.

### Named Rules
**The Two-Weight Ceiling Rule.** Headings, strong tags, buttons, `dt`, `summary`, `legend`, and table headers use weight `500`; body prose and inputs use weight `400`. Never load or synthesize weights `600`, `700`, or `800`.

## Layout

The console operates as a persistent **5-route History API shell** (`/`, `/catalog`, `/playground`, `/tokens`, `/events`) constrained inside `max-width: 1200px` (`28px` horizontal padding on desktop, collapsing to `16px` / `12px` on compact screens). Switching routes keeps active SSE event streams and streaming completions mounted without losing state.

- **Overview Broadsheet (`/`):** Compact Operate header (`Gateway Control Plane` + quick jump CTAs), 4-column hairline KPI strip (`kpi-strip`), asymmetric 2-column broadsheet (`1.45fr` hairline Provider Pool Ledger beside `1fr` Recent Transitions rail and workflow launchers), and dark footer anchored exclusively to Overview.
- **Catalog Split Workspace (`/catalog`):** Viewport-locked `calc(100dvh - 62px)` split view (`minmax(0, 1.85fr)` fixed-layout paginated table beside `minmax(320px, 380px)` internal-scrolling Model Inspector with SDK snippets and deep link to `/playground?model=...`). Below `1020px`, selecting a row opens a flat bottom sheet inspector with backdrop and `Escape` focus restoration.
- **Inference Workbench (`/playground`):** Viewport-locked `calc(100dvh - 62px)` split console pairing top parameter toolbar (`Model`, `Max Tokens`, `SSE`, `Run Request`, `Abort`, `Reset`), System Instructions + dynamic `user`/`assistant` message turn stack on the left, and a 3-tab inspector (`Preview`, `Wire JSON`, `Routing & Timing`) on the right.
- **Scoped Tokens (`/tokens`) & Telemetry Events (`/events`):** Dedicated admin workbenches with non-shifting `#30302a` token secret reveal slot, keyed token row reconciliation, category-filtered incremental SSE event feed, client-side NDJSON export, and slide-over Event Detail drawer.
- **Responsive Breakpoints:**
  - `<= 1020px`: Multi-column broadsheet, catalog/inspector, playground, token-builder, and event-drawer grids stack cleanly; 4-up KPI strip wraps to `2x2`; inspector opens as a zero-shadow bottom sheet (`border-top: 2px solid #14140f`).
  - `<= 820px`: Desktop `.nav-links` hide and a fixed bottom thumb-arc navigation tab bar (`.mobile-tab-bar`, `56px + env(safe-area-inset-bottom)`) activates across all 5 routes.
  - `overflow: clip`, `min-height: 0; min-width: 0;`, `scrollbar-gutter: stable`, and `width: 100%` prevent double scrollbars and Chromium sticky clipping.

## Elevation & Depth

**Flat-by-default surface layering with zero shadows.** There are zero `box-shadow` rules anywhere in the design system. Depth and containment are communicated strictly through:

1. **Surface Contrast Shifts:** Pure white (`pure-white`) cards rest on warm parchment (`warm-parchment`) bands, while warm parchment tiles rest on pure white bands.
2. **1px Solid Hairlines:** `1px solid` ash dividers (`ash-divider`) separate resting cards from backgrounds, transitioning to off-black ink (`off-black-ink`) on hover, focus, or selection.
3. **High-Contrast Islands:** Electric lime (`electric-lime`) and deep charcoal (`deep-charcoal`) containers signal primary system summaries, active selections, or sensitive one-time token secrets without needing Z-axis blur.

### Named Rules
**The Zero-Shadow Rule.** Never add `box-shadow`, drop-shadow filters, or background gradients to cards, buttons, modals, or navigation bars. Use surface swaps and `1px` borders instead.

**The Flat-Interior Rule.** Inside white card containers (such as the KPI strip in `auth-panel`, the slot list in `model-inspector`, and the response surface in `playground-panel`), do not nest additional rounded cards; divide internal regions with `1px` horizontal or vertical hairlines only.

## Shapes

Radius scales communicate structural hierarchy cleanly from outer containers down to compact form fields:

- **Outer Cards & Primary Actions (`cards` / `buttons`: `28px`):** Large pill-like corners soften major workspace panels, provider tiles, code-tab pills, and primary/secondary/tertiary buttons.
- **Inner Callouts & Mobile Card Compression (`inner`: `18px`):** Used for notice banners (`tokens-notice`) and as the tighter corner radius for major panels below `760px`.
- **Form Controls & Code Surfaces (`inputs`: `8px`):** Crisp, slightly rounded rectangles distinguish interactive inputs, textareas, inline toggle labels, keyboard shortcut hints (`/`), and dark code/secret `<pre>` blocks from pill buttons.
- **Chips, Badges & Progress Tracks (`pills`: `9999px`):** Full-stadium pills for provider filter chips, TTL preset chips, status badges, provider monogram chips (`40px` circle), and quota fill bars (`6px` height).

## Components

Every interactive component pairs clear `1px` stroke boundaries with high-contrast hover/selected inversions and explicit `2px` `:focus-visible` outlines.

### Buttons
- **Shape:** Generous pill corners (`28px` radius), `500` weight, `whitespace: nowrap`, `1px` solid border.
- **Primary:** Electric lime fill (`electric-lime`) with off-black ink text and border (`12px 22px` padding, `46px` min-height). Inverts to off-black ink fill with electric lime text on hover, and nudges `translateY(1px)` on `:active`.
- **Secondary:** Pure white fill with off-black ink text and border (`9px 16px` padding, `40px` min-height). Shifts to warm parchment on hover; pressed toggles (`aria-pressed="true"`) invert to off-black ink with electric lime text.
- **Tertiary / Ghost:** Transparent fill with off-black ink text (`8px 14px` padding, `40px` min-height), gaining a warm parchment fill and ash border on hover.
- **Dark-Surface Variants:** `btn-dark-secondary` (transparent with warm parchment stroke/text, inverting to off-black with electric lime border/text on hover), `btn-dark-ghost` (ash text over dark island), and `btn-revoke` (deep charcoal fill, warm parchment text, `6px 12px` padding, `32px` min-height).

### Chips & Status Pills
- **Filter & TTL Chips:** Full-pill (`9999px`) buttons on pure white with ash borders (`7px 14px` padding, `36px` min-height). Active or `aria-pressed="true"` chips invert to off-black ink background with electric lime text.
- **Segmented Controls:** Pill-rounded (`28px`) toggle buttons (`short`/`long` lifetime, `inference`/`admin` role) on warm parchment at rest, inverting to off-black ink with electric lime text when selected.
- **Status Pills:** Compact uppercase/concise full-pill badges (`12px`, `4px 11px` padding) mapped strictly to Perk tokens (`is-live`/`badge-ok` in electric lime; `is-warn`/`badge-half` in warm parchment with off-black border; `is-error`/`badge-open`/`badge-revoked`/`badge-expired` in off-black ink with warm parchment text).

### Cards & Containers
- **Corner Style:** `28px` on desktop, stepping down to `18px` below `760px`.
- **Background & Border:** Pure white (`pure-white`) over parchment bands or warm parchment (`warm-parchment`) tiles over white bands, always framed by a `1px solid` ash (`ash-divider`) border.
- **Shadow Strategy:** None; flat surface separation only.
- **Internal Padding:** `22px` for provider tiles, `24px` for the sticky inspector, `26px 28px` for auth and token builder cards, and `32px` for the playground panel.

### Inputs & Fields
- **Style:** `8px` radius, `44px` height (`min-height: 112px` for textareas), pure white fill, `1px solid` ash border (`10px 14px` padding), `15px` regular text, and warm graphite placeholder text.
- **Hover / Focus:** Border darkens to `stone-border` on hover; `:focus` applies a `2px solid` off-black ink outline (`outline-offset: 0`) and border.

### Navigation
- **Top Nav:** Sticky `62px` bar on warm parchment with a `1px` ash bottom border, containing the `minusgateway` SVG triangle mark + `GATEWAY` accent pill on the left, `14px` medium pill-hover anchor links in the center (hidden at `<= 1060px`), and live connection status pill + `Workspace Key` toggle on the right.

### Signature Component: Deep Charcoal Secret Reveal Island
- **Purpose:** Surfaces newly minted `mgw_short_` or `mgw_live_` bearer tokens exactly once (`token-reveal-island`) without mixing sensitive secrets into the light workspace cards.
- **Visual Spec:** Deep charcoal (`deep-charcoal`) fill, `1px` off-black border, `28px` radius (`24px 28px` padding), electric lime title, ash metadata copy, dark-surface action buttons (`Copy Secret`, `Use in Session`, `Dismiss`), and an inner `off-black-ink` `<pre>` block (`8px` radius) rendering the bearer secret in electric lime monospace.

## Do's and Don'ts

### Do:
- **Do** keep `electric-lime` (`#beff50`) rare and high-impact: use it only for primary CTAs, selected tiles/rows, live pills, the hero spec summary, and dark-island focus rings/highlights.
- **Do** alternate `warm-parchment` (`#f5f5eb`) and `pure-white` (`#ffffff`) across adjacent bands and card-to-background pairings.
- **Do** apply `.tabular-num` (`font-variant-numeric: tabular-nums`) to every metric, rate limit, latency figure, and timestamp.
- **Do** divide internal regions inside cards (KPI strips, slot rows, playground output) with `1px` hairlines instead of nested rounded cards.
- **Do** preserve `2px` `:focus-visible` outlines (`off-black-ink` on light surfaces, `electric-lime` on dark islands and footer).

### Don't:
- **Don't** add `box-shadow`, blur/glass effects, or CSS gradients anywhere in the UI.
- **Don't** introduce blue, red, green, or purple status colors; always invert within the Perk ink/parchment/charcoal/lime set and include explicit text status labels.
- **Don't** use font weights above `500` (`Sono` is strictly `400` and `500`).
- **Don't** nest rounded card boxes inside existing `28px` cards.
- **Don't** use U+2014 em-dashes or emojis in UI copy, badges, or documentation.
