# Design: AVIRA Compliance Console

System specification for the AVIRA (`Autonomous Voice Integrity Review & Assessment`) web console.

## 1. Visual Material and Light Lavender Palette

The console runs on an alabaster-lavender canvas (`--color-paper`) layered with white frosted glass cards (`--glass-bg`), soft lavender inset wells (`--color-paper-3`), deep plum-indigo body ink (`--color-ink`), and muted slate secondary text (`--color-muted`). Accent hues pair iris-violet (`--color-accent`) and periwinkle (`--color-cool`) with triadic status colors tuned for contrast on light surfaces: `hue 352` berry-crimson for Critical/Policy Breach, `hue 18` warm coral for High Risk, `hue 70` honey-marigold for Moderate/Needs Review, and `hue 164` mint-emerald for Low Risk/Audited.

Typography bundles locally in the Vite output without CDN fetches: `Host Grotesk` (`300`, `400`, `500`) for headings and interface labels alongside `Atkinson Hyperlegible Mono` for counts, timestamps, and shell commands. Behind the glass cards, [lavender-atmosphere.jpg](frontend/src/assets/lavender-atmosphere.jpg) pairs with pointer-reactive damped spring waves (`AviraSignalCanvas.tsx`), top specular edge highlights (`--glass-edge-top`), diffused lavender elevation shadows, and the bundled [Avira.svg](Avira.svg) wordmark beside the four top navigation links.

## 2. Screen Layout and State Flows

Overview displays top-line counters (`Calls recorded`, `Audits finished`, `Policy breaches`, `Average audit time`), a pointer-tracking `PolicySignalGraph` that retains its active severity on pointer exit, clickable protection-area bars, Outcome and Risk charts, and worker queue health with an inline reload button.

Conversations opens with a collapsible Call Sandbox (`Submit call`) supporting `Paste transcript` (`Caller:` / `Assistant:` dialogue or `Tool <name> [tag]:` shorthand converted live into JSON), `JSON payload` presets, and `.txt` / `.json` upload, followed by status/sort pills (`Risk priority`, `Newest`, `Oldest`, `Most turns`) backed by `GET /v1/calls?sort_by=...`, readable call titles, `?redact_sensitive=true` masked transcripts, plain-English step summaries, and click-to-highlight finding entries.

Findings (`Findings & Guardrails`) places four clickable guardrail cards (`GET /v1/policies`) above a debounced keyword search box (`?q=...`), a redacted CSV download action (`/v1/findings/export`), outcome filters, sort controls, and side-by-side panes comparing each rule against its masked call excerpt.

Operations surfaces live background worker status, queue counts, an audit queue inspector supporting `FAILED`-only manual Retry, and the Active Safety Guardrails panel for editing rule risk levels or pausing rules via `PATCH /v1/policies/{policy_id}`. Dedicated overlays in `StateOverlay.tsx` render empty database onboarding, a 404 fallback view, and a 3-second automatic recovery overlay (`role="alertdialog"`) when the backend goes offline.
