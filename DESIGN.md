# CarrierShield by VelaGrid — Design Specification v4.0 («Field Study»)

> **Current system (Dec 2026).** v4 replaces the v3 spec kept below for history. Where they disagree, v4 wins.

- **Concept:** every FMCSA rule that fires is a dipole magnet. About 7,000 Canvas 2D iron filings (`app/static/field.js`) bend around magnets sized by the rule's real `risk_engine.py` points. Clicking a magnet (or its row) lifts that rule for a client-side what-if rescore: sum, credits voided by `CREDIT_VOIDING_CODES`, clamped to 0–100, tiers from `app/field_study.TIER_FLOORS`. The engine score stays the verdict.
- **Honesty:** homepage presets are synthetic carriers (USDOT 99001xx–99003xx, badge `SYNTHETIC EXAMPLE`) scored by the real engine at request time. A typed real USDOT number fetches `/api/v1/carrier/{dot}` and shows only what the engine returned (`LIVE FMCSA RECORD`). Nothing is invented for real numbers.
- **Palette:** soot `#0C0C0B`, bone text `#ECE6DA`, copper `#EE7246` (high), amber `#E0AE4C` (moderate), patina `#74CBAE` (credits), steel `#A4ADB7` (info).
- **Type (self-hosted, SIL OFL, no external requests):** `Archivo` variable (wdth + wght) for condensed display, `Inter Tight` for UI text, `JetBrains Mono` for USDOT numbers, rule codes and API code.
- **Fallbacks:** the score, rule list and preset links are server-rendered and work without JS. The canvas shows a static CSS filings texture until it goes live. `prefers-reduced-motion` snaps the field to its final state and stops the animation loop.
- **Header (T-055):** 94px at 1440 (33px Public Beta strip + 60px nav + 1px rule). At ≤640px it is ≤60px: an 18px one-line strip reading "Public Beta — Verify independently before dispatching." (the rest of the notice stays in the DOM, visually clipped, so the exact text and screen readers keep it), a 40px nav row, and the 1px rule. The 30px `Pro waitlist` button keeps a 40px touch target through `::after`. Verified 59px at 390 / 360 / 320.
- **Pro copy has two states (T-004):** waitlist (default) and on sale. `pro_live` is true only when `PRO_CHECKOUT_URL` and `API_KEY_PEPPER` are both set; it swaps the nav button, the pricing panel, the batch limit pill, the carrier watch panel and `llms.txt` together. Limits shown in live copy come from the settings that enforce them.
- **Constraints kept:** strict CSP (no inline script or `style=""`), SHA-256 `?v=` cache-busting, the Public Beta `role="status"` banner on every page, the canonical VelaGrid «01 Парус» footer mark.

---

## Superseded: v3.0 («Living Product Craft»)

> Follows `/home/user/orca/projects/niche-catalogs/docs/DESIGN_METHODOLOGY.md` (v2.0).
> **Mission:** Fix the v2 "static Word document / wall of text" feel WITHOUT regressing into generic v1 "AI slop". CarrierShield must look and feel like a **living, tactile, modern freight-compliance & API tool** (Stripe × Attio × Linear × Ramp craft).

---

## 1. Core Transformation Goals (v2 → v3)

1. **Cut visible landing-page copy by ~55%** (target **≤ 280 visible words** on `/` before expanding drawers). Replace prose paragraphs and the massive 12-row documentation wall with crisp scannable UI, icons, and progressive disclosure.
2. **Make the Hero genuinely ALIVE (Interactive Risk Sandbox):**
   - Right column is a floating, elevated interactive product widget with **3 clickable live scenarios** + an **animated semi-circular SVG risk gauge** + live `/api/v1/carrier/{dot}` preview capability!
3. **Software-Native Typography & Tactile Depth:**
   - Replace the newspaper serif (`Newsreader`) with self-hosted **`Plus Jakarta Sans` (500, 600, 700, 800, SIL OFL)** for modern software display headings & bold KPI figures, paired with **`IBM Plex Sans` (400, 500, 600)** for crisp UI text and **`IBM Plex Mono` (400, 500, 600)** (`tabular-nums`) for USDOT numbers, scores, rule codes, and API code.
   - Keep `app/static/fonts/ibm-plex-sans-latin-400-normal.woff2` (asserted by tests) and remove unused Newsreader files only if not referenced anywhere.
   - Replace flat beige parchment (`#F8F7F4`) with crisp clean software surfaces (`#FFFFFF` / `#F7F8FA`), a subtle Hero technical dot-grid (`rgba(15,23,42,0.06)` masked radially), layered directional shadows (`0 1px 2px rgba(15,23,42,.05), 0 14px 36px -10px rgba(15,23,42,.12), 0 0 0 1px rgba(15,23,42,.06)`), and a **high-contrast dark interactive API showcase band (`#0B1117`)** to create real visual drama and rhythm!
4. **Kowalski / Freiberg Micro-Interactions (Zero Inline JS/Styles — Strict CSP!):**
   - Buttons: subtle `:active { transform: scale(0.98); }` with `160ms cubic-bezier(0.22, 1, 0.36, 1)`.
   - Hero Sandbox: clicking scenario pills smoothly animates the SVG gauge arc (`stroke-dashoffset` SVG presentation attribute — CSP safe!), rolls the score numeral (`80` ↔ `0` ↔ `90`), swaps rule bars with crisp staggered fade-slide, and updates the verdict strip.
   - API Playground (dark section): clickable **`cURL` | `Python` | `JSON`** tabs, **`Copy`** → **`Copied ✓`** feedback, AND a real **`▶ Run Live`** button that calls `GET /api/v1/carrier/264184`, measures live latency (`ms`), and displays the real FMCSA JSON payload right inside the dark terminal!
   - Press `/` anywhere outside an input to focus the Hero USDOT search bar (subtle `/` keycap hint inside the search input).
   - Gentle scroll-reveal via `IntersectionObserver` (`prefers-reduced-motion` respected; visible immediately if JS disabled).

---

## 2. Exact Design Tokens

- **Light Surfaces:** `--bg: #F7F8FA`, `--surface: #FFFFFF`, `--surface-muted: #F1F5F9`, `--border: #E2E8F0`, `--border-strong: #CBD5E1`
- **Dark Showcase Band:** `--dark-bg: #0B1117`, `--dark-surface: #111923`, `--dark-border: rgba(255,255,255,0.09)`, `--dark-ink: #F8FAFC`, `--dark-muted: #94A3B8`
- **Ink:** `--ink: #0F172A`, `--ink-2: #475569`, `--ink-muted: #64748B`
- **Brand Accent:** `--accent: #059669`, `--accent-hover: #047857`, `--accent-soft: #ECFDF5`, `--accent-border: #A7F3D0`
- **Semantic Risk Tiers:**
  - `LOW` (`0–24`): `#059669` / tint `#ECFDF5`
  - `MODERATE` (`25–44`): `#D97706` / tint `#FFFBEB`
  - `HIGH` (`45–69`): `#EA580C` / tint `#FFF7ED`
  - `CRITICAL` (`70–100`): `#DC2626` / tint `#FEF2F2`
- **Radii:** `--r-sm: 6px`, `--r-md: 10px`, `--r-lg: 14px`, `--r-pill: 999px`

---

## 3. Exact Section Blueprint (`index.html` — Target ≤ 280 Visible Words!)

### Header (`base.html`)
- Sticky clean translucent white bar (`backdrop-filter: blur(10px)`, `rgba(255,255,255,0.88)`, `1px solid #E2E8F0`), height `60px` desktop (`56px` top row + compact `38px` nav strip on `<640px`).
- Crisp geometric inline SVG shield mark + `CarrierShield` + subtle `by VelaGrid` tag.
- Nav: `Lookup`, `Batch Screener`, `API Docs` + tactile emerald CTA `Pro waitlist` (Pro is planned, not live).

### Section 1: Hero (50/50 split on subtle dot-grid backdrop)
- **Left:**
  - Live status pill with gentle pulsing emerald dot (`@keyframes pulse`): `Live FMCSA Census · az4n-8mr2`
  - `H1` (**6 words**, `Plus Jakarta Sans` 800, ~52px desktop, `-0.035em` tracking): **`Catch fake carriers before tendering freight.`**
  - Subhead (**11 words**): `Instant USDOT check and deterministic 0–100 double-brokering risk score.`
  - Elevated unified search bar (`action="/search"`): USDOT/name input with `/` kbd hint + compact state `<select>` + emerald `Screen` button.
  - Interactive Quick-Try chips (`264184 Schneider`, `239039 FedEx`, `80806 J.B. Hunt`) — clicking navigates to `/carrier/{dot}` (keeps all links real & SEO-crawlable!).
  - 3 tiny inline-SVG trust ticks: `Free lookup` · `No login` · `Direct DOT data`.
- **Right — Interactive Risk Sandbox (`data-sandbox`):**
  - Elevated floating app card with crisp top toolbar containing **3 interactive scenario tabs** (`role="tablist"`):
    1. **`Shell Alert · 80`** (active default, SSR-rendered!):
       - Badge: `SYNTHETIC EXAMPLE · NOT A REAL CARRIER`
       - Title: `Demo Freight Risk Specimen` (`USDOT 0000000 · Active · 41d · 0 trucks`)
       - Animated semi-circular SVG Risk Gauge showing `80 / 100` (`CRITICAL RISK`, crimson arc)
       - Compact visual rule bars with real `risk_engine.py` codes summing strictly to `80`:
         - `ZERO_POWER_UNITS` (`+25`) · `NEW_AUTHORITY_90D` (`+25`) · `MISSING_MCS150` (`+12`) · `ADDRESS_OR_PHONE_GAP` (`+10`) · `FREE_WEBMAIL_DOMAIN` (`+8`)
       - Action bar: crimson alert dot + **`Hold load — verify COI & FMCSA phone directly.`**
    2. **`Schneider · 0`** (`USDOT 264184 · REAL CARRIER`):
       - Smoothly sweeps SVG arc down to `0 / 100` (`LOW RISK`, emerald!), shows `9,866 power units · 41y active`, green credit chips `ESTABLISHED_AUTHORITY (−8)` & `LARGE_STABLE_FLEET (−6)`, and live link **`Open full dossier →`** (`/carrier/264184`).
       - Even better: clicking can optionally fetch `/api/v1/carrier/264184` (with clean instant fallback to embedded verified snapshot so it's instantaneous and works offline too!).
    3. **`Out of Service · 90`** (`SYNTHETIC EXAMPLE · NOT A REAL CARRIER`):
       - Sweeps SVG arc to `90 / 100` (`CRITICAL RISK`), shows exact `risk_engine.py` codes: `INACTIVE_STATUS (+45)` + `UNSATISFACTORY_SAFETY_RATING (+45)` = `90`! Action bar: **`Do not tender — operating authority inactive.`**

### Section 2: Interactive Signal Explorer + Expandable Audit Drawer (`#methodology`)
- Tight header: **`Four signals. Every point explained.`** + 1-line subhead: `Deterministic rules from public FMCSA filings—never a black-box score.`
- **4 tactile interactive signal cards** (2×2 or 4-col clean grid with inline SVG icons, compact weight pills, ZERO prose walls):
  1. **Authority** (`+45` Inactive · `+25` <90d · `−8` 3y+)
  2. **Fleet** (`+25` 0 units · `+15` >4 drivers/unit · `−6` 10+ units)
  3. **Filings** (`+18` MCS-150 >24m · `+12` Missing)
  4. **Contact** (`+10` PO Box / no phone · `+8` Free webmail)
- Directly below: sleek `<details class="rules-drawer">` toggle button **`Inspect all 12 scoring rules & tier thresholds`** (closed by default! Opens cleanly to show the full auditable 12-rule table + 4 tier badges for compliance auditors without bloating the resting landing page!).

### Section 3: High-Contrast Dark Interactive API & Batch Playground (`#api-playground`)
- Full-width rich dark band (`#0B1117`) with subtle top/bottom hairline borders — creates awesome visual contrast and makes developers smile!
- **Left (42%):**
  - Eyebrow: `AUTOMATION & BATCH`
  - Headline: **`Screen 1 carrier or 500 via API.`**
  - Short line: `Drop carrier checks into your TMS, Slack bot, or onboarding queue.`
  - 3 crisp dark stat pills: `20 free / 500 Pro planned` · `JSON & CSV` · `OpenAPI 3.1`
  - Buttons: emerald `Open Batch Screener →` (`/batch`) + ghost `API Docs` (`/docs`).
- **Right (58%) — Interactive Terminal Explorer:**
  - Crisp macOS/app terminal chrome with **3 tabs**: **`cURL`** · **`Python`** · **`Live JSON`** + right-side **`▶ Run Live`** button & **`Copy`** button (with animated `Copied ✓` state).
  - Clicking **`▶ Run Live`** calls real `GET /api/v1/carrier/264184`, switches to **`Live JSON`** tab, displays `200 OK · XXms` emerald latency badge, and pretty-prints the real live JSON response (`dot_number`, `legal_name`, `status`, `power_units`, `risk.score`, `risk.level`, `risk.factors`)! (Graceful error state if offline.)

### Section 4: Compact Pricing Comparison + Pro Early Access (`#pricing` & `#pro-access`)
- **2-column balanced layout** (no vertical sprawl!):
  - **Left:** Tight 5-row comparison table (`CarrierShield Pro $49/mo (planned)` highlighted cleanly in emerald tint vs `Carrier411 $149–$249/mo`) — concise 2–4 word cells (`Free, no login`, `Every rule shown`, `20 free · 500 Pro planned`, `Included REST API`, `Cancel anytime`).
  - **Right:** Tactile elevated **Pro waitlist** card (`#pro-access`):
    - Compact 3-step horizontal chip strip: `1. Email` → `2. Reply <24h` → `3. Activate`
    - Form (keeps exact field names `email`, `company`, `monthly_volume`, `website` honeypot, `data-lead-form` hook, `POST /api/v1/leads`)
    - Full-width emerald button `Join the Pro waitlist` + crisp micro-trust line: `No card · nothing billed`.
- Compact 1-line verification disclaimer + sleek footer.

---

## 4. Inner Pages (`carrier.html`, `batch.html`, `search.html`, `privacy.html`, `terms.html`, `error.html`)
- **`carrier.html`:** Upgrade the score display into a crisp **SVG semi-circular Risk Arc Gauge** (color-coded by risk tier, with tabular numeral), crisp elevated KPI tiles (`Power Units`, `Drivers`, `Authority Added`, `MCS-150 Updated`), clean `Plus Jakarta Sans` headings, structured 2-column ledger, cargo chips, and emerald-accent Watchlist form. Preserve `@media print` cleanliness and ALL existing data fields, JSON-LD, Export JSON, and Watchlist hooks.
- **`batch.html`:** Clean split layout with elevated form card on left and dark interactive batch curl panel (with working Copy button) + limit chips on right. Keep `data-batch-form`, `data-sample-batch`, `data-export-csv`, and exact CSV injection sanitization intact!
- **`search.html`, `privacy.html`, `terms.html`, `error.html`:** Cleanly inherit the new v3 tokens, typography, and tactile surfaces.

---

## 5. Strict Engineering & Security Invariants (DO NOT BREAK)
- Keep `STRICT_CSP` (`default-src 'self'; script-src 'self'; style-src 'self'`), ZERO inline `<script>`, ZERO inline `style="..."` attributes (use CSS classes or SVG presentation attributes like `stroke-dashoffset`!).
- Keep `static_url()` SHA-256 cache-busting and `Cache-Control` headers intact in `app/main.py` and `app/templates/base.html`.
- Keep ALL 77 existing pytest assertions passing (check `test_app.py` and `test_audit_regressions.py` before editing).
- Keep all fonts self-hosted in `app/static/fonts/` with SIL OFL license files.
- **Playwright / Chromium QA required before `worker_done`:** verify visible word count on `/` ≤ 320, `console.error == 0`, `overflow-x == 0`, test clicking Hero Sandbox tabs (`Shell Alert 80` → `Schneider 0` → `Out of Service 90`), test clicking API tabs & `▶ Run Live`, inspect ALL screenshots via `Read`, then delete temporary screenshot files before finishing.
