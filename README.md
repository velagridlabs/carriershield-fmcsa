# CarrierShield by VelaGrid

> **Public Beta:** Verify critical outputs independently while active hardening is underway.

Instant U.S. DOT / FMCSA motor carrier verification, deterministic **Double-Brokering & Compliance Risk Scoring (0–100)**, batch USDOT screening with CSV export, programmatic SEO carrier pages, and a FastAPI REST API.

Grounded in authoritative U.S. DOT / FMCSA federal compliance registries (census, federal out-of-service orders, operating-authority status and grant history, BIPD insurance filings, authority suspension orders, and 24-month crash records) — delivering auditable, zero-hallucination carrier verdicts through a zero-maintenance hosted web UI, REST API, batch screener, and MCP server.

## What is live vs planned

| Live now (Public Beta, free) | Planned (Pro waitlist, not live, not billed) |
|---|---|
| Instant USDOT / MC lookup with rule-by-rule risk score | 500-carrier batches (planned) |
| 20-row batch with full supplemental screening + CSV export | Automated watchlist monitoring and alerts (planned) |
| Free public REST API (`/api/v1`, 60 req/min per IP) | Paid Pro API keys with an SLA (planned) |
| Open-source MCP server ([`carriershield-mcp`](https://github.com/velagridlabs/carriershield-mcp)) | |

Pro copy on the site, in `llms.txt` and here must keep the planned items labelled as Waitlist / Planned until they ship (`tests/test_positioning_honesty.py`). The code for them is in this repository (see *Pro access and watchlist* below); the hosted site switches its own copy only when the operator puts Pro on sale with `PRO_CHECKOUT_URL`. No SLA is offered: it stays planned.

## Features

- **SSR B2B Web UI (`/`)**: Instant USDOT or carrier name search, 3 live USDOT examples, a Live-now vs Planned plan comparison, and a Pro waitlist form (Pro is planned, not live; nothing is billed).
- **Programmatic SEO Carrier Pages (`/carrier/{dot_number}`)**: Dynamic `<title>`, meta description, canonical URL, `Organization` JSON-LD, deterministic Risk Score breakdown, complete FMCSA authority/fleet/cargo profile, Export JSON, and a waitlist form for the planned watchlist alerts.
- **Batch USDOT Screener (`/batch`)**: Paste or upload (CSV/TSV, header optional) up to 20 USDOT or MC numbers for one-shot batch FMCSA screening and RFC-4180 CSV export (with spreadsheet formula-injection neutralization). Lines without a valid number are skipped and named, never fatal.
- **Messy identifiers everywhere (`app/identifiers.py`)**: search, `/carrier/*`, `/api/v1/carrier/*`, `/batch` and `/api/v1/batch` share one grammar: `USDOT#264184`, `USDOT 264184`, `DOT: 264184`, `US DOT 264184`, `000264184`, `264184.0`, `264,184`, and dockets `MC-133655` / `MC#133655` / `MC - 133655` / `MX-…` / `FF-…` (resolved to the USDOT through census `docket1-3`, ranked like the Actor). Pasted CSV rows (`"264184","ACME LLC"`, `ACME LLC,264184`, `USDOT#264184, MC-133655`) pick one carrier per row. Bare digits in the search box are also tried as an MC docket; they open a carrier only when they match a USDOT. A docket-only match is never opened automatically: the page says `No USDOT <n>; did you mean MC-<n>?` with a direct link, and `/api/v1/search` returns the same as `did_you_mean` / `match_note`. Name searches list active USDOT registrations first, then exact names, names that start with the query as a whole word, other matches, then USDOT number (same order as the Actor). Every value is re-checked as 1-9 (USDOT) / 1-8 (docket) ASCII digits before any SoQL query.
- **Production REST API (`/docs`)**:
  - `GET /api/v1/health` — Database and Socrata configuration health (never exposes secrets)
  - `GET /api/v1/carrier/{dot_number}` — Single carrier profile + risk breakdown, enriched in parallel with FMCSA insurance filings (`c5y8-a4uz`), authority suspension orders (`wb4f-neki`), 24-month crash history (`aayw-vxb3`), federal out-of-service orders (`p2mt-9ige`), operating-authority status (`inys-ebih`) and authority grant history (`yu5v-wbh6`). `operating_status` gives one broker-facing status that is never "Active" while an out-of-service order is in effect. Per-dataset status is in `datasets`; a failing dataset is reported `unavailable`, never fails the lookup and never adds risk points. Schemas and rule calibration: [`docs/SOCRATA_SCHEMAS.md`](docs/SOCRATA_SCHEMAS.md)
  - `GET /api/v1/search?q=...&state=...&limit=20` — Hardened carrier search by name, USDOT or MC docket (identifier results carry `matched_on`)
  - `POST /api/v1/batch` — Up to 20 distinct carriers per request: `dot_numbers` (strings or integers, any messy form, MC dockets included) and/or `text` (pasted lines or a CSV table). The response adds `invalid` (skipped inputs), `resolved_dockets` and `duplicates_removed`. Every row, cold or cached, runs the full supplemental suite like a single lookup: OOS orders, operating authority and authority grant history in three bulk queries (per-USDOT fallback if a bulk query fails), plus insurance, suspensions and crashes per USDOT, at most `BATCH_SUPPLEMENTAL_CONCURRENCY` (default 5) carriers at a time, each dataset bounded by `SUPPLEMENTAL_TIMEOUT_SECONDS`. One `time.monotonic()` budget, `BATCH_SUPPLEMENTAL_DEADLINE_SECONDS` (default 20), covers the whole request: docket and census lookups with their retries and every supplemental check. Per-request timeouts are clamped to the time left, no retry starts that cannot finish, and the census runs alongside the supplemental checks. Whatever has not answered by then is reported, not waited for: a USDOT whose census record did not answer comes back as a "Not checked" row (`datasets.census = "unavailable"`, `INCOMPLETE`, never `not_found`), and an MC docket whose lookup did not answer is listed in `not_checked`. Results are written through to the SQLite cache, so repeat lookups make no Socrata calls. Each row carries `screening_status` (`complete` / `incomplete`), `checks_status` (`checked` / `not_checked` per dataset) and `missing_checks`; the response totals `screening_complete` / `screening_incomplete`
  - `POST /api/v1/leads` — Rate-limited Pro and watchlist waitlist signup (nothing is billed; Pro is planned)
- **SEO & AI Discovery**: `/robots.txt`, dynamic `/sitemap.xml` (populated from cached/viewed carriers), and `/llms.txt`.
- **Programmatic SEO**: `/carriers` state directory and `/carriers/{ST}` hubs (active carriers, largest fleets first, 50 per page), a sharded `/sitemap-index.xml` → `/sitemaps/core.xml` + `/sitemaps/carriers-{n}.xml` (5,000 URLs per shard, ordered by USDOT), and IndexNow support (`/{INDEXNOW_KEY}.txt`).
- **Security Hardening**: Strict SoQL input whitelisting & escaping, Jinja2 `autoescape=True`, safe JSON-LD serialization, strict CSP (`script-src 'self'`), security headers, token-bucket rate limiting, salted IP hashing, and non-root Docker runtime.

## Risk Engine Rules (Deterministic 0–100)

| Rule Code | Condition | Points | Severity |
|---|---|---:|---|
| `INACTIVE_STATUS` | `status_code != 'A'` | +45 | Critical |
| `NEW_AUTHORITY_90D` | Younger of USDOT `add_date` and latest first-time authority grant (`yu5v-wbh6`) is 90 days old or less | +25 | High |
| `YOUNG_AUTHORITY_180D` | Same date is 91–179 days old | +12 | Moderate |
| `UNSATISFACTORY_SAFETY_RATING` | `safety_rating == 'U'` (also withholds positive credits) | +45 | Critical |
| `DOCKET_AUTHORITY_INACTIVE` | Active USDOT & every MC/MX/FF docket Inactive | 0 | Info |
| `ESTABLISHED_AUTHORITY` | Active & `add_date` > 3 years ago, no new or young grant | -8 | Positive |
| `ZERO_POWER_UNITS` | Active motor carrier & `power_units == 0` (exempt: census `carship` only broker / freight forwarder / shipper codes B, F, S, I, T, unless `inys-ebih` shows active motor carrier authority) | +25 | High |
| `DRIVER_UNIT_ANOMALY` | `power_units > 0` & `total_drivers > power_units * 4` | +15 | High |
| `LARGE_STABLE_FLEET` | Active & `power_units >= 10` (no anomaly) | -6 | Positive |
| `OVERDUE_MCS150` | 49 CFR 390.19(b) due month (last USDOT digit; odd/even year from the next-to-last digit) has passed with no `mcs150_date` since the previous due date | +18 | High |
| `MISSING_MCS150` | `mcs150_date` missing | +12 | Moderate |
| `FREE_WEBMAIL_DOMAIN` | Commercial contact uses personal webmail (`gmail.com`, `yahoo.com`, `hotmail.com`, `outlook.com`, `aol.com`, etc.) | +8 | Moderate |
| `ADDRESS_OR_PHONE_GAP` | PO Box, missing/undeliverable physical address, or no phone | +10 | Moderate |
| `FMCSA_OUT_OF_SERVICE_ORDER` | Any `p2mt-9ige` order with no `rescind_date` — forces `CRITICAL` (score ≥ 85) and voids credits | +85 | Critical |
| `OOS_ORDER_RESCINDED` | Only rescinded OOS orders on file (shown as history) | 0 | Info |
| `OPERATING_AUTHORITY_INACTIVE` | For-hire carrier or broker, every `inys-ebih` authority Inactive/Withdrawn (voids credits) | +45 | Critical |
| `OPERATING_AUTHORITY_PENDING` | For-hire carrier or broker, only Pending authority (voids credits) | +45 | High |

**Authority age (T-055, same rule as the Actor).** `yu5v-wbh6` is queried for Active and Inactive rows (up to 500 per USDOT). Rows are grouped by docket number and authority type; only groups with an Active `Granted` row count, and each is dated from its earliest Active or Inactive row, so an old authority reinstated after a suspension (FMCSA writes a new `Granted` row) is not new. The newest such date is `carrier.authority_grant_date`. NEW / YOUNG is scored once, on the younger of that date and the census `add_date`; the factor detail starts "Triggered by …" and says when an entity with older authority added a further one. With no grant on file (`authority_history_status = "no_grant_on_file"`) or the dataset unavailable (`"unavailable"`), `add_date` decides alone. `authority_age_days` stays the USDOT registration age. Grant history is a screening check: if it does not answer, LOW is withheld.

Insurance, suspension and crash rules are listed in [`docs/SOCRATA_SCHEMAS.md`](docs/SOCRATA_SCHEMAS.md) and `/llms.txt`. A dataset that does not answer adds no points and is reported `unavailable`; for out-of-service orders the status then reads "USDOT Active · OOS not checked", never "Active".

Scores are clamped to `0–100`: `LOW` (0–24), `MODERATE` (25–44), `HIGH` (45–69), `CRITICAL` (70–100).

**Incomplete screening never reads LOW.** If the census or any supplemental dataset failed, timed out or was not queried, `risk.complete` is `false` and `risk.missing_checks` lists it. A score that would be `LOW` is reported as `risk.level = "INCOMPLETE"` (the score's own tier stays in `risk.score_level`). `MODERATE` / `HIGH` / `CRITICAL` are kept as floors, so a confirmed finding such as a live OOS order or cancelled insurance still surfaces while another dataset is down.

**When the census (`az4n-8mr2`) is rate-limited or down (T-067).** A 429 is never retried in a loop: a `Retry-After` of up to 2 s is waited out once; otherwise the census is paused for this process for `Retry-After` seconds (up to an hour), or without one for `CENSUS_429_PAUSE_SECONDS` (default 30) doubling per consecutive 429 up to `CENSUS_429_MAX_PAUSE_SECONDS` (default 900). After a pause a single request probes it again. Meanwhile a lookup serves, in order: the fresh cache, the stale cache, then FMCSA's SMS census (`kjg3-diqy`, "SMS Input - Motor Carrier Census Information": every active carrier, refreshed monthly by FMCSA, queried live, so there is no local snapshot or job to run). An SMS census row lacks the docket, safety rating, cargo and officers, so the response says `source` = SMS census, `datasets.census = "unavailable"`, `missing_checks` includes `census`, the verdict is never `LOW`, no stability credit applies, and the row is never cached, recorded in history or indexed for linkage (it is kept in memory for 15 minutes). Batch rows use it too (one IN-list query). When no source has the carrier, the API answers 503 with a `Retry-After` header and a `detail` that says what could not be checked; a USDOT missing from the SMS census is reported as possibly inactive, never as not found. `CENSUS_FALLBACK_ENABLED=false` turns the fallback off.

**Bursts of HTTP 5xx, searches and crawlers (2026-12-26 outage).** The backup census is retried on 5xx and timeouts for up to 25 s per lookup or search (a batch retries it at most twice), and supplemental checks repeat a quick 503. When the census does not answer, a name search uses the same backup census (active carriers only), then records already saved here; an MC/MX/FF number is resolved through FMCSA's authority file (`inys-ebih`). Such responses carry `source_note`, and each row carries `source` (`kjg3-diqy` or `saved`). If neither has a match the answer stays 503, because an inactive carrier would be missing from both. Known crawlers (`app/crawlers.py`, by user agent) are served saved records of any age and never cause an FMCSA request; for anything not saved they get 503 with `Retry-After: 86400`. `robots.txt` keeps them out of `/search` and `/api/`. Fetches made for a person by an assistant (`ChatGPT-User`, `Claude-User`, ...) are not treated as crawlers.

## Observed History & Shared-Contact Linkage (T-028)

> **Status:** built and tested on this branch, **not yet verified in production**. Until it is, product copy (landing page, `llms.txt`, store listings) stays silent about it, per the VelaGrid positioning standard. The carrier page shows the panels with their real coverage numbers.

**Append-only snapshot history** (`app/history.py`, tables `carrier_snapshots`, `carrier_change_events`, `carrier_observation`). Every lookup, batch row and refresh-job run records one observation of a flat, normalized state: BIPD policy status (`active` / `cancellation_pending` / `cancelled` / `unfiled`), latest primary-layer BIPD limit and insurer, operating-authority rollup, federal OOS order in effect, latest involuntary suspension order, USDOT status, safety rating, MCS-150 date, phone / email / physical and mailing address, legal / DBA name and fleet size.

- A snapshot is appended only when a known value differs from the last known value. Identical re-observations only advance `latest_observed_at` and `observation_count`; a cached replay or stale fallback (not newer than the latest observation) records nothing.
- A dataset that did not answer is `null` in the snapshot and never counts as a change.
- Each change is an event bounded by `previous_observed_at` (last observation with the old value) and `observed_at`. History starts at the first observation and is never back-filled: with one snapshot the API says so (`snapshot_count: 1`, `transition_count: 0`, "Observation started … 0 transitions observed so far").
- SQLite triggers reject `UPDATE` / `DELETE` on snapshots and change events. The tables are created with `CREATE … IF NOT EXISTS` on start, so existing databases migrate in place.

**Shared-contact linkage index** (`app/linkage.py`, tables `linkage_entities`, `linkage_keys`). Each indexed USDOT contributes normalized keys: 10-digit NANP phone (`phone`, `cell_phone`, `fax`), the full lower-cased email, and `STREET|CITY|ST|ZIP5` for the physical and mailing address. A lookup returns the other USDOT records sharing a key, with `matched_on`, `matched_fields`, `linked_dot`, `linked_legal_name`, `linked_status`, `linked_oos_in_effect`, `linked_revoked`, and `suppressed_shared_hubs_count`.

- Never keyed: invalid / fictitious phones (`555` exchange, repeated or sequential digits), placeholder emails (`none@`, `@example.com`), PO boxes, PMBs, `c/o`, registered / process-agent and general-delivery addresses, and addresses without a house number.
- Generic filing-agent email domains (BOC-3, process-agent, permit and filing services) and any identifier held by more than `LINKAGE_HUB_FANOUT` (default 6) USDOT records are reported as suppressed hubs, not links.
- Free webmail (`gmail.com`, `yahoo.com`, `outlook.com`, …) only matches on the exact full address, like any email. Domains are never linked.
- Within a batch every row is indexed before any row is linked, so links do not depend on input order.

| Rule Code | Condition | Points | Severity |
|---|---|---:|---|
| `OBSERVED_BIPD_LAPSE` | BIPD status observed moving to cancelled / pending / unfiled within 12 months | +12 | High |
| `OBSERVED_OOS_ORDER` | New federal OOS order observed within 12 months | +12 | High |
| `OBSERVED_AUTHORITY_LOSS` | Authority observed moving Active → Inactive / Pending within 12 months | +12 | High |
| `OBSERVED_USDOT_DEACTIVATION` | USDOT status observed moving from Active within 12 months | +12 | High |
| `OBSERVED_BIPD_LIMIT_DROP` | Latest BIPD limit observed falling within 12 months | +6 | Moderate |
| `OBSERVED_SAFETY_DOWNGRADE` | Safety rating observed falling to Conditional / Unsatisfactory | +6 | Moderate |
| `OBSERVED_NEW_SUSPENSION_ORDER` | New involuntary suspension order observed | +6 | Moderate |
| `OBSERVED_CONTACT_CHURN` | 2+ phone / email / address changes observed in 180 days | +5 | Moderate |
| `CHAMELEON_LINK_OUT_OF_SERVICE` | Shares a phone or exact email with a carrier under an unrescinded OOS order | +30 | High |
| `CHAMELEON_LINK_AUTHORITY_INACTIVE` | Shares a phone or exact email with a carrier whose every authority on file is inactive or withdrawn | +20 | High |
| `CHAMELEON_LINK_INACTIVE` | Shares a phone or exact email with an inactive USDOT registered before this one | +8 | Moderate |
| `CHAMELEON_ADDRESS_ONLY_LINK` | Same street address as an adverse carrier (shown, not scored) | 0 | Info |

Only the strongest chameleon rule fires. None of these rules void credits or count as a screening check, so the OOS `CRITICAL` floor (T-033) and the `INCOMPLETE` verdict (T-034) behave exactly as before.

```bash
# Re-check every observed USDOT and record what changed (cron this; deterministic USDOT order).
python -m app.snapshot_refresh --limit 5000 --pause 1.0
python -m app.snapshot_refresh --source cached --limit 25000   # start history for pSEO-seeded rows
python -m app.snapshot_refresh --dot 264184 --dot 3919006

# Build the linkage index from the full census CSV export (streamed, flat memory: a 500k-row
# file indexes in ~18 s at ~52 MB peak RSS), then the local cache, then OOS flags.
python -m app.linkage_index --census-csv census.csv --chunk 5000
python -m app.linkage_index --from-cache --oos-csv p2mt-9ige.csv --stats
```

Settings: `HISTORY_ENABLED` (default on), `LINKAGE_ENABLED` (default on), `LINKAGE_HUB_FANOUT` (2-100, default 6). A cached lookup that records nothing new costs one extra read-only SQLite connection (~0.4 ms).

## Pro Access and Watchlist (T-004)

> **Status:** built and tested, **not live on the hosted site**. Pro is a waitlist and nothing is billed until the operator sets both `API_KEY_PEPPER` and `PRO_CHECKOUT_URL`.

**Keys** (`app/api_keys.py`). A key is `csk_<key_id>_<secret>`. The database keeps the public `key_id`, a random salt and `HMAC-SHA256(API_KEY_PEPPER, salt:secret)`; the raw key is printed once at issuance. Comparison is constant-time and an unknown `key_id` costs the same work. A wrong, revoked or unusable key gets `401`, never a silent fall back to the free tier. Without a pepper of at least 16 characters, keys are off.

```bash
python -m app.api_keys issue --label "Acme Logistics" --email ops@acme.example
python -m app.api_keys list            # never prints secrets
python -m app.api_keys revoke <key_id>
python -m app.api_keys set-email <key_id> [email]   # no address = email alerts off
python -m app.api_keys webhook-secret <key_id>
```

| | No key (per IP) | `X-API-Key` (per key) |
|---|---:|---:|
| `/carrier`, `/search` | 60/min | 600/min |
| `/batch` requests | 15/min | 30/min, one batch over 20 at a time |
| Carriers per batch (500 planned for the hosted site) | 20 | 500 |

A large batch runs in chunks of 20, `PRO_BATCH_CHUNK_CONCURRENCY` (5) at a time, each chunk with the normal 20 s budget inside one `PRO_BATCH_DEADLINE_SECONDS` (90) budget, kept under the 100 s at which Cloudflare drops a response. Rows not reached in time come back `INCOMPLETE` / "Not checked", exactly like a free batch. All rows are indexed before any row is linked.

**Endpoints** (key required; shown in `/docs` only where keys are enabled): `GET /api/v1/account`, `PUT /api/v1/account/webhook` `{"url": "https://…"}`, `GET` / `POST /api/v1/watchlist`, `DELETE /api/v1/watchlist/{dot_number}`.

**Change detection** (`python -m app.watchlist_check`). Each run re-checks the watched carriers through the T-028 snapshot refresh and sends the new change events: USDOT status, insurance, out-of-service orders, operating authority, suspension orders, safety rating, MCS-150, phone, email, addresses and names (not fleet size). The first run only sets a carrier's baseline. A dataset that did not answer is never reported as a change. Run it from cron or a systemd timer; nothing schedules it by itself.

- Webhook and email keep separate cursors. A failed delivery is logged in `watchlist_deliveries` and retried on the next run with the same `delivery_id`, so receivers can drop repeats.
- Webhooks must be https on a public host. Every resolved address is checked, the connection goes to the checked address, and redirects are not followed.
- `--no-refresh` only delivers what is already recorded; `--dry-run` sends and records nothing. Overlapping runs exit with code 3.

Verify a webhook against the raw body:

```python
expected = "sha256=" + hmac.new(secret.encode(), f"{timestamp}.".encode() + raw_body, hashlib.sha256).hexdigest()
ok = hmac.compare_digest(expected, headers["X-CarrierShield-Signature"]) and abs(time.time() - int(timestamp)) < 300
```

## Local Development

```bash
uv venv --python 3.12 .venv
uv pip install --python .venv/bin/python -r requirements-dev.txt
cp .env.example .env
# Optional: set SOCRATA_APP_TOKEN in .env
.venv/bin/uvicorn app.main:app --reload --port 8000
```

## Running Tests

```bash
.venv/bin/pytest -v
```

## Programmatic SEO Seeding & IndexNow

```bash
# Seed active interstate carriers from FMCSA az4n-8mr2 (keyset paging, one SQLite
# transaction per page; cached insurance/revocation/crash enrichment is preserved).
# Each page is also checked for unrescinded out-of-service orders (p2mt-9ige) so state
# hubs never list a carrier under a live order as LOW; --skip-oos turns that off.
python -m app.seed_pseo --limit 25000 --batch-size 1000
python -m app.seed_pseo --limit 2000 --state TX --min-power-units 5 --dry-run

# Ping IndexNow after seeding (needs INDEXNOW_KEY; the app serves /{key}.txt).
python -m app.ping_indexnow --from-db --limit 10000 --dry-run
python -m app.ping_indexnow --urls https://carriershield.velagridlabs.com/carriers/TX
```

Both CLIs read `SOCRATA_APP_TOKEN`, `DATABASE_PATH` and `INDEXNOW_KEY` from the environment or a local `.env`; key values are never printed.
In Docker: `docker compose exec carriershield python -m app.seed_pseo --limit 25000`.

## Docker Deployment (Behind Caddy)

```bash
cp .env.example .env
# Configure SOCRATA_APP_TOKEN, PUBLIC_BASE_URL=https://carriershield.velagridlabs.com, IP_HASH_SALT
mkdir -p data && chown 10001:10001 data
docker compose up -d --build
```

Container listens on `8000` and maps to `127.0.0.1:3300` on the host for reverse proxying via Caddy:

```caddyfile
carriershield.velagridlabs.com {
    reverse_proxy 127.0.0.1:3300
}
```

### Production (`hel1`, https://carriershield.velagridlabs.com)

Production runs on `hel1` behind the shared Caddy container (`deploy-caddy-1`,
Caddyfile at `/opt/deckme/deploy/Caddyfile`). The `docker-compose.prod.yml`
override names the container `carriershield-app` and joins it to the external
`deploy_default` network so Caddy proxies to `carriershield-app:8000` directly.
DNS is a proxied Cloudflare `A` record in the `velagridlabs.com` zone (SSL mode
Full (strict); Caddy obtains the origin certificate via ACME HTTP-01).

```bash
cd /opt/carriershield
docker compose -f docker-compose.yml -f docker-compose.prod.yml up -d --build
```
