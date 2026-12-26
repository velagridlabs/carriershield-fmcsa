"""FastAPI application for CarrierShield by VelaGrid (SSR Web UI + REST API + pSEO)."""

from __future__ import annotations

import hashlib
import hmac
import ipaddress
import json
import logging
import math
import posixpath
from contextlib import asynccontextmanager
from datetime import date, datetime, timezone
from pathlib import Path
from typing import Any
from xml.sax.saxutils import escape as xml_escape

import jinja2
from fastapi import FastAPI, File, Form, HTTPException, Query, Request, Response, Security, UploadFile
from fastapi.responses import FileResponse, HTMLResponse, PlainTextResponse, RedirectResponse
from fastapi.security import APIKeyHeader
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates
from markupsafe import Markup
from pydantic import ValidationError
from starlette.types import ASGIApp, Message, Receive, Scope, Send

from app import __version__
from app.alerts import WebhookURLError, validate_webhook_url
from app.api_keys import ApiKeyRecord, ApiKeyStore
from app.census_fallback import search_source_note
from app.config import Settings, get_settings
from app.crawlers import ASSISTANT_AGENTS, is_crawler
from app.db import Database, TokenBucketRateLimiter, hash_ip
from app.field_study import DEFAULT_PRESET, presets_for, tiers_attr, void_codes_attr
from app.field_study import RULES as FIELD_RULES
from app.fmcsa import (
    FMCSAClient,
    FMCSANotFoundError,
    FMCSASavedOnlyError,
    FMCSAUpstreamError,
    FMCSAValidationError,
    validate_dot_number,
)
from app.identifiers import (
    Identifier,
    ParsedBatch,
    extract_search_identifier,
    merge_batches,
    parse_batch_entries,
    parse_batch_text,
    parse_identifier,
)
from app.models import (
    AccountResponse,
    BatchRequest,
    BatchResponse,
    CarrierHistory,
    CarrierProfile,
    CarrierResponse,
    HealthDatabaseInfo,
    HealthFMCSAInfo,
    HealthResponse,
    LeadRequest,
    LeadResponse,
    SearchResponse,
    SearchResultItem,
    WatchlistAddRequest,
    WatchlistAddResponse,
    WatchlistItem,
    WatchlistResponse,
    WebhookRequest,
)
from app.pseo import (
    HUB_PAGE_SIZE,
    STATE_NAMES,
    TERRITORY_CODES,
    build_sitemap_index,
    build_urlset,
    carrier_shard_entries,
    core_sitemap_entries,
    hub_url,
    iso_date,
    normalize_state_code,
    page_count,
    parse_page_number,
)
from app.risk_engine import RISK_DISCLAIMER
from app.watchlist import WatchlistFullError, WatchlistStore

BASE_DIR = Path(__file__).resolve().parent
TEMPLATES_DIR = BASE_DIR / "templates"
STATIC_DIR = BASE_DIR / "static"

US_STATES: tuple[str, ...] = (
    "AL", "AK", "AZ", "AR", "CA", "CO", "CT", "DE", "DC", "FL",
    "GA", "HI", "ID", "IL", "IN", "IA", "KS", "KY", "LA", "ME",
    "MD", "MA", "MI", "MN", "MS", "MO", "MT", "NE", "NV", "NH",
    "NJ", "NM", "NY", "NC", "ND", "OH", "OK", "OR", "PA", "RI",
    "SC", "SD", "TN", "TX", "UT", "VT", "VA", "WA", "WV", "WI",
    "WY",
)

# Largest legitimate request is a 20-carrier batch (pasted or a small CSV) or a lead form.
MAX_REQUEST_BODY_BYTES = 64 * 1024
# A 500-row pasted table, accepted only on the batch API with an X-API-Key header.
MAX_KEYED_BATCH_BODY_BYTES = 256 * 1024
MAX_BATCH_CARRIERS = 20
MAX_INVALID_LISTED = 50

STRICT_CSP = (
    "default-src 'self'; "
    "script-src 'self'; "
    "style-src 'self'; "
    "img-src 'self' data:; "
    "font-src 'self'; "
    "connect-src 'self'; "
    "object-src 'none'; "
    "base-uri 'self'; "
    "frame-ancestors 'none'; "
    "form-action 'self'"
)

# Swagger UI and ReDoc load their assets from CDNs and use inline bootstrap code.
DOCS_CSP = (
    "default-src 'self'; "
    "script-src 'self' 'unsafe-inline' https://cdn.jsdelivr.net; "
    "style-src 'self' 'unsafe-inline' https://cdn.jsdelivr.net https://fonts.googleapis.com; "
    "img-src 'self' data: https://fastapi.tiangolo.com https://cdn.redoc.ly; "
    "font-src 'self' https://cdn.jsdelivr.net https://fonts.gstatic.com; "
    "worker-src 'self' blob:; "
    "connect-src 'self'; "
    "object-src 'none'; "
    "base-uri 'self'; "
    "frame-ancestors 'none'"
)


# Browsers' built-in XML viewer injects inline styles; the sitemap has no active content.
XML_CSP = "default-src 'none'; style-src 'unsafe-inline'; img-src data:; frame-ancestors 'none'"


def _safe_jsonld_filter(value: Any) -> Markup:
    """Serialize an object to JSON safe for embedding inside <script type='application/ld+json'>."""
    dumped = json.dumps(value, ensure_ascii=True, separators=(",", ":"))
    escaped = (
        dumped.replace("<", "\\u003c")
        .replace(">", "\\u003e")
        .replace("&", "\\u0026")
        .replace("\u2028", "\\u2028")
        .replace("\u2029", "\\u2029")
    )
    return Markup(escaped)


def _hash_static_files() -> dict[str, str]:
    """Map each file under STATIC_DIR (relative POSIX path) to its 10-char SHA-256 prefix."""
    root = STATIC_DIR.resolve()
    return {
        path.relative_to(STATIC_DIR).as_posix(): hashlib.sha256(path.read_bytes()).hexdigest()[:10]
        for path in sorted(STATIC_DIR.rglob("*"))
        if path.is_file() and path.resolve().is_relative_to(root)
    }


def _build_templates() -> Jinja2Templates:
    env = jinja2.Environment(
        loader=jinja2.FileSystemLoader(str(TEMPLATES_DIR)),
        autoescape=jinja2.select_autoescape(
            enabled_extensions=("html", "htm", "xml"),
            default_for_string=True,
            default=True,
        ),
        trim_blocks=True,
        lstrip_blocks=True,
    )
    env.filters["safe_jsonld"] = _safe_jsonld_filter
    static_hashes = _hash_static_files()

    def static_url(path: str) -> str:
        # Normalizing against "/" collapses ".." so the URL cannot climb out of /static/.
        clean = posixpath.normpath("/" + path.lstrip("/")).lstrip("/")
        digest = static_hashes.get(clean)
        return f"/static/{clean}?v={digest}" if digest else f"/static/{clean}"

    env.globals["static_url"] = static_url
    return Jinja2Templates(env=env)


def _lead_message(dot_number: str | None, *, pro_live: bool = False) -> str:
    """Waitlist acknowledgement. Unless Pro is on sale here, never promise access or billing."""
    if pro_live:
        return "Thanks, we have your request and will email you about CarrierShield Pro."
    if dot_number:
        return (
            f"You're on the waitlist for USDOT {dot_number}. Automated watchlist alerts are planned and "
            "not live yet; nothing is billed. We will email you when monitoring launches."
        )
    return (
        "You're on the CarrierShield Pro waitlist. Pro (500-carrier batches, watchlist alerts, API keys) "
        "is planned and not live yet; nothing is billed. We will email you when it launches."
    )


def _is_trusted_proxy_peer(host: str | None) -> bool:
    if not host:
        return False
    if host in {"127.0.0.1", "::1", "localhost", "testclient"}:
        return True
    try:
        ip_obj = ipaddress.ip_address(host)
        return ip_obj.is_loopback or ip_obj.is_private
    except ValueError:
        return False


def _get_client_ip(request: Request, settings: Settings) -> str:
    """Resolve the client IP, trusting only what our own reverse proxy appended.

    X-Forwarded-For is client-controlled on the left and proxy-appended on the right,
    so walk it right-to-left and stop at the first non-internal address.
    """
    peer = request.client.host if request.client else "unknown"
    if not (settings.trust_proxy_headers and _is_trusted_proxy_peer(peer)):
        return peer
    resolved = peer
    hops = ",".join(request.headers.getlist("x-forwarded-for")).split(",")
    for hop in reversed(hops):
        try:
            address = ipaddress.ip_address(hop.strip())
        except ValueError:
            break
        resolved = str(address)
        if not (address.is_private or address.is_loopback):
            break
    return resolved


def _rate_limit_key(client_ip: str) -> str:
    """Group IPv6 clients by /64, since one host controls that entire range."""
    try:
        address = ipaddress.ip_address(client_ip)
    except ValueError:
        return client_ip
    if isinstance(address, ipaddress.IPv6Address):
        if address.ipv4_mapped:
            return str(address.ipv4_mapped)
        return str(ipaddress.ip_network(f"{address}/64", strict=False))
    return client_ip


class BodySizeLimitMiddleware:
    """Reject oversized request bodies before any parser buffers them into memory."""

    def __init__(self, app: ASGIApp, max_bytes: int, keyed_batch_max_bytes: int = 0) -> None:
        self.app = app
        self.max_bytes = max_bytes
        self.keyed_batch_max_bytes = max(max_bytes, keyed_batch_max_bytes)

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return

        too_large = PlainTextResponse("Request body too large.", status_code=413)
        headers = dict(scope["headers"])
        max_bytes = self.max_bytes
        if scope["path"] == "/api/v1/batch" and headers.get(b"x-api-key"):
            max_bytes = self.keyed_batch_max_bytes
        declared = headers.get(b"content-length", b"")
        if declared.isdigit() and int(declared) > max_bytes:
            await too_large(scope, receive, send)
            return

        body = bytearray()
        more_body = True
        while more_body:
            message = await receive()
            if message["type"] != "http.request":
                return
            body.extend(message.get("body", b""))
            more_body = message.get("more_body", False)
            if len(body) > max_bytes:
                await too_large(scope, receive, send)
                return

        replayed = False

        async def replay() -> Message:
            nonlocal replayed
            if replayed:
                return await receive()
            replayed = True
            return {"type": "http.request", "body": bytes(body), "more_body": False}

        await self.app(scope, replay, send)


def _build_carrier_jsonld(carrier: CarrierProfile, canonical_url: str) -> dict[str, Any]:
    org: dict[str, Any] = {
        "@context": "https://schema.org",
        "@type": "Organization",
        "name": carrier.legal_name,
        "url": canonical_url,
        "identifier": {
            "@type": "PropertyValue",
            "propertyID": "USDOT",
            "value": carrier.dot_number,
        },
    }
    if carrier.dba_name:
        org["alternateName"] = carrier.dba_name
    if carrier.phone:
        org["telephone"] = carrier.phone
    if carrier.phy_street or carrier.phy_city or carrier.phy_state:
        org["address"] = {
            "@type": "PostalAddress",
            "streetAddress": carrier.phy_street or "",
            "addressLocality": carrier.phy_city or "",
            "addressRegion": carrier.phy_state or "",
            "postalCode": carrier.phy_zip or "",
            "addressCountry": carrier.phy_country or "US",
        }
    return org


def _history_axis(history: CarrierHistory) -> dict[str, Any]:
    """Tick positions (0-100) of observed transitions on the observation-window axis.

    Pure SVG presentation data (x attributes), so the page stays strict-CSP safe.
    """
    def ts(iso: str | None) -> float | None:
        if not iso:
            return None
        try:
            return datetime.fromisoformat(iso).timestamp()
        except ValueError:
            return None

    start, end = ts(history.observation_window_start), ts(history.latest_observed_at)
    ticks: list[dict[str, Any]] = []
    if start is not None and end is not None:
        span = max(end - start, 1.0)
        for t in history.transitions:
            at = ts(t.observed_at)
            if at is None:
                continue
            x = round(2 + 96 * min(1.0, max(0.0, (at - start) / span)), 2)
            ticks.append({"x": x, "direction": t.direction})
    return {"ticks": ticks, "single": history.snapshot_count <= 1}


def _parse_batch_textarea(raw_text: str) -> list[str]:
    """Identifier labels in pasted batch text (USDOT digits, or ``MC-123`` for dockets)."""
    return [ident.label for ident in parse_batch_text(raw_text).identifiers]


def _batch_input_error(parsed: ParsedBatch, limit: int = MAX_BATCH_CARRIERS) -> str | None:
    """Why a parsed batch cannot run, naming what could not be read; None when it can."""
    if not parsed.identifiers:
        if parsed.invalid:
            shown = ", ".join(f"“{x}”" for x in parsed.invalid[:5])
            more = f" and {len(parsed.invalid) - 5} more" if len(parsed.invalid) > 5 else ""
            return (
                f"No USDOT or MC numbers found. Could not read: {shown}{more}. "
                "Enter USDOT numbers (e.g. 264184 or USDOT# 264184) or dockets (e.g. MC-133655)."
            )
        return "Please enter at least 1 USDOT or MC number to screen."
    if len(parsed.identifiers) > limit:
        return (
            f"You submitted {len(parsed.identifiers)} distinct carriers. "
            f"{'Free batch screening' if limit == MAX_BATCH_CARRIERS else 'Batch screening with this key'}"
            f" is limited to {limit} per run."
        )
    return None


def _identifier_match_note(
    ident: Identifier | None,
    items: list[SearchResultItem],
    *,
    state: str | None,
    usdot_elsewhere: bool,
) -> tuple[str | None, str | None]:
    """(did_you_mean, match_note) for an identifier search; (None, None) for names.

    ``did_you_mean`` is set only for bare digits that are no USDOT number but match an MC
    docket. ``usdot_elsewhere``: the USDOT exists but the state filter hid it, so it must not
    be reported as missing.
    """
    if ident is None or not items:
        return None, None
    if ident.kind == "dot":
        usdot_hit = any(i.matched_on == f"USDOT {ident.number}" for i in items)
        docket = f"MC-{ident.number}"
        if usdot_hit:
            return None, (
                f"{ident.number} is a USDOT number and also docket {docket}. "
                "Pick the carrier you mean."
            )
        if usdot_elsewhere:
            return None, (
                f"USDOT {ident.number} is registered outside {state}. "
                f"The result{'' if len(items) == 1 else 's'} below match{'es' if len(items) == 1 else ''} "
                f"docket {docket}."
            )
        where = "the carrier below" if len(items) == 1 else "these registrations"
        return docket, (
            f"No USDOT {ident.number}; did you mean {docket}? It is listed on {where}."
        )
    if len(items) > 1:
        return None, f"{ident.label} is listed on more than one USDOT registration."
    return None, None


def _batch_response(
    results: list[CarrierResponse],
    not_found: list[str],
    *,
    parsed: ParsedBatch | None = None,
    resolved: dict[str, str] | None = None,
    not_checked: list[str] | None = None,
) -> BatchResponse:
    incomplete = sum(1 for r in results if r.screening_status != "complete")
    unchecked = list(not_checked or [])
    return BatchResponse(
        requested=len(results) + len(not_found) + len(unchecked),
        # Census records that answered; a USDOT whose census did not answer is a result row
        # (marked incomplete) but not "found".
        found=sum(1 for r in results if r.datasets.census != "unavailable"),
        not_found=not_found,
        not_checked=unchecked,
        results=results,
        disclaimer=RISK_DISCLAIMER,
        screening_complete=len(results) - incomplete,
        screening_incomplete=incomplete,
        invalid=(parsed.invalid[:MAX_INVALID_LISTED] if parsed else []),
        resolved_dockets=resolved or {},
        duplicates_removed=(parsed.duplicates if parsed else 0),
    )


def create_app(
    *,
    settings: Settings | None = None,
    db: Database | None = None,
    fmcsa_client: FMCSAClient | None = None,
    rate_limiter: TokenBucketRateLimiter | None = None,
) -> FastAPI:
    cfg = settings or get_settings()
    logging.basicConfig(
        level=getattr(logging, cfg.log_level, logging.INFO),
        format="%(asctime)s %(levelname)s [%(name)s] %(message)s",
    )

    database = db or Database(cfg.database_path)
    owns_client = fmcsa_client is None
    client = fmcsa_client or FMCSAClient(cfg, database)
    limiter = rate_limiter or TokenBucketRateLimiter()
    if cfg.ip_hash_salt in {Settings().ip_hash_salt, "change-me-in-production"}:
        logging.getLogger(__name__).warning(
            "IP_HASH_SALT is a public default; set a random value so stored IP hashes cannot be reversed."
        )
    templates = _build_templates()
    templates.env.globals["pro_live"] = cfg.pro_live
    templates.env.globals["pro_checkout_url"] = cfg.pro_checkout_url if cfg.pro_live else ""
    # Advertised limits come from the settings that enforce them.
    templates.env.globals["pro_batch_max"] = cfg.pro_batch_max_carriers
    templates.env.globals["pro_api_rpm"] = cfg.rate_limit_pro_api_rpm
    api_keys = ApiKeyStore(database, cfg.api_key_pepper)
    watchlists = WatchlistStore(database)
    large_batches: set[str] = set()  # key_ids with a >20-carrier batch in flight
    # Documented (and shown in /docs) only where keys can actually be used.
    key_docs = (
        [Security(APIKeyHeader(name="X-API-Key", auto_error=False, description="Pro API key"))]
        if cfg.api_keys_enabled
        else []
    )
    if cfg.pro_checkout_url and not cfg.api_keys_enabled:
        logging.getLogger(__name__).warning(
            "PRO_CHECKOUT_URL is set but API_KEY_PEPPER is not; Pro stays labelled as a waitlist."
        )

    @asynccontextmanager
    async def lifespan(_app: FastAPI):
        yield
        if owns_client:
            await client.aclose()
        if db is None:
            database.close()

    app = FastAPI(
        title="CarrierShield by VelaGrid API",
        description=(
            "Instant U.S. DOT / FMCSA motor carrier verification, deterministic "
            "double-brokering & compliance risk scoring (0-100), and batch screening API."
        ),
        version=__version__,
        docs_url="/docs",
        redoc_url="/redoc",
        # The default validator badge calls validator.swagger.io, which the CSP blocks.
        swagger_ui_parameters={"validatorUrl": None},
        lifespan=lifespan,
    )

    # Expose internals on app.state for clean inspection/testing
    app.state.settings = cfg
    app.state.db = database
    app.state.fmcsa = client
    app.state.rate_limiter = limiter
    app.state.api_keys = api_keys

    app.mount("/static", StaticFiles(directory=str(STATIC_DIR)), name="static")
    # Added first so the security-headers middleware below also wraps its 413 responses.
    app.add_middleware(
        BodySizeLimitMiddleware,
        max_bytes=MAX_REQUEST_BODY_BYTES,
        keyed_batch_max_bytes=MAX_KEYED_BATCH_BODY_BYTES,
    )

    @app.get("/favicon.ico", include_in_schema=False)
    async def favicon() -> FileResponse:
        return FileResponse(STATIC_DIR / "favicon.svg", media_type="image/svg+xml")

    @app.middleware("http")
    async def security_headers_middleware(request: Request, call_next):
        response = await call_next(request)
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
        response.headers["Permissions-Policy"] = "camera=(), microphone=(), geolocation=()"
        if request.url.path.startswith(("/docs", "/redoc")):
            response.headers["Content-Security-Policy"] = DOCS_CSP
        elif request.url.path in {"/sitemap.xml", "/sitemap-index.xml"} or request.url.path.startswith(
            "/sitemaps/"
        ):
            response.headers["Content-Security-Policy"] = XML_CSP
        else:
            response.headers["Content-Security-Policy"] = STRICT_CSP
        if request.url.path.startswith("/static/") and response.status_code == 200:
            # Versioned URLs and font files can be cached forever; bare URLs must revalidate soon.
            if request.query_params.get("v") or request.url.path.startswith("/static/fonts/"):
                response.headers["Cache-Control"] = "public, max-age=31536000, immutable"
            else:
                response.headers["Cache-Control"] = "public, max-age=300"
        return response

    def _enforce_rate_limit(
        request: Request, bucket: str, rpm: int, *, key: ApiKeyRecord | None = None
    ) -> None:
        """Per API key when one was presented (and validated), otherwise per client IP."""
        client = f"key:{key.key_id}" if key else _rate_limit_key(_get_client_ip(request, cfg))
        allowed, _remaining, retry_after = limiter.check(bucket, client, rpm)
        if not allowed:
            raise HTTPException(
                status_code=429,
                detail="Rate limit exceeded. Please wait briefly before retrying.",
                headers={"Retry-After": str(retry_after)},
            )

    def _api_key(request: Request) -> ApiKeyRecord | None:
        """The caller's key, or None when no X-API-Key was sent.

        A key that is wrong, revoked or not usable on this server is an error: falling back
        to the free tier silently would hide it from the customer.
        """
        raw = request.headers.get("x-api-key")
        if raw is None:
            return None
        record = api_keys.verify(raw)
        if record is None:
            _enforce_rate_limit(request, "api_key_rejected", cfg.rate_limit_api_rpm)
            raise HTTPException(status_code=401, detail="Invalid or revoked API key.")
        return record

    def _require_api_key(request: Request, response: Response) -> ApiKeyRecord:
        key = _api_key(request)
        if key is None:
            raise HTTPException(status_code=401, detail="This endpoint needs an X-API-Key header.")
        _enforce_rate_limit(request, "api_account", cfg.rate_limit_pro_api_rpm, key=key)
        response.headers["Cache-Control"] = "no-store"
        return key

    def _saved_only(request: Request) -> bool:
        """Known crawlers are answered from saved records and never trigger an FMCSA request."""
        return is_crawler(request.headers.get("user-agent"))

    def _limit_api(request: Request, bucket: str) -> None:
        key = _api_key(request)
        rpm = cfg.rate_limit_pro_api_rpm if key else cfg.rate_limit_api_rpm
        _enforce_rate_limit(request, bucket, rpm, key=key)

    def _upstream_unavailable(exc: FMCSAUpstreamError) -> HTTPException:
        """503 whose detail says what could not be checked, with Retry-After when known."""
        headers = (
            {"Retry-After": str(max(1, math.ceil(exc.retry_after)))}
            if exc.retry_after
            else None
        )
        return HTTPException(status_code=503, detail=str(exc), headers=headers)

    def _render_error(
        request: Request,
        *,
        status_code: int,
        title: str,
        message: str,
        headers: dict[str, str] | None = None,
    ) -> HTMLResponse:
        return templates.TemplateResponse(
            request=request,
            name="error.html",
            context={
                "status_code": status_code,
                "error_title": title,
                "error_message": message,
                "canonical_url": None,
            },
            status_code=status_code,
            headers=headers,
        )

    # =========================================================================
    # REST API v1
    # =========================================================================

    @app.get("/api/v1/health", response_model=HealthResponse, tags=["System"])
    async def api_health(response: Response) -> HealthResponse:
        db_ok, cached_count = database.health_check()
        if not db_ok:
            response.status_code = 503  # lets the container healthcheck fail
        return HealthResponse(
            status="ok" if db_ok else "degraded",
            service="carriershield",
            version=__version__,
            database=HealthDatabaseInfo(
                status="ok" if db_ok else "error",
                cached_carriers=cached_count,
            ),
            fmcsa=HealthFMCSAInfo(
                dataset="data.transportation.gov/resource/az4n-8mr2.json",
                socrata_token_configured=bool(cfg.socrata_app_token),
                supplemental_datasets=(
                    [
                        "c5y8-a4uz",
                        "wb4f-neki",
                        "aayw-vxb3",
                        "p2mt-9ige",
                        "inys-ebih",
                        "yu5v-wbh6",
                    ]
                    if cfg.supplemental_enabled
                    else []
                ),
            ),
        )

    @app.get(
        "/api/v1/carrier/{dot_number}",
        response_model=CarrierResponse,
        tags=["Carriers"],
        dependencies=key_docs,
    )
    async def api_get_carrier(dot_number: str, request: Request) -> CarrierResponse:
        _limit_api(request, "api_carrier")
        saved_only = _saved_only(request)
        try:
            return await client.get_carrier(
                await client.resolve_identifier(dot_number, saved_only=saved_only),
                saved_only=saved_only,
            )
        except FMCSAValidationError as exc:
            raise HTTPException(status_code=422, detail=str(exc)) from exc
        except FMCSANotFoundError as exc:
            raise HTTPException(status_code=404, detail=str(exc)) from exc
        except FMCSAUpstreamError as exc:
            raise _upstream_unavailable(exc) from exc

    @app.get(
        "/api/v1/search", response_model=SearchResponse, tags=["Carriers"], dependencies=key_docs
    )
    async def api_search_carriers(
        request: Request,
        q: str = Query(..., min_length=2, max_length=80, description="USDOT number (any form, e.g. USDOT#264184), MC docket (MC-133655) or carrier name"),
        state: str | None = Query(default=None, max_length=2, description="Optional 2-letter state code"),
        limit: int = Query(default=20, ge=1, le=50, description="Max results (1-50)"),
    ) -> SearchResponse:
        _limit_api(request, "api_search")
        try:
            items, cached = await client.search_carriers(
                q, state=state, limit=limit, saved_only=_saved_only(request)
            )
            clean_state = state.strip().upper() if state and state.strip() else None
            did_you_mean, match_note = _identifier_match_note(
                extract_search_identifier(q),
                items,
                state=clean_state,
                usdot_elsewhere=_usdot_hidden_by_state(q, clean_state, items),
            )
            return SearchResponse(
                query=q.strip(),
                state=clean_state,
                count=len(items),
                cached=cached,
                results=items,
                did_you_mean=did_you_mean,
                match_note=match_note,
                source_note=search_source_note({i.source for i in items if i.source}),
                disclaimer=RISK_DISCLAIMER,
            )
        except FMCSAValidationError as exc:
            raise HTTPException(status_code=422, detail=str(exc)) from exc
        except FMCSAUpstreamError as exc:
            raise _upstream_unavailable(exc) from exc

    @app.post(
        "/api/v1/batch", response_model=BatchResponse, tags=["Carriers"], dependencies=key_docs
    )
    async def api_batch_carriers(payload: BatchRequest, request: Request) -> BatchResponse:
        key = _api_key(request)
        if key is None and _saved_only(request):
            raise _upstream_unavailable(FMCSASavedOnlyError())
        _enforce_rate_limit(
            request,
            "api_batch",
            cfg.rate_limit_pro_batch_rpm if key else cfg.rate_limit_batch_rpm,
            key=key,
        )
        limit = cfg.pro_batch_max_carriers if key else MAX_BATCH_CARRIERS
        parsed = merge_batches(
            parse_batch_entries(list(payload.dot_numbers or [])),
            parse_batch_text(payload.text or ""),
        )
        problem = _batch_input_error(parsed, limit)
        if problem:
            raise HTTPException(status_code=422, detail=problem)
        large = key is not None and len(parsed.identifiers) > MAX_BATCH_CARRIERS
        if large and key.key_id in large_batches:
            raise HTTPException(
                status_code=429,
                detail=f"This key already has a batch of more than {MAX_BATCH_CARRIERS} carriers running.",
                headers={"Retry-After": "10"},
            )
        if large:
            large_batches.add(key.key_id)
        try:
            results, not_found, resolved, unchecked = await client.screen_batch(
                parsed.identifiers,
                max_carriers=limit,
                deadline_seconds=cfg.pro_batch_deadline_seconds if large else None,
            )
            return _batch_response(
                results, not_found, parsed=parsed, resolved=resolved, not_checked=unchecked
            )
        except FMCSAValidationError as exc:
            raise HTTPException(status_code=422, detail=str(exc)) from exc
        except FMCSAUpstreamError as exc:
            raise _upstream_unavailable(exc) from exc
        finally:
            if large:
                large_batches.discard(key.key_id)

    # ----- API-key endpoints (listed in /docs only when keys are enabled here)

    @app.get(
        "/api/v1/account",
        response_model=AccountResponse,
        tags=["Account"],
        dependencies=key_docs,
        include_in_schema=cfg.api_keys_enabled,
    )
    async def api_account(request: Request, response: Response) -> AccountResponse:
        """Limits and alert channels of the calling key."""
        return _account(_require_api_key(request, response))

    def _account(key: ApiKeyRecord) -> AccountResponse:
        return AccountResponse(
            key_id=key.key_id,
            label=key.label,
            tier=key.tier,
            api_requests_per_minute=cfg.rate_limit_pro_api_rpm,
            batch_requests_per_minute=cfg.rate_limit_pro_batch_rpm,
            batch_max_carriers=cfg.pro_batch_max_carriers,
            watchlist_count=watchlists.count(key.key_id),
            watchlist_limit=cfg.watchlist_max_per_key,
            webhook_url=key.webhook_url or None,
            alert_email=key.alert_email or None,
        )

    @app.put(
        "/api/v1/account/webhook",
        response_model=AccountResponse,
        tags=["Account"],
        dependencies=key_docs,
        include_in_schema=cfg.api_keys_enabled,
    )
    async def api_set_webhook(
        payload: WebhookRequest, request: Request, response: Response
    ) -> AccountResponse:
        """Set or clear the https URL that receives signed watchlist alerts."""
        key = _require_api_key(request, response)
        url = (payload.url or "").strip()
        if url:
            try:
                url = validate_webhook_url(url)
            except WebhookURLError as exc:
                raise HTTPException(status_code=422, detail=str(exc)) from exc
        api_keys.set_webhook_url(key.key_id, url)
        return _account(api_keys.get(key.key_id) or key)

    @app.get(
        "/api/v1/watchlist",
        response_model=WatchlistResponse,
        tags=["Watchlist"],
        dependencies=key_docs,
        include_in_schema=cfg.api_keys_enabled,
    )
    async def api_watchlist(request: Request, response: Response) -> WatchlistResponse:
        """Carriers watched by the calling key, with the time each was last checked."""
        key = _require_api_key(request, response)
        entries = watchlists.entries(key.key_id)
        return WatchlistResponse(
            count=len(entries),
            limit=cfg.watchlist_max_per_key,
            carriers=[
                WatchlistItem(
                    dot_number=e.dot_number,
                    legal_name=e.legal_name,
                    added_at=e.added_at,
                    last_checked_at=e.last_checked_at,
                )
                for e in entries
            ],
        )

    @app.post(
        "/api/v1/watchlist",
        response_model=WatchlistAddResponse,
        tags=["Watchlist"],
        dependencies=key_docs,
        include_in_schema=cfg.api_keys_enabled,
    )
    async def api_watchlist_add(
        payload: WatchlistAddRequest, request: Request, response: Response
    ) -> WatchlistAddResponse:
        """Watch carriers. Alerts cover changes recorded after a carrier was added."""
        key = _require_api_key(request, response)
        parsed = merge_batches(
            parse_batch_entries(list(payload.dot_numbers or [])),
            parse_batch_text(payload.text or ""),
        )
        if len(parsed.identifiers) > cfg.watchlist_max_per_key:
            raise HTTPException(
                status_code=422, detail=f"This key can watch {cfg.watchlist_max_per_key} carriers."
            )
        problem = _batch_input_error(parsed, cfg.watchlist_max_per_key)
        if problem:
            raise HTTPException(status_code=422, detail=problem)
        dockets = [i for i in parsed.identifiers if i.kind == "docket"]
        resolved: dict[str, str] = {}
        not_found: list[str] = []
        dots: list[str] = []
        try:
            for start in range(0, len(dockets), MAX_BATCH_CARRIERS):
                part = dockets[start : start + MAX_BATCH_CARRIERS]
                matches, _ = await client.resolve_dockets(part)
                for ident in part:
                    ranked = matches.get(ident.label) or []
                    if ranked:
                        resolved[ident.label] = validate_dot_number(str(ranked[0].get("dot_number")))
                    else:
                        not_found.append(ident.label)
            for ident in parsed.identifiers:
                dot = (
                    validate_dot_number(ident.number)
                    if ident.kind == "dot"
                    else resolved.get(ident.label)
                )
                if dot and dot not in dots:
                    dots.append(dot)
            added = watchlists.add(key.key_id, dots, limit=cfg.watchlist_max_per_key)
        except (FMCSAValidationError, WatchlistFullError) as exc:
            raise HTTPException(status_code=422, detail=str(exc)) from exc
        except FMCSAUpstreamError as exc:
            raise _upstream_unavailable(exc) from exc
        new = set(added)
        return WatchlistAddResponse(
            added=added,
            already_watched=[d for d in dots if d not in new],
            not_found=not_found,
            invalid=parsed.invalid[:MAX_INVALID_LISTED],
            resolved_dockets=resolved,
            count=watchlists.count(key.key_id),
            limit=cfg.watchlist_max_per_key,
        )

    @app.delete(
        "/api/v1/watchlist/{dot_number}",
        status_code=204,
        tags=["Watchlist"],
        dependencies=key_docs,
        include_in_schema=cfg.api_keys_enabled,
    )
    async def api_watchlist_remove(dot_number: str, request: Request, response: Response) -> None:
        """Stop watching a carrier (USDOT number)."""
        key = _require_api_key(request, response)
        try:
            dot = validate_dot_number(dot_number)
        except FMCSAValidationError as exc:
            raise HTTPException(status_code=422, detail=str(exc)) from exc
        if not watchlists.remove(key.key_id, dot):
            raise HTTPException(status_code=404, detail=f"USDOT {dot} is not on this watchlist.")

    @app.post("/api/v1/leads", response_model=LeadResponse, tags=["Leads"])
    async def api_create_lead(request: Request) -> LeadResponse:
        _enforce_rate_limit(request, "api_leads", cfg.rate_limit_leads_rpm)

        content_type = request.headers.get("content-type", "").lower()
        try:
            if "application/json" in content_type:
                raw_data = await request.json()
            else:
                form_data = await request.form()
                raw_data = dict(form_data)
            lead = LeadRequest.model_validate(raw_data)
        except ValidationError as exc:
            first_msg = exc.errors()[0].get("msg", "Invalid lead payload.") if exc.errors() else "Invalid lead payload."
            raise HTTPException(status_code=422, detail=first_msg) from exc
        except Exception as exc:
            raise HTTPException(status_code=400, detail="Malformed request body.") from exc

        # Silently acknowledge honeypot bot submissions without saving to DB
        if lead.website:
            return LeadResponse(message=_lead_message(lead.dot_number, pro_live=cfg.pro_live))

        client_ip = _get_client_ip(request, cfg)
        ip_digest = hash_ip(client_ip, cfg.ip_hash_salt)
        database.insert_pro_lead(
            email=lead.email,
            company=lead.company,
            fleet_volume=lead.fleet_volume,
            source=lead.source,
            dot_number=lead.dot_number,
            ip_hash=ip_digest,
        )

        return LeadResponse(message=_lead_message(lead.dot_number, pro_live=cfg.pro_live))

    # =========================================================================
    # SSR Web UI & Programmatic SEO Routes
    # =========================================================================

    @app.get("/", response_class=HTMLResponse, include_in_schema=False)
    async def page_home(
        request: Request,
        preset: str = Query(default=DEFAULT_PRESET, max_length=12),
    ) -> HTMLResponse:
        presets = presets_for(date.today())
        active = presets.get(preset) or presets[DEFAULT_PRESET]
        return templates.TemplateResponse(
            request=request,
            name="index.html",
            context={
                "canonical_url": f"{cfg.public_base_url}/",
                "public_base_url": cfg.public_base_url,
                "us_states": US_STATES,
                "disclaimer": RISK_DISCLAIMER,
                "presets": presets,
                "active_preset": active,
                "rules": FIELD_RULES,
                "void_codes": void_codes_attr(),
                "tiers": tiers_attr(),
            },
        )

    def _usdot_hidden_by_state(
        q: str, state: str | None, items: list[SearchResultItem]
    ) -> bool:
        """Bare digits whose USDOT exists (the search just read it) but outside ``state``."""
        ident = extract_search_identifier(q)
        if not state or ident is None or ident.kind != "dot":
            return False
        if any(i.dot_number == ident.number for i in items):
            return False
        if client.backup_row(ident.number) is not None:
            return True
        return database.get_cached_carrier(
            ident.number, ttl_seconds=int(cfg.cache_ttl_hours * 3600), allow_stale=True
        ) is not None

    @app.get("/search", response_class=HTMLResponse, include_in_schema=False)
    async def page_search(
        request: Request,
        q: str = Query(default="", max_length=100),
        state: str | None = Query(default=None, max_length=4),
    ) -> Response:
        cleaned_q = q.strip()
        if not cleaned_q:
            return RedirectResponse(url="/", status_code=302)

        ident = extract_search_identifier(cleaned_q)
        # Labelled USDOT ("USDOT# 264184", "DOT 264184") -> canonical pSEO carrier page.
        if ident is not None and ident.kind == "dot" and ident.explicit:
            return RedirectResponse(url=f"/carrier/{ident.number}", status_code=302)

        _enforce_rate_limit(request, "web_search", cfg.rate_limit_api_rpm)
        error_message: str | None = None
        search_response: SearchResponse | None = None
        match_note: str | None = None
        did_you_mean: str | None = None
        status_code = 200
        try:
            items, cached = await client.search_carriers(
                cleaned_q, state=state, limit=20, saved_only=_saved_only(request)
            )
            clean_state = state.strip().upper() if state and state.strip() else None
            if ident is not None:
                usdot_hit = any(i.matched_on == f"USDOT {ident.number}" for i in items)
                # Open the carrier only when the input can mean nothing else: one docket
                # match, or bare digits that match a USDOT and no docket. Bare digits that
                # only match a docket are listed, never opened: a mistyped USDOT must not
                # land on another carrier's page.
                if len(items) == 1 and (ident.kind == "docket" or usdot_hit):
                    return RedirectResponse(url=f"/carrier/{items[0].dot_number}", status_code=302)
                if not items and ident.kind == "dot":
                    # The carrier page renders the USDOT not-found page, as before.
                    return RedirectResponse(url=f"/carrier/{ident.number}", status_code=302)
                did_you_mean, match_note = _identifier_match_note(
                    ident,
                    items,
                    state=clean_state,
                    usdot_elsewhere=_usdot_hidden_by_state(cleaned_q, clean_state, items),
                )
            search_response = SearchResponse(
                query=cleaned_q,
                state=clean_state,
                count=len(items),
                cached=cached,
                results=items,
                did_you_mean=did_you_mean,
                match_note=match_note,
                source_note=search_source_note({i.source for i in items if i.source}),
                disclaimer=RISK_DISCLAIMER,
            )
        except FMCSAValidationError as exc:
            error_message = str(exc)
            status_code = 422
        except FMCSAUpstreamError as exc:
            if ident is not None and ident.kind == "dot":
                # The carrier page has its own stale-cache fallback.
                return RedirectResponse(url=f"/carrier/{ident.number}", status_code=302)
            error_message = str(exc)
            status_code = 503

        return templates.TemplateResponse(
            request=request,
            name="search.html",
            context={
                "canonical_url": f"{cfg.public_base_url}/search",
                "query": cleaned_q,
                "state": state.strip().upper() if state else "",
                "us_states": US_STATES,
                "search_response": search_response,
                "match_note": match_note,
                "error_message": error_message,
                "disclaimer": RISK_DISCLAIMER,
            },
            status_code=status_code,
        )

    @app.get("/carrier/{dot_number}", response_class=HTMLResponse, include_in_schema=False)
    async def page_carrier(dot_number: str, request: Request) -> Response:
        _enforce_rate_limit(request, "web_carrier", cfg.rate_limit_api_rpm)
        ident = parse_identifier(dot_number)
        try:
            if ident is not None and ident.kind == "docket":
                # /carrier/MC-133655 -> the carrier holding that docket (302: it can change).
                resolved_dot = await client.resolve_identifier(
                    dot_number, saved_only=_saved_only(request)
                )
                return RedirectResponse(url=f"/carrier/{resolved_dot}", status_code=302)
            normalized_dot = validate_dot_number(dot_number)
            if dot_number != normalized_dot:
                return RedirectResponse(url=f"/carrier/{normalized_dot}", status_code=301)
            result = await client.get_carrier(normalized_dot, saved_only=_saved_only(request))
        except FMCSAValidationError as exc:
            return _render_error(
                request,
                status_code=422,
                title="Invalid USDOT Number",
                message=str(exc),
            )
        except FMCSANotFoundError as exc:
            return _render_error(
                request,
                status_code=404,
                title=(
                    f"{ident.label} Not Found"
                    if ident is not None and ident.kind == "docket"
                    else f"USDOT {ident.number if ident else dot_number} Not Found"
                ),
                message=str(exc),
            )
        except FMCSAUpstreamError as exc:
            return _render_error(
                request,
                status_code=503,
                title="FMCSA Public Data Temporarily Unavailable",
                message=str(exc),
                headers=_upstream_unavailable(exc).headers,
            )

        database.record_carrier_view(result.carrier.dot_number)
        canonical_url = f"{cfg.public_base_url}/carrier/{result.carrier.dot_number}"
        jsonld_org = _build_carrier_jsonld(result.carrier, canonical_url)

        return templates.TemplateResponse(
            request=request,
            name="carrier.html",
            context={
                "canonical_url": canonical_url,
                "carrier": result.carrier,
                "risk": result.risk,
                "cached": result.cached,
                "stale": result.stale,
                "census_fallback": result.datasets.census != "ok",
                "fetched_at": result.fetched_at,
                "insurance": result.insurance,
                "revocations": result.revocations,
                "crashes": result.crashes,
                "out_of_service": result.out_of_service,
                "authority": result.authority,
                "authority_history": result.authority_history,
                "operating_status": result.operating_status,
                "history": result.history,
                "history_axis": _history_axis(result.history),
                "linkage": result.linkage,
                "void_codes": void_codes_attr(),
                "tiers": tiers_attr(),
                "jsonld_org": jsonld_org,
                "state_hub": (
                    (hub_code, STATE_NAMES[hub_code])
                    if (hub_code := normalize_state_code(result.carrier.phy_state or ""))
                    else None
                ),
            },
        )

    @app.get("/batch", response_class=HTMLResponse, include_in_schema=False)
    async def page_batch_get(request: Request) -> HTMLResponse:
        return templates.TemplateResponse(
            request=request,
            name="batch.html",
            context={
                "canonical_url": f"{cfg.public_base_url}/batch",
                "public_base_url": cfg.public_base_url,
                "raw_input": "",
                "batch_response": None,
                "error_message": None,
                "disclaimer": RISK_DISCLAIMER,
            },
        )

    @app.post("/batch", response_class=HTMLResponse, include_in_schema=False)
    async def page_batch_post(
        request: Request,
        dot_numbers: str = Form(default=""),
        csv_file: UploadFile | None = File(default=None),
    ) -> HTMLResponse:
        _enforce_rate_limit(request, "web_batch", cfg.rate_limit_batch_rpm)
        parts = [parse_batch_text(dot_numbers)]
        if csv_file is not None and csv_file.filename:
            # The body-size middleware already caps the whole request at 64 KiB.
            raw = await csv_file.read(MAX_REQUEST_BODY_BYTES)
            parts.append(parse_batch_text(raw.decode("utf-8-sig", errors="replace")))
        parsed = merge_batches(*parts)
        error_message: str | None = _batch_input_error(parsed)
        if _saved_only(request):
            raise _upstream_unavailable(FMCSASavedOnlyError())
        batch_response: BatchResponse | None = None
        status_code = 422 if error_message else 200

        if not error_message:
            try:
                results, not_found, resolved, unchecked = await client.screen_batch(
                    parsed.identifiers
                )
                batch_response = _batch_response(
                    results, not_found, parsed=parsed, resolved=resolved, not_checked=unchecked
                )
            except FMCSAValidationError as exc:
                error_message = str(exc)
                status_code = 422
            except FMCSAUpstreamError as exc:
                error_message = str(exc)
                status_code = 503

        return templates.TemplateResponse(
            request=request,
            name="batch.html",
            context={
                "canonical_url": f"{cfg.public_base_url}/batch",
                "public_base_url": cfg.public_base_url,
                "raw_input": dot_numbers,
                "batch_response": batch_response,
                "error_message": error_message,
                "disclaimer": RISK_DISCLAIMER,
            },
            status_code=status_code,
        )

    @app.get("/privacy", response_class=HTMLResponse, include_in_schema=False)
    async def page_privacy(request: Request) -> HTMLResponse:
        return templates.TemplateResponse(
            request=request,
            name="legal.html",
            context={
                "canonical_url": f"{cfg.public_base_url}/privacy",
                "public_base_url": cfg.public_base_url,
                "page_kind": "privacy",
                "page_title": "Privacy Policy",
                "page_description": "Privacy Policy for CarrierShield by VelaGrid Labs.",
                "effective_date": "December 2026",
            },
        )

    @app.get("/terms", response_class=HTMLResponse, include_in_schema=False)
    async def page_terms(request: Request) -> HTMLResponse:
        return templates.TemplateResponse(
            request=request,
            name="legal.html",
            context={
                "canonical_url": f"{cfg.public_base_url}/terms",
                "public_base_url": cfg.public_base_url,
                "page_kind": "terms",
                "page_title": "Terms of Service & Verification Disclaimer",
                "page_description": "Terms of Service and FMCSA compliance verification disclaimer for CarrierShield by VelaGrid Labs.",
                "effective_date": "December 2026",
            },
        )

    # =========================================================================
    # pSEO State Hubs (/carriers, /carriers/{state})
    # =========================================================================

    def _render_not_found(request: Request, title: str, message: str) -> HTMLResponse:
        return _render_error(request, status_code=404, title=title, message=message)

    @app.get("/carriers", response_class=HTMLResponse, include_in_schema=False)
    def page_carriers_index(request: Request) -> HTMLResponse:
        counts = database.get_state_counts()
        states = [
            {
                "code": code,
                "name": name,
                "active": counts.get(code, {}).get("active", 0),
                "interstate": counts.get(code, {}).get("interstate", 0),
                "territory": code in TERRITORY_CODES,
            }
            for code, name in sorted(STATE_NAMES.items(), key=lambda item: item[1])
        ]
        max_active = max((st["active"] for st in states), default=0)
        for st in states:
            st["bar_pct"] = round(st["active"] * 100 / max_active, 1) if max_active else 0
        total_active = sum(st["active"] for st in states)
        covered = sum(1 for st in states if st["active"] > 0)
        top_states = sorted(
            (st for st in states if st["active"] > 0), key=lambda st: (-st["active"], st["code"])
        )[:5]
        canonical_url = f"{cfg.public_base_url}/carriers"
        jsonld = [
            {
                "@context": "https://schema.org",
                "@type": "BreadcrumbList",
                "itemListElement": [
                    {"@type": "ListItem", "position": 1, "name": "Lookup", "item": f"{cfg.public_base_url}/"},
                    {"@type": "ListItem", "position": 2, "name": "Carriers by state", "item": canonical_url},
                ],
            },
            {
                "@context": "https://schema.org",
                "@type": "CollectionPage",
                "name": "Active U.S. motor carriers by state",
                "url": canonical_url,
                "isPartOf": {"@type": "WebSite", "name": "CarrierShield by VelaGrid", "url": f"{cfg.public_base_url}/"},
            },
        ]
        return templates.TemplateResponse(
            request=request,
            name="carriers_index.html",
            context={
                "canonical_url": canonical_url,
                "states": states,
                "top_states": top_states,
                "total_active": total_active,
                "covered_states": covered,
                "jsonld": jsonld,
            },
        )

    @app.get("/carriers/{state}", response_class=HTMLResponse, include_in_schema=False)
    def page_state_hub(state: str, request: Request) -> Response:
        code = normalize_state_code(state)
        if code is None:
            return _render_not_found(
                request,
                "Unknown State Code",
                "Use a 2-letter U.S. state or territory code, for example TX, CA or IL.",
            )
        page = parse_page_number(request.query_params.get("page"))
        if code != state:
            # One canonical, uppercase URL per hub (matches the sitemap <loc>).
            target = hub_url("", code, page) if page else f"/carriers/{code}"
            return RedirectResponse(url=target, status_code=301)
        if page is None:
            return _render_not_found(request, "Page Not Found", "That page number does not exist.")

        state_name = STATE_NAMES[code]
        counts = database.get_state_counts().get(code, {"active": 0, "interstate": 0})
        total_pages = page_count(counts["active"], HUB_PAGE_SIZE)
        if page > max(1, total_pages):
            return _render_not_found(
                request,
                "Page Not Found",
                f"{state_name} has {total_pages} page{'s' if total_pages != 1 else ''} of carriers.",
            )
        summary = database.get_state_summary(code) if counts["active"] else {
            "active": 0,
            "power_units": 0,
            "max_power_units": 0,
            "risk_mix": {},
        }
        rows = (
            database.get_state_carriers(
                code, limit=HUB_PAGE_SIZE, offset=(page - 1) * HUB_PAGE_SIZE
            )
            if counts["active"]
            else []
        )
        max_units = max(1, summary["max_power_units"])
        first_rank = (page - 1) * HUB_PAGE_SIZE + 1
        for index, row in enumerate(rows):
            row["rank"] = first_rank + index
            row["bar_pct"] = max(2.0, round(row["power_units"] * 100 / max_units, 1))
            row["risk_level_lower"] = str(row["risk_level"]).lower()

        risk_order = ("LOW", "MODERATE", "HIGH", "CRITICAL")
        mix_total = sum(summary["risk_mix"].values())
        risk_mix = []
        offset_pct = 0.0
        for level in risk_order:
            count = summary["risk_mix"].get(level, 0)
            pct = round(count * 100 / mix_total, 2) if mix_total else 0.0
            risk_mix.append(
                {"level": level, "lower": level.lower(), "count": count, "pct": pct, "x": round(offset_pct, 2)}
            )
            offset_pct += pct
        low_share = round(summary["risk_mix"].get("LOW", 0) * 100 / mix_total) if mix_total else 0

        canonical_url = f"{cfg.public_base_url}{hub_url('', code, page)}"
        base_hub = hub_url(cfg.public_base_url, code)
        jsonld = [
            {
                "@context": "https://schema.org",
                "@type": "BreadcrumbList",
                "itemListElement": [
                    {"@type": "ListItem", "position": 1, "name": "Lookup", "item": f"{cfg.public_base_url}/"},
                    {"@type": "ListItem", "position": 2, "name": "Carriers by state", "item": f"{cfg.public_base_url}/carriers"},
                    {"@type": "ListItem", "position": 3, "name": f"{state_name} carriers", "item": base_hub},
                ],
            },
            {
                "@context": "https://schema.org",
                "@type": "CollectionPage",
                "name": f"Active motor carriers in {state_name}",
                "url": canonical_url,
                "mainEntity": {
                    "@type": "ItemList",
                    "numberOfItems": counts["active"],
                    "itemListOrder": "https://schema.org/ItemListOrderDescending",
                    "itemListElement": [
                        {
                            "@type": "ListItem",
                            "position": row["rank"],
                            "url": f"{cfg.public_base_url}/carrier/{row['dot_number']}",
                            "name": row["legal_name"],
                        }
                        for row in rows
                    ],
                },
            },
        ]
        return templates.TemplateResponse(
            request=request,
            name="state_hub.html",
            context={
                "canonical_url": canonical_url,
                "state_code": code,
                "state_name": state_name,
                "counts": counts,
                "summary": summary,
                "rows": rows,
                "page": page,
                "total_pages": total_pages,
                "page_size": HUB_PAGE_SIZE,
                "prev_url": hub_url("", code, page - 1) if page > 1 else None,
                "next_url": hub_url("", code, page + 1) if page < total_pages else None,
                "risk_mix": risk_mix,
                "low_share": low_share,
                "us_states": US_STATES,
                "jsonld": jsonld,
                "noindex": counts["active"] == 0,
                "disclaimer": RISK_DISCLAIMER,
            },
        )

    # =========================================================================
    # SEO & AI-Agent Discovery (/robots.txt, /sitemap.xml, /llms.txt)
    # =========================================================================

    @app.get("/robots.txt", response_class=PlainTextResponse, include_in_schema=False)
    async def robots_txt() -> PlainTextResponse:
        body = (
            "User-agent: *\n"
            "Allow: /\n"
            "Disallow: /api/v1/leads\n"
            # Free-text search pages are an unbounded crawl space that proxies FMCSA;
            # crawlers reach every carrier through the hubs and sitemap shards instead.
            "Disallow: /search\n"
            # The JSON API answers with live FMCSA lookups; carrier pages hold the same data.
            "Disallow: /api/\n"
            # Fetches a person asked an assistant for may use the API (see /llms.txt).
            + "\n"
            + "".join(f"User-agent: {name}\n" for name in ASSISTANT_AGENTS)
            + "Allow: /\nDisallow: /api/v1/leads\nDisallow: /search\n"
            f"\nSitemap: {cfg.public_base_url}/sitemap-index.xml\n"
            f"Sitemap: {cfg.public_base_url}/sitemap.xml\n"
        )
        return PlainTextResponse(body, media_type="text/plain; charset=utf-8")

    @app.get("/sitemap.xml", include_in_schema=False)
    async def sitemap_xml() -> Response:
        today_iso = datetime.now(timezone.utc).strftime("%Y-%m-%d")
        static_entries = [
            (f"{cfg.public_base_url}/", today_iso, "daily", "1.0"),
            (f"{cfg.public_base_url}/carriers", today_iso, "daily", "0.9"),
            (f"{cfg.public_base_url}/batch", today_iso, "weekly", "0.9"),
            (f"{cfg.public_base_url}/docs", today_iso, "weekly", "0.8"),
            (f"{cfg.public_base_url}/llms.txt", today_iso, "weekly", "0.7"),
            (f"{cfg.public_base_url}/privacy", today_iso, "monthly", "0.3"),
            (f"{cfg.public_base_url}/terms", today_iso, "monthly", "0.3"),
        ]
        url_nodes: list[str] = []
        for loc, lastmod, freq, priority in static_entries:
            url_nodes.append(
                "  <url>\n"
                f"    <loc>{xml_escape(loc)}</loc>\n"
                f"    <lastmod>{lastmod}</lastmod>\n"
                f"    <changefreq>{freq}</changefreq>\n"
                f"    <priority>{priority}</priority>\n"
                "  </url>"
            )

        cached_carriers = database.get_sitemap_carriers(limit=5000)
        for entry in cached_carriers:
            dot = entry["dot_number"]
            ts = entry["last_viewed_at"] or entry["fetched_at"]
            lastmod = datetime.fromtimestamp(ts, tz=timezone.utc).strftime("%Y-%m-%d")
            loc = f"{cfg.public_base_url}/carrier/{dot}"
            priority = "0.8" if entry["view_count"] > 0 else "0.6"
            url_nodes.append(
                "  <url>\n"
                f"    <loc>{xml_escape(loc)}</loc>\n"
                f"    <lastmod>{lastmod}</lastmod>\n"
                "    <changefreq>daily</changefreq>\n"
                f"    <priority>{priority}</priority>\n"
                "  </url>"
            )

        xml_doc = (
            '<?xml version="1.0" encoding="UTF-8"?>\n'
            '<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">\n'
            + "\n".join(url_nodes)
            + "\n</urlset>\n"
        )
        return Response(content=xml_doc, media_type="application/xml; charset=utf-8")

    # Sharded sitemaps for the full seeded carrier catalog (25k+ URLs).
    shard_size = max(1, min(50_000, int(cfg.sitemap_shard_size)))

    def _xml(body: str) -> Response:
        return Response(content=body, media_type="application/xml; charset=utf-8")

    def _xml_not_found() -> Response:
        return PlainTextResponse("Not Found", status_code=404)

    @app.get("/sitemap-index.xml", include_in_schema=False)
    def sitemap_index_xml() -> Response:
        entries: list[tuple[str, str | None]] = [
            (f"{cfg.public_base_url}/sitemaps/core.xml", iso_date(None))
        ]
        for page, lastmod in enumerate(database.get_sitemap_shard_lastmods(shard_size), start=1):
            entries.append(
                (f"{cfg.public_base_url}/sitemaps/carriers-{page}.xml", iso_date(lastmod))
            )
        return _xml(build_sitemap_index(entries))

    @app.get("/sitemaps/core.xml", include_in_schema=False)
    def sitemap_core_xml() -> Response:
        active_states = [
            code
            for code, count in database.get_state_counts().items()
            if code in STATE_NAMES and count["active"] > 0
        ]
        return _xml(build_urlset(core_sitemap_entries(cfg.public_base_url, active_states)))

    @app.get("/sitemaps/carriers-{page}.xml", include_in_schema=False)
    def sitemap_carrier_shard(page: str) -> Response:
        page_no = parse_page_number(page)
        if page_no is None:
            return _xml_not_found()
        total_pages = page_count(database.count_sitemap_carriers(), shard_size)
        if page_no > total_pages:
            return _xml_not_found()
        rows = database.get_sitemap_shard(page_no, shard_size)
        return _xml(build_urlset(carrier_shard_entries(cfg.public_base_url, rows)))

    @app.get("/llms.txt", response_class=PlainTextResponse, include_in_schema=False)
    async def llms_txt() -> PlainTextResponse:
        if cfg.pro_live:
            pro_block = f"""Pro (paid, needs an API key sent as `X-API-Key`; details: {cfg.public_base_url}/#pro-access):
- Batches of up to {cfg.pro_batch_max_carriers} carriers on `POST /api/v1/batch`
- {cfg.rate_limit_pro_api_rpm} requests/min per key
- Watchlist of up to {cfg.watchlist_max_per_key} carriers (`/api/v1/watchlist`) with change alerts by signed webhook or email: USDOT status, insurance, out-of-service orders, operating authority, MCS-150, phone, email and address. Alerts compare two CarrierShield checks; nothing before a carrier's first check is reconstructed.
- There is no SLA."""
        else:
            pro_block = """Planned (Pro waitlist; not live yet and nothing is billed):
- 500-carrier batches
- Automated watchlist monitoring and alerts
- Paid Pro API keys with an SLA
- Do not describe these planned items as available."""
        content = f"""# CarrierShield by VelaGrid

> Instant U.S. DOT / FMCSA motor carrier verification, deterministic double-brokering risk scoring (0-100), batch USDOT screening, and REST API.

## Availability (Public Beta)
Live now, free:
- Instant USDOT / MC carrier lookup with the full rule-by-rule risk score
- Batch screening of up to 20 carriers per run, every row with full supplemental screening, plus CSV export
- Free public REST API (`/api/v1`, 60 requests/min per IP, no key required)
- Open-source MCP server: https://github.com/velagridlabs/carriershield-mcp

{pro_block}

## Canonical Base URL
{cfg.public_base_url}

## Web Pages
- Carrier Lookup Home: {cfg.public_base_url}/
- Programmatic Carrier Report: {cfg.public_base_url}/carrier/{{dot_number}}
- Carrier Directory by State: {cfg.public_base_url}/carriers
- State Hub (active carriers, largest fleets first): {cfg.public_base_url}/carriers/{{ST}}?page={{n}}
- Sitemap Index: {cfg.public_base_url}/sitemap-index.xml
- Batch USDOT Screener (up to 20 DOTs + CSV export): {cfg.public_base_url}/batch
- OpenAPI Documentation: {cfg.public_base_url}/docs
- Privacy Policy: {cfg.public_base_url}/privacy
- Terms of Service: {cfg.public_base_url}/terms

## REST API v1 (JSON)
- Health Check: `GET {cfg.public_base_url}/api/v1/health`
- Single Carrier Lookup & Risk Score: `GET {cfg.public_base_url}/api/v1/carrier/{{dot_number}}`
- Carrier Search by Name, USDOT or MC docket: `GET {cfg.public_base_url}/api/v1/search?q={{query}}&state={{ST}}&limit=20`
- Batch Carrier Screening (up to 20 carriers): `POST {cfg.public_base_url}/api/v1/batch` with JSON body `{{"dot_numbers": ["264184", "USDOT# 239039", "MC-133655"]}}` and/or `{{"text": "<pasted lines or CSV with a USDOT/DOT or MC column>"}}`. Lines without a valid number are skipped and listed in `invalid`; dockets are reported in `resolved_dockets`.
- Accepted identifier forms everywhere (search, carrier pages, API, batch): `264184`, `USDOT#264184`, `USDOT 264184`, `DOT: 264184`, `US DOT 264184`, `000264184`, `264184.0`, `264,184`; dockets `MC-133655`, `MC#133655`, `MC 133655`, `MC - 133655`, `MX-…`, `FF-…`. `GET /api/v1/carrier/MC-133655` resolves the docket to its USDOT; bare digits in search are also tried as an MC docket.

## Risk Scoring Methodology (Deterministic 0-100)
- `INACTIVE_STATUS` (+45): FMCSA `status_code != 'A'`
- `UNSATISFACTORY_SAFETY_RATING` (+45): FMCSA `safety_rating == 'U'` (also withholds positive credits)
- `NEW_AUTHORITY_90D` (+25, 90 days or less) / `YOUNG_AUTHORITY_180D` (+12, 91-179 days): scored once, on the younger of the census USDOT registration (`add_date`) and the latest first-time operating-authority grant in `yu5v-wbh6` (Active/Inactive rows, grouped by docket and authority type, only groups with a `Granted` row, each dated from its earliest row). The factor detail says which date triggered it. With no grant on file, or the grant history unavailable, `add_date` decides alone. Responses carry `carrier.authority_grant_date`, `authority_grant_age_days` and `authority_history_status` (`ok` / `no_grant_on_file` / `unavailable` / `not_queried`).
- `ESTABLISHED_AUTHORITY` (-8, active USDOT registered >3 years by `add_date`, and no new or young grant)
- `ZERO_POWER_UNITS` (+25 on an active motor carrier; not on broker / freight-forwarder / shipper-only registrations (census `carship` codes B, F, S, I, T only) unless `inys-ebih` shows active motor carrier authority) / `DRIVER_UNIT_ANOMALY` (+15 when `total_drivers > power_units * 4`) / `LARGE_STABLE_FLEET` (-6 for active >=10 power units)
- `OVERDUE_MCS150` (+18 once the 49 CFR 390.19 due month for the USDOT number has passed with no update since the previous due date) / `MISSING_MCS150` (+12)
- `FREE_WEBMAIL_DOMAIN` (+8 for personal webmail domains such as gmail.com, yahoo.com, hotmail.com, outlook.com, aol.com)
- `ADDRESS_OR_PHONE_GAP` (+10 for PO Box, undeliverable/missing physical address, or missing phone)
- Supplemental rules (each applies only when its dataset was fetched successfully; an unavailable dataset never adds points):
  - Insurance `c5y8-a4uz` (for-hire carriers only): `BIPD_INSURANCE_CANCELLED` (+25, BMC-35 notice in effect with no replacement filing) / `BIPD_CANCELLATION_PENDING` (+10, BMC-35 effective date still ahead, also when the notice and a filing for the same policy share a transaction date) / `BIPD_BELOW_FEDERAL_MINIMUM` (+20, highest BIPD limit < $300,000) / `BIPD_BELOW_750K` (+6)
  - Authority orders `wb4f-neki`: `INVOLUNTARY_SUSPENSION_ACTIVE` (+25, served <=12 months, in effect, no later BIPD filing) / `INVOLUNTARY_SUSPENSION_PENDING` (+15) / `INVOLUNTARY_SUSPENSION_REFILED` (+8) / `INVOLUNTARY_SUSPENSION_HISTORICAL` (+6, 12-24 months) / `VOLUNTARY_SUSPENSION_RECENT` (+5)
  - Crashes `aayw-vxb3` (24 months, per 100 power units): `FATAL_CRASH_24M` (+15, >= 1.0 fatal crashes per 100 units) / `ELEVATED_CRASH_RATE_24M` (+12, >= 25 per 100 units, min 3 crashes) / `ABOVE_AVERAGE_CRASH_RATE_24M` (+6, >= 15 per 100 units)
  - Out-of-service orders `p2mt-9ige`: `FMCSA_OUT_OF_SERVICE_ORDER` (+85, any order with no rescind date; forces `CRITICAL`, minimum score 85, and the carrier is never labelled Active) / `OOS_ORDER_RESCINDED` (0, rescinded orders shown as history)
  - Operating authority `inys-ebih` (for-hire carriers and brokers): `OPERATING_AUTHORITY_INACTIVE` (+45, every authority inactive or withdrawn) / `OPERATING_AUTHORITY_PENDING` (+45, only pending authority, not yet granted). No row means "not listed", which is not scored.
  - Authority grant history `yu5v-wbh6`: dates `NEW_AUTHORITY_90D` / `YOUNG_AUTHORITY_180D` (see above); never adds points on its own.
  - Each carrier response carries `operating_status` (`OUT_OF_SERVICE`, `USDOT_INACTIVE`, `AUTHORITY_INACTIVE`, `AUTHORITY_PENDING`, `ACTIVE`, `ACTIVE_UNVERIFIED` when the OOS check could not run, or `NOT_CHECKED` on a batch row whose census record did not answer in time). Search results include the OOS, authority and grant-history checks; batch rows run every supplemental check.
- Batch deadline: one 20-second wall-clock budget covers the whole batch (docket and census lookups with their retries, and every supplemental check). Anything that has not answered by then is reported as not checked: the row is `INCOMPLETE` (never `LOW`), a USDOT whose census did not answer is a row with `datasets.census = "unavailable"` (never `not_found`), and an MC docket whose lookup did not answer is listed in `not_checked`.
- Search: name matches list active USDOT registrations first, then exact names, names that start with the query as a whole word, other matches, then USDOT number. Bare digits that are no USDOT number but are an MC docket return `did_you_mean` (e.g. `MC-1347993`) and a `match_note`; the docket match is never opened automatically.
- Screening completeness: each carrier and batch row carries `screening_status` (`complete` / `incomplete`), `checks_status` and `missing_checks`. If the census or any supplemental dataset failed or timed out, a would-be `LOW` is reported as `risk.level = "INCOMPLETE"`; `MODERATE`/`HIGH`/`CRITICAL` stay as floors so confirmed findings still surface.
  - An out-of-service order, cancelled insurance, BIPD below every federal minimum, an active involuntary suspension, or inactive / pending authority withhold positive credits.
- Tiers: `LOW` (0-24), `MODERATE` (25-44), `HIGH` (45-69), `CRITICAL` (70-100)

## Data Source & Disclaimer
Data is sourced from public U.S. DOT / FMCSA Socrata Open Data (`data.transportation.gov/resource/az4n-8mr2.json`, with insurance `c5y8-a4uz`, authority orders `wb4f-neki`, crashes `aayw-vxb3`, out-of-service orders `p2mt-9ige`, operating authority `inys-ebih` and authority grant history `yu5v-wbh6`) and cached for 12 hours. Scores are an automated verification aid only and not legal advice or insurance verification.
"""
        return PlainTextResponse(content, media_type="text/plain; charset=utf-8")

    # IndexNow ownership proof. Registered last so /robots.txt and /llms.txt win.
    @app.get("/{key}.txt", response_class=PlainTextResponse, include_in_schema=False)
    async def indexnow_key_file(key: str) -> PlainTextResponse:
        configured = cfg.indexnow_key
        if not configured or not hmac.compare_digest(
            key.encode("utf-8", "surrogateescape"), configured.encode("utf-8")
        ):
            return PlainTextResponse("Not Found", status_code=404)
        return PlainTextResponse(
            configured,
            media_type="text/plain; charset=utf-8",
            headers={"Cache-Control": "public, max-age=3600"},
        )

    return app


def __getattr__(name: str) -> Any:
    if name == "app":
        instance = create_app()
        globals()["app"] = instance
        return instance
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")
