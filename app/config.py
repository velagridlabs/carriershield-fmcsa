"""Application settings loaded from environment variables."""

from __future__ import annotations

import os
import re
from dataclasses import dataclass, field
from functools import lru_cache

SOCRATA_RESOURCE_ROOT = "https://data.transportation.gov/resource"
DEFAULT_INSURANCE_URL = f"{SOCRATA_RESOURCE_ROOT}/c5y8-a4uz.json"
DEFAULT_REVOCATIONS_URL = f"{SOCRATA_RESOURCE_ROOT}/wb4f-neki.json"
DEFAULT_CRASHES_URL = f"{SOCRATA_RESOURCE_ROOT}/aayw-vxb3.json"
DEFAULT_OOS_URL = f"{SOCRATA_RESOURCE_ROOT}/p2mt-9ige.json"
DEFAULT_AUTHORITY_URL = f"{SOCRATA_RESOURCE_ROOT}/inys-ebih.json"
DEFAULT_AUTHORITY_HISTORY_URL = f"{SOCRATA_RESOURCE_ROOT}/yu5v-wbh6.json"
# T-067: FMCSA SMS census (active carriers, monthly), used when az4n-8mr2 does not answer.
DEFAULT_CENSUS_FALLBACK_URL = f"{SOCRATA_RESOURCE_ROOT}/kjg3-diqy.json"


# IndexNow spec: 8-128 characters from a-z, A-Z, 0-9 and "-".
INDEXNOW_KEY_RE = re.compile(r"^[A-Za-z0-9-]{8,128}$")
DEFAULT_SITEMAP_SHARD_SIZE = 5000
# sitemaps.org protocol hard limit per <urlset>.
MAX_SITEMAP_SHARD_SIZE = 50_000
# Only these keys are read from a local .env by the CLIs; real env vars always win.
ENV_FILE_KEYS: frozenset[str] = frozenset(
    {
        "SOCRATA_APP_TOKEN",
        "SOCRATA_BASE_URL",
        "DATABASE_PATH",
        "PUBLIC_BASE_URL",
        "INDEXNOW_KEY",
        "LINKAGE_HUB_FANOUT",
        # T-004: API keys and watchlist alerts (CLIs: app.api_keys, app.watchlist_check).
        "API_KEY_PEPPER",
        "RESEND_API_KEY",
        "STUDIO_EMAIL",
    }
)


def load_env_file(path: str = ".env", keys: frozenset[str] = ENV_FILE_KEYS) -> list[str]:
    """Copy allow-listed KEY=VALUE pairs from a dotenv file into os.environ.

    Used by the command-line tools (the server gets its env from Docker). Existing
    environment variables are never overridden. Returns the names that were set,
    never their values.
    """
    loaded: list[str] = []
    try:
        with open(path, encoding="utf-8") as handle:
            lines = handle.readlines()
    except OSError:
        return loaded
    for line in lines:
        stripped = line.strip()
        if not stripped or stripped.startswith("#") or "=" not in stripped:
            continue
        name, _, value = stripped.partition("=")
        name = name.strip()
        if name.startswith("export "):
            name = name[len("export ") :].strip()
        if name not in keys or os.environ.get(name, "").strip():
            continue
        value = value.strip()
        if len(value) >= 2 and value[0] == value[-1] and value[0] in {"'", '"'}:
            value = value[1:-1]
        if value:
            os.environ[name] = value
            loaded.append(name)
    return loaded


def normalize_indexnow_key(raw: str | None) -> str:
    """Return the key when it satisfies the IndexNow format, otherwise ''."""
    candidate = (raw or "").strip()
    return candidate if INDEXNOW_KEY_RE.fullmatch(candidate) else ""


def _env_float(name: str, default: float) -> float:
    raw = os.getenv(name)
    if raw is None or not raw.strip():
        return default
    try:
        return float(raw.strip())
    except ValueError:
        return default


def _env_int(name: str, default: int) -> int:
    raw = os.getenv(name)
    if raw is None or not raw.strip():
        return default
    try:
        return int(raw.strip())
    except ValueError:
        return default


def _env_https_url(name: str, default: str) -> str:
    """Operator-supplied dataset URL; anything that is not plain https falls back to the default."""
    raw = (os.getenv(name) or "").strip()
    if not raw or not raw.startswith("https://") or any(ch.isspace() for ch in raw):
        return default
    return raw


def _env_purchase_url(name: str) -> str:
    """Opt-in Pro purchase link: plain https only, otherwise '' (the Pro CTA stays a waitlist)."""
    raw = (os.getenv(name) or "").strip()
    if (
        not raw.startswith("https://")
        or len(raw) > 500
        or any(ch.isspace() or ch in "<>\"'`\\" for ch in raw)
        or len(raw) <= len("https://")
    ):
        return ""
    return raw


def _env_bool(name: str, default: bool) -> bool:
    raw = os.getenv(name)
    if raw is None or not raw.strip():
        return default
    return raw.strip().lower() in {"1", "true", "yes", "on"}


@dataclass(frozen=True)
class Settings:
    app_name: str = "CarrierShield by VelaGrid"
    socrata_base_url: str = "https://data.transportation.gov/resource/az4n-8mr2.json"
    socrata_app_token: str = field(default="", repr=False)
    public_base_url: str = "https://carriershield.velagridlabs.com"
    database_path: str = "./data/carriershield.db"
    cache_ttl_hours: float = 12.0
    search_cache_ttl_hours: float = 1.0
    ip_hash_salt: str = field(default="carriershield-velagrid-salt", repr=False)
    rate_limit_api_rpm: int = 60
    rate_limit_batch_rpm: int = 15
    rate_limit_leads_rpm: int = 5
    fmcsa_timeout_seconds: float = 15.0
    fmcsa_max_retries: int = 3
    # T-067: after HTTP 429 the census is skipped for Retry-After seconds, or (without
    # one) for this base pause doubling per consecutive 429 up to the max; lookups use
    # the SMS census fallback meanwhile ('' URL disables the fallback).
    census_fallback_url: str = DEFAULT_CENSUS_FALLBACK_URL
    census_429_pause_seconds: float = 30.0
    census_429_max_pause_seconds: float = 900.0
    # One user lookup or search: seconds for the census with its retries, then for the
    # fallback, whose HTTP 5xx answers are retried (the portal fails in short bursts).
    census_lookup_deadline_seconds: float = 12.0
    census_fallback_deadline_seconds: float = 25.0
    census_fallback_max_attempts: int = 8
    census_fallback_retry_seconds: float = 0.4
    trust_proxy_headers: bool = True
    log_level: str = "INFO"
    # Supplemental FMCSA datasets fetched in parallel on single-carrier lookups.
    socrata_insurance_url: str = DEFAULT_INSURANCE_URL
    socrata_revocations_url: str = DEFAULT_REVOCATIONS_URL
    socrata_crashes_url: str = DEFAULT_CRASHES_URL
    socrata_oos_url: str = DEFAULT_OOS_URL
    socrata_authority_url: str = DEFAULT_AUTHORITY_URL
    socrata_authority_history_url: str = DEFAULT_AUTHORITY_HISTORY_URL
    supplemental_enabled: bool = True
    supplemental_timeout_seconds: float = 6.0
    # How soon a dataset that was unavailable on the last lookup is retried.
    supplemental_retry_seconds: float = 300.0
    # Batch screening: carriers enriched at once, and the wall-clock budget for the whole
    # batch: docket and census lookups with their retries, then every supplemental check.
    # Rows that miss it are marked incomplete. (The name predates the census being inside.)
    batch_supplemental_concurrency: int = 5
    batch_supplemental_deadline_seconds: float = 20.0
    # pSEO: carrier URLs per /sitemaps/carriers-{page}.xml shard.
    sitemap_shard_size: int = DEFAULT_SITEMAP_SHARD_SIZE
    # IndexNow ownership key served at /{key}.txt ('' disables the route).
    indexnow_key: str = field(default="", repr=False)
    # T-028: append-only snapshot history and the shared-contact linkage index.
    history_enabled: bool = True
    linkage_enabled: bool = True
    # An identifier shared by more than this many USDOT records is a shared hub
    # (compliance / process agent, factoring company) and is never used as a link.
    linkage_hub_fanout: int = 6
    # T-004: Pro API keys. Keys are stored as HMAC-SHA256(pepper, salt:secret); without a
    # pepper the X-API-Key header is refused (401) and no key can be issued.
    api_key_pepper: str = field(default="", repr=False)
    rate_limit_pro_api_rpm: int = 600
    rate_limit_pro_batch_rpm: int = 30
    pro_batch_max_carriers: int = 500
    # A Pro batch runs 20-carrier chunks, a few at a time, inside one overall budget.
    # Keep it under 100 s: Cloudflare drops a proxied response that takes longer (HTTP 524).
    pro_batch_deadline_seconds: float = 90.0
    pro_batch_chunk_concurrency: int = 5
    watchlist_max_per_key: int = 500
    # Opt-in purchase link. Empty (or no pepper) = every Pro item stays labelled Waitlist / Planned.
    pro_checkout_url: str = ""
    # Watchlist alert delivery (app.watchlist_check).
    resend_api_key: str = field(default="", repr=False)
    studio_email: str = "hello@velagridlabs.com"
    webhook_timeout_seconds: float = 10.0

    @property
    def api_keys_enabled(self) -> bool:
        return len(self.api_key_pepper) >= 16

    @property
    def pro_live(self) -> bool:
        """Pro may be offered only when keys work here AND the operator set a purchase link."""
        return bool(self.pro_checkout_url) and self.api_keys_enabled

    @classmethod
    def from_env(cls) -> "Settings":
        base_url = os.getenv("PUBLIC_BASE_URL", "https://carriershield.velagridlabs.com").strip().rstrip("/")
        if not base_url:
            base_url = "https://carriershield.velagridlabs.com"
        return cls(
            socrata_base_url=os.getenv(
                "SOCRATA_BASE_URL",
                "https://data.transportation.gov/resource/az4n-8mr2.json",
            ).strip(),
            socrata_app_token=os.getenv("SOCRATA_APP_TOKEN", "").strip(),
            public_base_url=base_url,
            database_path=os.getenv("DATABASE_PATH", "./data/carriershield.db").strip()
            or "./data/carriershield.db",
            cache_ttl_hours=_env_float("CACHE_TTL_HOURS", 12.0),
            search_cache_ttl_hours=_env_float("SEARCH_CACHE_TTL_HOURS", 1.0),
            ip_hash_salt=os.getenv("IP_HASH_SALT", "carriershield-velagrid-salt").strip()
            or "carriershield-velagrid-salt",
            rate_limit_api_rpm=_env_int("RATE_LIMIT_API_RPM", 60),
            rate_limit_batch_rpm=_env_int("RATE_LIMIT_BATCH_RPM", 15),
            rate_limit_leads_rpm=_env_int("RATE_LIMIT_LEADS_RPM", 5),
            fmcsa_timeout_seconds=_env_float("FMCSA_TIMEOUT_SECONDS", 15.0),
            fmcsa_max_retries=_env_int("FMCSA_MAX_RETRIES", 3),
            census_fallback_url=(
                ""
                if not _env_bool("CENSUS_FALLBACK_ENABLED", True)
                else _env_https_url("CENSUS_FALLBACK_URL", DEFAULT_CENSUS_FALLBACK_URL)
            ),
            census_429_pause_seconds=max(
                1.0, min(3600.0, _env_float("CENSUS_429_PAUSE_SECONDS", 30.0))
            ),
            census_429_max_pause_seconds=max(
                1.0, min(3600.0, _env_float("CENSUS_429_MAX_PAUSE_SECONDS", 900.0))
            ),
            trust_proxy_headers=_env_bool("TRUST_PROXY_HEADERS", True),
            log_level=os.getenv("LOG_LEVEL", "INFO").strip().upper() or "INFO",
            socrata_insurance_url=_env_https_url("SOCRATA_INSURANCE_URL", DEFAULT_INSURANCE_URL),
            socrata_revocations_url=_env_https_url(
                "SOCRATA_REVOCATIONS_URL", DEFAULT_REVOCATIONS_URL
            ),
            socrata_crashes_url=_env_https_url("SOCRATA_CRASHES_URL", DEFAULT_CRASHES_URL),
            socrata_oos_url=_env_https_url("SOCRATA_OOS_URL", DEFAULT_OOS_URL),
            socrata_authority_url=_env_https_url("SOCRATA_AUTHORITY_URL", DEFAULT_AUTHORITY_URL),
            socrata_authority_history_url=_env_https_url(
                "SOCRATA_AUTHORITY_HISTORY_URL", DEFAULT_AUTHORITY_HISTORY_URL
            ),
            supplemental_enabled=_env_bool("SUPPLEMENTAL_ENABLED", True),
            supplemental_timeout_seconds=_env_float("SUPPLEMENTAL_TIMEOUT_SECONDS", 6.0),
            supplemental_retry_seconds=_env_float("SUPPLEMENTAL_RETRY_SECONDS", 300.0),
            batch_supplemental_concurrency=max(
                1, min(20, _env_int("BATCH_SUPPLEMENTAL_CONCURRENCY", 5))
            ),
            batch_supplemental_deadline_seconds=max(
                1.0, _env_float("BATCH_SUPPLEMENTAL_DEADLINE_SECONDS", 20.0)
            ),
            sitemap_shard_size=max(
                1,
                min(
                    MAX_SITEMAP_SHARD_SIZE,
                    _env_int("SITEMAP_SHARD_SIZE", DEFAULT_SITEMAP_SHARD_SIZE),
                ),
            ),
            indexnow_key=normalize_indexnow_key(os.getenv("INDEXNOW_KEY")),
            history_enabled=_env_bool("HISTORY_ENABLED", True),
            linkage_enabled=_env_bool("LINKAGE_ENABLED", True),
            linkage_hub_fanout=max(2, min(100, _env_int("LINKAGE_HUB_FANOUT", 6))),
            api_key_pepper=os.getenv("API_KEY_PEPPER", "").strip(),
            rate_limit_pro_api_rpm=max(1, _env_int("RATE_LIMIT_PRO_API_RPM", 600)),
            rate_limit_pro_batch_rpm=max(1, _env_int("RATE_LIMIT_PRO_BATCH_RPM", 30)),
            pro_batch_max_carriers=max(20, min(500, _env_int("PRO_BATCH_MAX_CARRIERS", 500))),
            pro_batch_deadline_seconds=max(
                20.0, min(600.0, _env_float("PRO_BATCH_DEADLINE_SECONDS", 90.0))
            ),
            pro_batch_chunk_concurrency=max(
                1, min(10, _env_int("PRO_BATCH_CHUNK_CONCURRENCY", 5))
            ),
            watchlist_max_per_key=max(1, min(5000, _env_int("WATCHLIST_MAX_PER_KEY", 500))),
            pro_checkout_url=_env_purchase_url("PRO_CHECKOUT_URL"),
            resend_api_key=os.getenv("RESEND_API_KEY", "").strip(),
            studio_email=os.getenv("STUDIO_EMAIL", "").strip() or "hello@velagridlabs.com",
            webhook_timeout_seconds=max(
                1.0, min(30.0, _env_float("WEBHOOK_TIMEOUT_SECONDS", 10.0))
            ),
        )


@lru_cache(maxsize=1)
def get_settings() -> Settings:
    return Settings.from_env()
