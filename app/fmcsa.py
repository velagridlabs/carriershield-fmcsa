"""FMCSA Socrata Open Data API client with strict SoQL hardening and caching.

Census dataset az4n-8mr2 is the primary record. Insurance (c5y8-a4uz), authority
revocation/suspension orders (wb4f-neki), crash reports (aayw-vxb3), federal
out-of-service orders (p2mt-9ige), operating authority (inys-ebih) and authority grant
history (yu5v-wbh6) are fetched in parallel as best-effort enrichment: any of them failing leaves the lookup intact and is
reported as unavailable, never as "clear".
"""

from __future__ import annotations

import asyncio
import calendar
import contextlib
import logging
import re
import sqlite3
import time
from dataclasses import dataclass
from datetime import date, datetime, timezone
from typing import Any

import httpx
from pydantic import ValidationError

from app.census_fallback import (
    FALLBACK_SOURCE_KEY,
    FALLBACK_SOURCE_LABEL,
    MAX_INLINE_RETRY_AFTER_SECONDS,
    SocrataCooldown,
    census_unavailable_message,
    is_fallback_row,
    mark_saved_row,
    parse_retry_after,
    sms_row_to_census,
)
from app.config import Settings
from app.db import CachedCarrier, Database
from app.history import HistoryStore, observable_state
from app.identifiers import DOCKET_PREFIXES, MAX_DOCKET_DIGITS, Identifier, extract_search_identifier, parse_identifier
from app.linkage import LinkageIndex
from app.models import (
    AuthorityHistorySummary,
    AuthoritySummary,
    CarrierHistory,
    CarrierLinkage,
    CarrierProfile,
    CarrierResponse,
    CrashRecord,
    CrashSummary,
    DatasetFetchStatus,
    InsuranceFiling,
    InsuranceSummary,
    OperatingAuthority,
    OperatingStatus,
    OutOfServiceOrder,
    OutOfServiceSummary,
    RevocationOrder,
    RevocationSummary,
    SearchResultItem,
    SupplementalData,
)
from app.risk_engine import (
    apply_screening_completeness,
    evaluate_carrier_risk,
    evaluate_without_census,
    parse_fmcsa_date,
)

logger = logging.getLogger(__name__)


class FMCSAValidationError(ValueError):
    """Raised when user-supplied USDOT or search inputs fail strict validation."""


class FMCSANotFoundError(LookupError):
    """Raised when a USDOT carrier does not exist in FMCSA records."""


class FMCSAUpstreamError(RuntimeError):
    """Raised when FMCSA Socrata API fails after retries and no fallback cache exists."""

    # Seconds after which a retry may succeed (Retry-After hint), when known.
    retry_after: float | None = None
    throttled: bool = False


class FMCSACensusUnavailableError(FMCSAUpstreamError):
    """The census did not answer: HTTP 429 (or a pause after one) or no source had the row."""

    def __init__(
        self, message: str, *, retry_after: float | None = None, throttled: bool = True
    ) -> None:
        super().__init__(message)
        self.retry_after = retry_after
        self.throttled = throttled


class FMCSASavedOnlyError(FMCSAUpstreamError):
    """A crawler asked for something that is not in the saved records."""

    retry_after = 86400.0

    def __init__(self) -> None:
        super().__init__(
            "This record is not in CarrierShield's saved records. Automated crawlers are served "
            "saved records only, so nothing was looked up. This does not mean the carrier does "
            "not exist."
        )


class SupplementalUnavailableError(RuntimeError):
    """A supplemental dataset request failed; the dataset is reported as unavailable."""


# An upstream attempt that has less time than this left is not worth starting.
MIN_ATTEMPT_SECONDS = 0.05


@dataclass(frozen=True)
class Deadline:
    """One wall-clock budget (``time.monotonic``) shared by every upstream call of a batch."""

    expires_at: float

    @classmethod
    def after(cls, seconds: float) -> "Deadline":
        return cls(time.monotonic() + max(0.0, seconds))

    def remaining(self) -> float:
        return max(0.0, self.expires_at - time.monotonic())

    def fits(self, seconds: float = 0.0) -> bool:
        """Whether a wait of ``seconds`` still leaves room for another attempt."""
        return self.remaining() >= seconds + MIN_ATTEMPT_SECONDS

    def share(self, fraction: float) -> "Deadline":
        """An earlier deadline: ``fraction`` of the time left from now."""
        return Deadline.after(self.remaining() * fraction)


# Carriers per upstream IN-list query; also the free batch limit.
BATCH_CHUNK_SIZE = 20
# SMS census fallback answers are kept in memory (never in the cache) this long.
FALLBACK_MEMO_SECONDS = 900.0
FALLBACK_MEMO_MAX = 2000

# ASCII digits only: \d would also accept Unicode digits that Socrata rejects.
# Attempts at the SMS census for the uncached part of a batch, which must stay quick.
BATCH_FALLBACK_ATTEMPTS = 3
# Attempts at one supplemental dataset while the portal answers a quick HTTP 503.
SUPPLEMENTAL_503_ATTEMPTS = 3

DOT_RE = re.compile(r"^[0-9]{1,9}$")
SEARCH_WHITELIST_RE = re.compile(r"^[A-Za-z0-9 &.,\-/']+$")
# Comment/statement tokens only. SQL keywords are NOT blocked: real carriers are named
# "Union ..." / "Select ...", and the quoted, escaped literal already neutralizes them.
FORBIDDEN_SOQL_PATTERNS = re.compile(r"--|/\*|\*/|;")

# Valid FMCSA state/territory/province codes (US, DC, territories, Canada, Mexico)
VALID_STATE_CODES: frozenset[str] = frozenset(
    {
        # US States + DC + Territories
        "AL", "AK", "AZ", "AR", "CA", "CO", "CT", "DE", "DC", "FL",
        "GA", "HI", "ID", "IL", "IN", "IA", "KS", "KY", "LA", "ME",
        "MD", "MA", "MI", "MN", "MS", "MO", "MT", "NE", "NV", "NH",
        "NJ", "NM", "NY", "NC", "ND", "OH", "OK", "OR", "PA", "RI",
        "SC", "SD", "TN", "TX", "UT", "VT", "VA", "WA", "WV", "WI",
        "WY", "PR", "VI", "GU", "AS", "MP",
        # Canadian provinces/territories in FMCSA census
        "AB", "BC", "MB", "NB", "NL", "NS", "NT", "NU", "ON", "PE",
        "QC", "SK", "YT",
        # Mexican states commonly in FMCSA census
        "AG", "BN", "BS", "CH", "CI", "CL", "CP", "CS", "DF", "DG",
        "EM", "GJ", "GR", "HG", "JA", "MX", "NA", "NL", "OA", "PU",
        "QE", "QI", "SI", "SL", "SO", "TA", "TB", "TL", "VC", "YU", "ZA",
    }
)

STATUS_LABELS: dict[str, str] = {
    "A": "Active",
    "I": "Inactive",
    "O": "Out of Service",
    "P": "Pending",
}

OPERATION_LABELS: dict[str, str] = {
    "A": "Interstate",
    "B": "Intrastate Only (HazMat)",
    "C": "Intrastate Only (Non-HazMat)",
}

SAFETY_RATING_LABELS: dict[str, str] = {
    "S": "Satisfactory",
    "C": "Conditional",
    "U": "Unsatisfactory",
}

CARGO_FIELD_LABELS: dict[str, str] = {
    "crgo_genfreight": "General Freight",
    "crgo_household": "Household Goods",
    "crgo_metalsheet": "Metal: Sheets, Coils, Rolls",
    "crgo_motoveh": "Motor Vehicles",
    "crgo_drivetow": "Drive / Tow Away",
    "crgo_logpole": "Logs, Poles, Beams, Lumber",
    "crgo_bldgmat": "Building Materials",
    "crgo_mobilehome": "Mobile Homes",
    "crgo_machlrg": "Machinery & Large Objects",
    "crgo_produce": "Fresh Produce",
    "crgo_liqgas": "Liquids / Gases",
    "crgo_intermodal": "Intermodal Containers",
    "crgo_passengers": "Passengers",
    "crgo_oilfield": "Oilfield Equipment",
    "crgo_livestock": "Livestock",
    "crgo_grainfeed": "Grain, Feed, Hay",
    "crgo_coalcoke": "Coal / Coke",
    "crgo_meat": "Meat",
    "crgo_garbage": "Garbage / Refuse",
    "crgo_usmail": "US Mail",
    "crgo_chem": "Chemicals",
    "crgo_drybulk": "Commodities Dry Bulk",
    "crgo_coldfood": "Refrigerated Food",
    "crgo_beverages": "Beverages",
    "crgo_paperprod": "Paper Products",
    "crgo_utility": "Utilities",
    "crgo_farmsupp": "Agricultural / Farm Supplies",
    "crgo_construct": "Construction",
    "crgo_waterwell": "Water Well",
}


def validate_dot_number(raw: str) -> str:
    """Validate a USDOT number and return it canonical (digits only, no leading zeros).

    Accepts the forms people paste (``USDOT#264184``, ``DOT 264184``, ``000264184``,
    ``264184.0``, ``264,184``) via :func:`app.identifiers.parse_identifier`, then re-checks
    the result against ``DOT_RE`` so only 1-9 ASCII digits ever reach a SoQL query.
    """
    if not isinstance(raw, str):
        raise FMCSAValidationError("USDOT number must be a string of digits.")
    ident = parse_identifier(raw)
    if ident is not None and ident.kind == "docket":
        raise FMCSAValidationError(
            f"{ident.label} is a docket (MC/MX/FF) number, not a USDOT number."
        )
    if ident is None:
        digits = raw.strip().lstrip("0")
        if raw.strip() and DOT_RE.match(raw.strip()) and not digits:
            raise FMCSAValidationError("USDOT number must be greater than zero.")
        raise FMCSAValidationError(
            "Invalid USDOT number. Enter digits only (1 to 9 digits, e.g. 264184)."
        )
    if not DOT_RE.match(ident.number):  # defense in depth: never trust the parser alone
        raise FMCSAValidationError("Invalid USDOT number.")
    return ident.number


DOCKET_DIGITS_RE = re.compile(r"^[0-9]{1,8}$")


def build_docket_params(dockets: list[Identifier]) -> dict[str, str]:
    """Census query for carriers listing any of these dockets in docket1-3 (like the Actor).

    Docket columns are text, so each number is sent unpadded and zero-padded to 6 and 7
    digits. Prefix and digits are re-asserted before interpolation.
    """
    by_prefix: dict[str, set[str]] = {}
    for ident in dockets:
        if ident.kind != "docket" or ident.prefix not in DOCKET_PREFIXES:
            raise FMCSAValidationError("Unsupported docket prefix.")
        if not DOCKET_DIGITS_RE.match(ident.number):
            raise FMCSAValidationError("Invalid docket number.")
        values = by_prefix.setdefault(ident.prefix, set())
        values.update({ident.number, ident.number.zfill(6), ident.number.zfill(7)})
    if not by_prefix:
        raise FMCSAValidationError("No docket numbers to look up.")
    clauses: list[str] = []
    for prefix in sorted(by_prefix):
        quoted = ",".join(f"'{v}'" for v in sorted(by_prefix[prefix]))
        clauses.extend(
            f"(docket{n}prefix = '{prefix}' AND docket{n} in ({quoted}))" for n in (1, 2, 3)
        )
    limit = min(500, 25 * len(dockets))
    return {"$where": " OR ".join(clauses), "$order": "dot_number", "$limit": str(limit)}


def rank_docket_rows(rows: list[dict[str, Any]], ident: Identifier) -> list[dict[str, Any]]:
    """Census rows listing ``ident``, best first: docket active, carrier active, newest USDOT.

    Same order as the Actor's ``pickDocketMatch``.
    """
    ranked: list[tuple[int, int, dict[str, Any]]] = []
    seen: set[str] = set()
    for row in rows:
        dot = _normalize_dot_text(row.get("dot_number"))
        if not dot or not DOT_RE.match(dot) or dot in seen:
            continue
        for n in (1, 2, 3):
            prefix = str(row.get(f"docket{n}prefix") or "").strip().upper()
            number = str(row.get(f"docket{n}") or "").strip().lstrip("0")
            if prefix == ident.prefix and number == ident.number:
                rank = (2 if str(row.get(f"docket{n}_status_code") or "") == "A" else 0) + (
                    1 if row.get("status_code") == "A" else 0
                )
                ranked.append((rank, int(dot), row))
                seen.add(dot)
                break
    ranked.sort(key=lambda item: (-item[0], -item[1]))
    return [row for _, _, row in ranked]


def validate_state_code(state: str | None) -> str | None:
    """Validate optional 2-letter FMCSA state/province code."""
    if state is None or not state.strip():
        return None
    cleaned = state.strip().upper()
    if cleaned not in VALID_STATE_CODES:
        raise FMCSAValidationError(
            f"Invalid state code '{cleaned}'. Use a valid 2-letter US/CA/MX code (e.g. TX, WI, CA)."
        )
    return cleaned


def sanitize_search_query(q: str) -> str:
    """Strictly validate and sanitize company/DOT search queries against SoQL injection."""
    if not isinstance(q, str):
        raise FMCSAValidationError("Search query must be a text string.")
    # Phone keyboards auto-substitute typographic apostrophes.
    cleaned = " ".join(q.replace("\u2019", "'").replace("\u2018", "'").split())
    if len(cleaned) < 2 or len(cleaned) > 80:
        raise FMCSAValidationError("Search query must be between 2 and 80 characters.")
    if not SEARCH_WHITELIST_RE.match(cleaned):
        raise FMCSAValidationError(
            "Search query contains unsupported characters. Use letters, numbers, spaces, and basic punctuation (& . , - /)."
        )
    if FORBIDDEN_SOQL_PATTERNS.search(cleaned):
        raise FMCSAValidationError("Search query contains disallowed syntax.")
    # Allow apostrophes ONLY inside words (e.g., O'REILLY), rejecting trailing/quote-injection attempts.
    if "'" in cleaned:
        for idx, ch in enumerate(cleaned):
            if ch == "'":
                prev_ok = idx > 0 and cleaned[idx - 1].isalpha()
                next_ok = idx + 1 < len(cleaned) and cleaned[idx + 1].isalpha()
                if not (prev_ok and next_ok):
                    raise FMCSAValidationError(
                        "Apostrophes are only permitted inside company names (e.g. O'Reilly)."
                    )
    return cleaned


def escape_soql_literal(value: str) -> str:
    """Escape a validated string for safe inclusion inside single-quoted SoQL string literals."""
    return value.replace("'", "''")


ACTIVE_FIRST_SOQL = "case(status_code = 'A', 0, true, 1)"


def build_search_params(
    q: str,
    state: str | None = None,
    limit: int = 20,
    *,
    mode: str = "prefix",
) -> dict[str, str]:
    """Build hardened Socrata query parameters for carrier search."""
    clean_q = sanitize_search_query(q)
    clean_state = validate_state_code(state)
    bounded_limit = max(1, min(50, int(limit)))

    # Pure numeric search -> exact dot_number parameter (zero SoQL interpolation)
    if DOT_RE.match(clean_q):
        dot = validate_dot_number(clean_q)
        params: dict[str, str] = {"dot_number": dot, "$limit": "1"}
        if clean_state:
            params["phy_state"] = clean_state
        return params

    soql_lit = escape_soql_literal(clean_q.upper())
    active_first = ACTIVE_FIRST_SOQL
    if mode == "fulltext":
        params = {"$q": clean_q, "$order": f"{active_first}, dot_number", "$limit": str(bounded_limit)}
        if clean_state:
            params["phy_state"] = clean_state
        return params

    # Prefix match on legal_name or dba_name using upper() + strictly escaped literal
    where_clause = (
        f"(starts_with(upper(legal_name), '{soql_lit}') "
        f"OR starts_with(upper(dba_name), '{soql_lit}'))"
    )
    if clean_state:
        where_clause = f"{where_clause} AND phy_state = '{clean_state}'"
    # Active first, then name relevance, then USDOT number (same order as the Actor). Ranked
    # by the server so that $limit keeps the best matches; rank_search_rows applies the same
    # order to the rows that come back.
    names = ("upper(legal_name)", "upper(dba_name)")
    exact = " OR ".join(f"{name} = '{soql_lit}'" for name in names)
    whole_word = " OR ".join(
        f"starts_with({name}, '{soql_lit}{sep}')" for name in names for sep in (" ", ",")
    )
    order = f"{active_first}, case({exact}, 0, {whole_word}, 1, true, 2), dot_number"
    return {"$where": where_clause, "$order": order, "$limit": str(bounded_limit)}


def build_sms_search_params(
    q: str, state: str | None = None, limit: int = 20, *, mode: str = "prefix"
) -> dict[str, str]:
    """``build_search_params`` for the SMS census: no status column, text USDOT numbers."""
    params = build_search_params(q, state, limit, mode=mode)
    order = params["$order"].replace(f"{ACTIVE_FIRST_SOQL}, ", "", 1)
    params["$order"] = order.replace("dot_number", "dot_number::number")
    return params


def rank_search_rows(rows: list[dict[str, Any]], query: str) -> list[dict[str, Any]]:
    """Name-search order: active USDOT registrations first, then exact names, names where the
    query ends on a whole word, other matches, then USDOT number (Actor ``rankSearchMatches``).
    """
    wanted = " ".join(query.split()).upper()

    def relevance(row: dict[str, Any]) -> int:
        best = 2
        for raw in (row.get("legal_name"), row.get("dba_name")):
            name = str(raw or "").strip().upper()
            if name == wanted:
                return 0
            if name.startswith((f"{wanted} ", f"{wanted},")):
                best = 1
        return best

    def key(row: dict[str, Any]) -> tuple[int, int, int]:
        dot = _normalize_dot_text(row.get("dot_number"))
        active = str(row.get("status_code") or "").strip().upper() == "A"
        return (0 if active else 1, relevance(row), int(dot) if dot else 10**10)

    return sorted(rows, key=key)


def _clean_str(raw: Any) -> str | None:
    if raw is None:
        return None
    text = str(raw).strip()
    return text or None


def _clean_int(raw: Any, default: int = 0) -> int:
    if raw is None:
        return default
    text = str(raw).strip().replace(",", "")
    if not text:
        return default
    try:
        return max(0, int(float(text)))
    except ValueError:
        return default


def _format_phone(raw: Any) -> str | None:
    text = _clean_str(raw)
    if not text:
        return None
    digits = re.sub(r"\D", "", text)
    if len(digits) == 10:
        return f"({digits[:3]}) {digits[3:6]}-{digits[6:]}"
    if len(digits) == 11 and digits.startswith("1"):
        return f"+1 ({digits[1:4]}) {digits[4:7]}-{digits[7:]}"
    return text


def _format_iso_date(raw: Any) -> str | None:
    parsed = parse_fmcsa_date(raw)
    return parsed.isoformat() if parsed else None


def normalize_carrier(raw: dict[str, Any], *, as_of: date | None = None) -> CarrierProfile:
    """Normalize a raw FMCSA Socrata az4n-8mr2 record into a structured CarrierProfile."""
    today = as_of or date.today()
    dot_number = str(raw.get("dot_number") or "").strip().lstrip("0") or "0"
    legal_name = _clean_str(raw.get("legal_name")) or f"USDOT {dot_number}"
    dba_name = _clean_str(raw.get("dba_name"))

    status_code = (str(raw.get("status_code") or "").strip().upper())
    status_label = STATUS_LABELS.get(status_code, status_code or "Unknown")

    op_code = _clean_str(raw.get("carrier_operation"))
    op_upper = op_code.upper() if op_code else None
    op_label = OPERATION_LABELS.get(op_upper, op_upper) if op_upper else None

    docket_prefix = _clean_str(raw.get("docket1prefix"))
    docket_num = _clean_str(raw.get("docket1"))
    docket_number = f"{docket_prefix}-{docket_num}" if (docket_prefix and docket_num) else docket_num

    mail_parts = [
        _clean_str(raw.get("carrier_mailing_street")),
        _clean_str(raw.get("carrier_mailing_city")),
        _clean_str(raw.get("carrier_mailing_state")),
        _clean_str(raw.get("carrier_mailing_zip")),
    ]
    mailing_address = ", ".join(p for p in mail_parts if p) or None

    add_dt = parse_fmcsa_date(raw.get("add_date"))
    authority_age_days = max(0, (today - add_dt).days) if add_dt else None

    mcs_mileage_raw = _clean_str(raw.get("mcs150_mileage"))
    mcs_mileage = _clean_int(mcs_mileage_raw, 0) if mcs_mileage_raw is not None else None
    mcs_year_raw = _clean_str(raw.get("mcs150_mileage_year"))
    mcs_year = mcs_year_raw if (mcs_year_raw and mcs_year_raw != "0") else None

    safety_rating = _clean_str(raw.get("safety_rating"))
    safety_upper = safety_rating.upper() if safety_rating else None
    safety_label = SAFETY_RATING_LABELS.get(safety_upper, safety_upper) if safety_upper else None

    hm_ind = str(raw.get("hm_ind") or "").strip().upper() == "Y"
    # FMCSA data dictionary: "U" = Undeliverable, otherwise blank.
    undeliv_phy = str(raw.get("undeliv_phy") or "").strip().upper() in {"U", "Y"}
    prior_revoke = str(raw.get("prior_revoke_flag") or "").strip().upper() == "Y"

    cargo_carried: list[str] = []
    for field_name, label in CARGO_FIELD_LABELS.items():
        if str(raw.get(field_name) or "").strip().upper() == "X":
            cargo_carried.append(label)
    if str(raw.get("crgo_cargoothr") or "").strip().upper() == "X":
        other_desc = _clean_str(raw.get("crgo_cargoothr_desc"))
        cargo_carried.append(f"Other ({other_desc})" if other_desc else "Other Cargo")

    return CarrierProfile(
        dot_number=dot_number,
        legal_name=legal_name,
        dba_name=dba_name,
        status_code=status_code,
        status_label=status_label,
        usdot_status_label=status_label,
        carrier_operation=op_upper,
        carrier_operation_label=op_label,
        classdef=_clean_str(raw.get("classdef")),
        business_org_desc=_clean_str(raw.get("business_org_desc")),
        docket_number=docket_number,
        docket_status_code=_clean_str(raw.get("docket1_status_code")),
        phy_street=_clean_str(raw.get("phy_street")),
        phy_city=_clean_str(raw.get("phy_city")),
        phy_state=_clean_str(raw.get("phy_state")),
        phy_zip=_clean_str(raw.get("phy_zip")),
        phy_country=_clean_str(raw.get("phy_country")),
        undeliv_phy=undeliv_phy,
        mailing_address=mailing_address,
        phone=_format_phone(raw.get("phone")),
        cell_phone=_format_phone(raw.get("cell_phone")),
        email_address=_clean_str(raw.get("email_address")),
        company_officer_1=_clean_str(raw.get("company_officer_1")),
        company_officer_2=_clean_str(raw.get("company_officer_2")),
        power_units=_clean_int(raw.get("power_units"), 0),
        truck_units=_clean_int(raw.get("truck_units"), 0),
        bus_units=_clean_int(raw.get("bus_units"), 0),
        total_drivers=_clean_int(raw.get("total_drivers"), 0),
        total_cdl=_clean_int(raw.get("total_cdl"), 0),
        mcs150_date=_format_iso_date(raw.get("mcs150_date")),
        mcs150_mileage=mcs_mileage,
        mcs150_mileage_year=mcs_year,
        add_date=add_dt.isoformat() if add_dt else None,
        authority_age_days=authority_age_days,
        hm_ind=hm_ind,
        safety_rating=safety_upper,
        safety_rating_label=safety_label,
        safety_rating_date=_format_iso_date(raw.get("safety_rating_date")),
        prior_revoke_flag=prior_revoke,
        prior_revoke_dot_number=_clean_str(raw.get("prior_revoke_dot_number")),
        cargo_carried=cargo_carried,
    )


# =============================================================================
# Supplemental datasets: live-verified schemas (see docs/SOCRATA_SCHEMAS.md)
# =============================================================================

INSURANCE_ROW_LIMIT = 200
REVOCATION_ROW_LIMIT = 200
CRASH_RECENT_LIMIT = 25
CRASH_GROUP_LIMIT = 500
CRASH_WINDOW_MONTHS = 24
MAX_FILINGS_KEPT = 60
MAX_ORDERS_KEPT = 40
OOS_ROW_LIMIT = 100
OOS_ORDERS_KEPT = 25
AUTHORITY_ROW_LIMIT = 50
AUTHORITY_KEPT = 20
AUTHORITY_HISTORY_ROW_LIMIT = 500
# Pending and Withdrawn rows are applications, not authority held.
AUTHORITY_HISTORY_WHERE = "op_auth_status in ('Active','Inactive')"
AUTHORITY_HISTORY_SELECT = (
    "usdot_number,docket_number,op_auth_type,op_auth_status,reason,status_change_date"
)
# Bulk (batch / search) lookups: at most 50 USDOTs per IN list.
BULK_ROW_LIMIT = 2000
BULK_MAX_DOTS = 50
# Most of a batch's time budget that docket (MC/MX/FF) resolution may use before screening.
DOCKET_BUDGET_SHARE = 0.4

INS_FORM_LABELS: dict[str, str] = {
    "BMC-91": "BIPD liability insurance",
    "BMC-91X": "BIPD liability insurance",
    "BMC-35": "BIPD cancellation notice",
    "BMC-34": "Cargo insurance",
    "BMC-83": "Cargo surety bond",
    "BMC-82": "Surety bond",
    "BMC-84": "Broker surety bond",
    "BMC-85": "Broker trust fund",
}

INS_TYPE_CATEGORIES: dict[str, str] = {
    "1": "bipd",
    "2": "cargo",
    "3": "bond",
    "4": "trust_fund",
}

CRASH_SELECT = (
    "crash_id,report_date,report_state,report_number,city,location,fatalities,injuries,"
    "tow_away,federal_recordable,hazmat_released,vehicles_in_accident"
)
CRASH_GROUP_FIELDS = "fatalities,injuries,tow_away,federal_recordable"


def _normalize_dot_text(raw: Any) -> str:
    """Socrata stores these as text; tolerate zero padding and whitespace on read."""
    text = str(raw or "").strip()
    if not text or not text.isascii() or not text.isdigit():
        return ""
    return text.lstrip("0") or "0"


def _money(raw: Any) -> int | None:
    text = str(raw if raw is not None else "").strip().replace(",", "").replace("$", "")
    if not text:
        return None
    try:
        value = float(text)
    except ValueError:
        return None
    if value != value or value < 0 or value > 1e12:  # NaN / negative / absurd
        return None
    return int(round(value))


def _bounded_int(raw: Any, *, upper: int = 999) -> int:
    value = _clean_int(raw, 0)
    return min(value, upper)


def _yes(raw: Any) -> bool:
    return str(raw or "").strip().upper() in {"Y", "YES", "TRUE", "1"}


def _minus_months(day: date, months: int) -> date:
    total = day.year * 12 + (day.month - 1) - months
    year, month0 = divmod(total, 12)
    last_day = calendar.monthrange(year, month0 + 1)[1]
    return date(year, month0 + 1, min(day.day, last_day))


def parse_insurance_rows(
    rows: list[dict[str, Any]],
    dot_number: str,
    *,
    truncated: bool = False,
) -> InsuranceSummary:
    """Normalize c5y8-a4uz rows (deduplicated; the live dataset repeats identical rows)."""
    seen: set[tuple[Any, ...]] = set()
    filings: list[InsuranceFiling] = []
    for row in rows:
        if not isinstance(row, dict):
            continue
        row_dot = _normalize_dot_text(row.get("usdot_number"))
        if row_dot and row_dot != dot_number:
            continue
        form = (_clean_str(row.get("ins_form_code")) or "").upper() or None
        type_code = _clean_str(row.get("ins_type_code"))
        if form == "BMC-35":
            category = "bipd_cancellation"
        else:
            category = INS_TYPE_CATEGORIES.get(type_code or "", "other")
        filing = InsuranceFiling(
            docket_number=_clean_str(row.get("docket_number")),
            form_code=form,
            form_label=INS_FORM_LABELS.get(form or "", "Insurance filing"),
            type_code=type_code,
            class_code=_clean_str(row.get("ins_class_code")),
            category=category,
            max_coverage_usd=_money(row.get("max_cov_amount")),
            underlying_limit_usd=_money(row.get("underl_lim_amount")),
            policy_number=_clean_str(row.get("policy_no")),
            effective_date=_format_iso_date(row.get("effective_date")),
            transaction_date=_format_iso_date(row.get("trans_date")),
            insurer_name=_clean_str(row.get("insurance_company_name")),
        )
        key = tuple(filing.model_dump().values())
        if key in seen:
            continue
        seen.add(key)
        filings.append(filing)

    filings.sort(
        key=lambda f: (f.transaction_date or "", f.effective_date or "", f.max_coverage_usd or 0),
        reverse=True,
    )
    bipd = [f for f in filings if f.category == "bipd"]
    bipd_amounts = [f.max_coverage_usd for f in bipd if f.max_coverage_usd is not None]
    trans_dates = [f.transaction_date for f in filings if f.transaction_date]
    return InsuranceSummary(
        status="ok",
        total_filings=len(filings),
        bipd_filings=len(bipd),
        max_bipd_coverage_usd=max(bipd_amounts) if bipd_amounts else None,
        cargo_filings=sum(1 for f in filings if f.category == "cargo"),
        bond_filings=sum(1 for f in filings if f.category in {"bond", "trust_fund"}),
        cancellation_notices=sum(1 for f in filings if f.category == "bipd_cancellation"),
        latest_transaction_date=max(trans_dates) if trans_dates else None,
        truncated=truncated or len(filings) > MAX_FILINGS_KEPT,
        filings=filings[:MAX_FILINGS_KEPT],
    )


def _order_kind(description: str) -> str:
    text = description.lower()
    if "involuntary" in text:
        return "involuntary"
    if "voluntary" in text:
        return "voluntary"
    if "revoc" in text or "revok" in text:
        return "revocation"
    return "other"


def parse_revocation_rows(
    rows: list[dict[str, Any]],
    dot_number: str,
    *,
    truncated: bool = False,
) -> RevocationSummary:
    """Normalize wb4f-neki rows; identical orders (up to ~50 copies live) collapse to one."""
    by_key: dict[tuple[Any, ...], RevocationOrder] = {}
    for row in rows:
        if not isinstance(row, dict):
            continue
        row_dot = _normalize_dot_text(row.get("usdot_number"))
        if row_dot and row_dot != dot_number:
            continue
        description = _clean_str(row.get("order1_type_desc")) or "Unspecified order"
        order = RevocationOrder(
            docket_number=_clean_str(row.get("docket_number")),
            authority_type=_clean_str(row.get("op_auth_type")),
            order_type=description,
            kind=_order_kind(description),
            serve_date=_format_iso_date(row.get("order1_serve_date")),
            effective_date=_format_iso_date(row.get("order1_effective_date")),
        )
        key = (
            order.docket_number,
            order.authority_type,
            order.order_type,
            order.serve_date,
            order.effective_date,
        )
        if key in by_key:
            by_key[key].duplicate_rows += 1
        else:
            by_key[key] = order

    orders = sorted(by_key.values(), key=lambda o: o.serve_date or "", reverse=True)
    serve_dates = [o.serve_date for o in orders if o.serve_date]
    return RevocationSummary(
        status="ok",
        total_orders=len(orders),
        involuntary_orders=sum(1 for o in orders if o.kind in {"involuntary", "revocation"}),
        voluntary_orders=sum(1 for o in orders if o.kind == "voluntary"),
        latest_serve_date=max(serve_dates) if serve_dates else None,
        truncated=truncated or len(orders) > MAX_ORDERS_KEPT,
        orders=orders[:MAX_ORDERS_KEPT],
    )


def parse_crash_rows(
    group_rows: list[dict[str, Any]],
    recent_rows: list[dict[str, Any]],
    dot_number: str,
    *,
    window_start: date,
    window_end: date,
) -> CrashSummary:
    """Build a 24-month crash summary from aayw-vxb3.

    ``group_rows`` are server-side aggregates (one row per distinct fatalities/injuries/
    tow_away combination with a ``crash_count``) so totals stay exact even for fleets
    with hundreds of crashes, while ``recent_rows`` holds the newest crash records.
    """
    total = fatal = injury = injury_only = tow = fatalities = injuries = 0
    for row in group_rows:
        if not isinstance(row, dict):
            continue
        count = _clean_int(row.get("crash_count"), 0)
        if count <= 0:
            continue
        fat = _bounded_int(row.get("fatalities"))
        inj = _bounded_int(row.get("injuries"))
        total += count
        fatalities += fat * count
        injuries += inj * count
        if fat > 0:
            fatal += count
        if inj > 0:
            injury += count
            if fat == 0:
                injury_only += count
        if _yes(row.get("tow_away")):
            tow += count

    recent: list[CrashRecord] = []
    seen_ids: set[str] = set()
    for row in recent_rows:
        if not isinstance(row, dict):
            continue
        row_dot = _normalize_dot_text(row.get("dot_number"))
        if row_dot and row_dot != dot_number:
            continue
        crash_id = _clean_str(row.get("crash_id"))
        if not crash_id or crash_id in seen_ids:
            continue
        seen_ids.add(crash_id)
        vehicles_raw = _clean_str(row.get("vehicles_in_accident"))
        recent.append(
            CrashRecord(
                crash_id=crash_id,
                report_date=_format_iso_date(row.get("report_date")),
                report_state=_clean_str(row.get("report_state")),
                city=_clean_str(row.get("city")),
                location=_clean_str(row.get("location")),
                report_number=_clean_str(row.get("report_number")),
                fatalities=_bounded_int(row.get("fatalities")),
                injuries=_bounded_int(row.get("injuries")),
                tow_away=_yes(row.get("tow_away")),
                federal_recordable=_yes(row.get("federal_recordable")),
                hazmat_released=_yes(row.get("hazmat_released")),
                vehicles_in_accident=_bounded_int(vehicles_raw) if vehicles_raw else None,
            )
        )
    recent.sort(key=lambda c: (c.report_date or "", c.crash_id), reverse=True)
    # If aggregates failed to parse but records exist, never under-report below them.
    total = max(total, len(recent))
    return CrashSummary(
        status="ok",
        window_months=CRASH_WINDOW_MONTHS,
        window_start=window_start.isoformat(),
        window_end=window_end.isoformat(),
        total_crashes=total,
        fatal_crashes=fatal,
        injury_crashes=injury,
        nonfatal_injury_crashes=injury_only,
        tow_away_crashes=tow,
        fatalities=fatalities,
        injuries=injuries,
        recent=recent[:CRASH_RECENT_LIMIT],
    )


def parse_oos_rows(
    rows: list[dict[str, Any]],
    dot_number: str,
    *,
    truncated: bool = False,
) -> OutOfServiceSummary:
    """Normalize p2mt-9ige rows (one order per row).

    An order is in effect while ``rescind_date`` is empty. The dataset's ``status``
    column is the USDOT number's status (data dictionary Rev03), not the order's, so it
    never decides whether an order is active.
    """
    seen: set[tuple[Any, ...]] = set()
    orders: list[OutOfServiceOrder] = []
    for row in rows:
        if not isinstance(row, dict):
            continue
        row_dot = _normalize_dot_text(row.get("dot_number"))
        if row_dot and row_dot != dot_number:
            continue
        rescind_raw = _clean_str(row.get("rescind_date"))
        rescind_iso = _format_iso_date(rescind_raw)
        order = OutOfServiceOrder(
            oos_date=_format_iso_date(row.get("oos_date")),
            reason=_clean_str(row.get("oos_reason")) or "Reason not listed",
            rescind_date=rescind_iso,
            # Any non-empty rescind value means FMCSA lifted the order, even if unparseable.
            in_effect=rescind_raw is None,
            usdot_status=(_clean_str(row.get("status")) or "").upper() or None,
        )
        key = (order.oos_date, order.reason, order.rescind_date, order.in_effect)
        if key in seen:
            continue
        seen.add(key)
        orders.append(order)

    # Active orders first, newest first inside each group.
    orders.sort(key=lambda o: (o.in_effect, o.oos_date or ""), reverse=True)
    active = [o for o in orders if o.in_effect]
    rescinded = [o for o in orders if not o.in_effect]
    rescind_dates = [o.rescind_date for o in rescinded if o.rescind_date]
    return OutOfServiceSummary(
        status="ok",
        in_effect=bool(active),
        active_orders=len(active),
        rescinded_orders=len(rescinded),
        latest_active_date=active[0].oos_date if active else None,
        latest_active_reason=active[0].reason if active else None,
        latest_rescind_date=max(rescind_dates) if rescind_dates else None,
        truncated=truncated or len(orders) > OOS_ORDERS_KEPT,
        orders=orders[:OOS_ORDERS_KEPT],
    )


def _authority_category(authority_type: str) -> str:
    text = authority_type.lower()
    if "broker" in text:
        return "broker"
    if "freight forwarder" in text:
        return "freight_forwarder"
    if "motor carrier" in text or "temporary authority" in text:
        return "carrier"
    return "other"


def _rollup_authority(statuses: list[str]) -> str:
    if not statuses:
        return "NONE_ON_FILE"
    upper = {s.upper() for s in statuses}
    if "ACTIVE" in upper:
        return "ACTIVE"
    if "PENDING" in upper:
        return "PENDING"
    return "INACTIVE"


def parse_authority_rows(rows: list[dict[str, Any]], dot_number: str) -> AuthoritySummary:
    """Normalize inys-ebih (Motus Carrier, all with history) rows: one row per OA.

    Census docket status is not authority status (it stays ``A`` after authority is
    revoked), so this dataset is the only authority source. No row means the carrier is
    not in the file, which covers only part of carriers: reported as NONE_ON_FILE.
    """
    seen: set[tuple[Any, ...]] = set()
    authorities: list[OperatingAuthority] = []
    for row in rows:
        if not isinstance(row, dict):
            continue
        row_dot = _normalize_dot_text(row.get("usdot_number"))
        if row_dot and row_dot != dot_number:
            continue
        auth_type = _clean_str(row.get("op_auth_type")) or "Operating authority"
        status = (_clean_str(row.get("op_auth_status")) or "Unknown").title()
        item = OperatingAuthority(
            docket_number=_clean_str(row.get("docket_number")),
            authority_type=auth_type,
            category=_authority_category(auth_type),
            status=status,
            # Live values are whole dollars ("750000.000000"), despite the dictionary.
            bipd_required_usd=_money(row.get("min_cov_amount")),
            bipd_on_file_usd=_money(row.get("bipd_file")),
        )
        key = (item.docket_number, item.authority_type, item.status)
        if key in seen:
            continue
        seen.add(key)
        authorities.append(item)

    order = {"Active": 0, "Pending": 1, "Inactive": 2, "Withdrawn": 3}
    authorities.sort(key=lambda a: (order.get(a.status, 4), a.category, a.docket_number or ""))
    statuses = [a.status for a in authorities]
    return AuthoritySummary(
        status="ok",
        overall=_rollup_authority(statuses),
        carrier_authority=_rollup_authority(
            [a.status for a in authorities if a.category == "carrier"]
        ),
        broker_authority=_rollup_authority(
            [a.status for a in authorities if a.category == "broker"]
        ),
        active_count=sum(1 for s_ in statuses if s_ == "Active"),
        pending_count=sum(1 for s_ in statuses if s_ == "Pending"),
        inactive_count=sum(1 for s_ in statuses if s_ in {"Inactive", "Withdrawn"}),
        authorities=authorities[:AUTHORITY_KEPT],
    )


def parse_authority_history_rows(
    rows: list[dict[str, Any]], dot_number: str
) -> AuthorityHistorySummary:
    """First-grant dates from yu5v-wbh6: one row per status change of each authority.

    An authority (docket number + authority type) is dated from the day it was FIRST held:
    its earliest Active or Inactive row. Only authorities with a ``Granted`` row count. FMCSA
    writes a new ``Granted`` row when an old authority comes back after a suspension
    (USDOT 1004080: granted 2002, granted again 2026-11-03), so the newest ``Granted`` row
    alone would report decades-old authorities as new. Same algorithm as the Actor's
    ``normalizeAuthorityHistory`` (T-057).
    """
    first_held: dict[tuple[str, str], str] = {}
    granted: set[tuple[str, str]] = set()
    for row in rows:
        if not isinstance(row, dict):
            continue
        row_dot = _normalize_dot_text(row.get("usdot_number"))
        if row_dot and row_dot != dot_number:
            continue
        status = str(row.get("op_auth_status") or "").strip().upper()
        day = _format_iso_date(row.get("status_change_date"))
        if day is None or status not in {"ACTIVE", "INACTIVE"}:
            continue
        key = (
            _clean_str(row.get("docket_number")) or "",
            _clean_str(row.get("op_auth_type")) or "Operating authority",
        )
        first_held[key] = min(day, first_held.get(key, day))
        if status == "ACTIVE" and str(row.get("reason") or "").strip().upper() == "GRANTED":
            granted.add(key)
    summary = AuthorityHistorySummary(
        status="ok", held_since=min(first_held.values()) if first_held else None
    )
    if granted:
        # Newest first grant; docket then type only break ties, so row order never matters.
        latest = max(first_held[key] for key in granted)
        docket, auth_type = min(key for key in granted if first_held[key] == latest)
        summary.latest_grant_date = latest
        summary.latest_grant_authority_type = auth_type
        summary.latest_grant_docket_number = docket or None
    return summary


def derive_operating_status(
    profile: CarrierProfile,
    oos: OutOfServiceSummary,
    authority: AuthoritySummary,
) -> OperatingStatus:
    """One broker-facing status that never says "Active" over an OOS order."""
    usdot_label = profile.usdot_status_label
    common = {
        "usdot_status_label": usdot_label,
        "out_of_service_checked": oos.status == "ok",
        "authority_checked": authority.status == "ok",
    }
    if oos.status == "ok" and oos.in_effect:
        return OperatingStatus(
            code="OUT_OF_SERVICE",
            label="Out of Service",
            tone="critical",
            detail=(
                f"Federal out-of-service order issued {oos.latest_active_date or 'on an unlisted date'}"
                f" ({oos.latest_active_reason or 'reason not listed'}), not rescinded. "
                f"USDOT status reads {usdot_label}, which does not mean the carrier may operate."
            ),
            **common,
        )
    if profile.status_code != "A":
        return OperatingStatus(
            code="USDOT_INACTIVE",
            label=f"USDOT {usdot_label}",
            tone="critical",
            detail=f"FMCSA census USDOT status is {usdot_label} ({profile.status_code or 'missing'}).",
            **common,
        )
    if authority.status == "ok" and authority.overall == "INACTIVE":
        return OperatingStatus(
            code="AUTHORITY_INACTIVE",
            label="Authority Inactive",
            tone="critical",
            detail="USDOT is active, but every operating authority on file is inactive or withdrawn.",
            **common,
        )
    if authority.status == "ok" and authority.overall == "PENDING":
        return OperatingStatus(
            code="AUTHORITY_PENDING",
            label="Authority Pending",
            tone="high",
            detail="USDOT is active; operating authority is pending and not yet granted.",
            **common,
        )
    if oos.status != "ok":
        return OperatingStatus(
            code="ACTIVE_UNVERIFIED",
            label="USDOT Active · OOS not checked",
            tone="moderate",
            detail=(
                "USDOT is active, but FMCSA out-of-service orders (p2mt-9ige) could not be "
                "checked for this record. Verify before tendering."
            ),
            **common,
        )
    if authority.status == "ok" and authority.overall == "ACTIVE":
        detail = "USDOT active, no out-of-service order, operating authority active."
    elif authority.status == "ok":
        detail = (
            "USDOT active and no out-of-service order. No operating-authority row in "
            "inys-ebih, which lists only part of carriers: verify authority in FMCSA L&I."
        )
    else:
        detail = (
            "USDOT active and no out-of-service order. Operating authority could not be "
            "checked: verify it in FMCSA L&I."
        )
    return OperatingStatus(code="ACTIVE", label="Active", tone="low", detail=detail, **common)


SUPPLEMENTAL_NAMES: tuple[str, ...] = (
    "insurance",
    "revocations",
    "crashes",
    "out_of_service",
    "authority",
    "authority_history",
)
SUPPLEMENTAL_DEFAULTS: dict[str, type] = {
    "insurance": InsuranceSummary,
    "revocations": RevocationSummary,
    "crashes": CrashSummary,
    "out_of_service": OutOfServiceSummary,
    "authority": AuthoritySummary,
    "authority_history": AuthorityHistorySummary,
}
# OOS orders, operating authority and its grant history are fetched for a whole batch in
# three IN-list queries; the rest are per-USDOT queries.
BULK_STATUS_NAMES: tuple[str, ...] = ("out_of_service", "authority", "authority_history")


def merge_supplemental(
    previous: SupplementalData | None,
    fresh: SupplementalData,
) -> SupplementalData:
    """Prefer fresh 'ok' data; keep a previous 'ok' dataset when the refresh failed."""
    if previous is None:
        return fresh
    merged = fresh.model_copy(deep=True)
    for name in SUPPLEMENTAL_NAMES:
        new_part = getattr(fresh, name)
        old_part = getattr(previous, name)
        if new_part.status != "ok" and old_part.status == "ok":
            setattr(merged, name, old_part.model_copy(deep=True))
    return merged


def load_supplemental(raw: dict[str, Any] | None) -> SupplementalData | None:
    if not raw:
        return None
    try:
        return SupplementalData.model_validate(raw)
    except ValidationError:
        # Corrupt / incompatible cache entry: treat as never fetched and re-hydrate.
        return None


def _with_grant_dates(
    profile: CarrierProfile, history: AuthorityHistorySummary, today: date
) -> CarrierProfile:
    granted = parse_fmcsa_date(history.latest_grant_date) if history.status == "ok" else None
    return profile.model_copy(
        update={
            "authority_grant_date": granted.isoformat() if granted else None,
            "authority_grant_age_days": max(0, (today - granted).days) if granted else None,
            "authority_history_status": (
                history.status if granted or history.status != "ok" else "no_grant_on_file"
            ),
        }
    )


def build_carrier_response(
    raw: dict[str, Any],
    *,
    cached: bool,
    stale: bool = False,
    fetched_at: float | None = None,
    supplemental: SupplementalData | None = None,
    as_of: date | None = None,
    history: CarrierHistory | None = None,
    linkage: CarrierLinkage | None = None,
) -> CarrierResponse:
    profile = normalize_carrier(raw)
    supp = supplemental or SupplementalData()
    profile = _with_grant_dates(profile, supp.authority_history, as_of or date.today())
    crashes = supp.crashes
    if crashes.status == "ok":
        crashes = crashes.model_copy(
            update={
                "crashes_per_100_power_units": round(
                    crashes.total_crashes * 100.0 / max(1, profile.power_units), 2
                )
            }
        )
    risk = evaluate_carrier_risk(
        raw,
        insurance=supp.insurance,
        revocations=supp.revocations,
        crashes=crashes,
        out_of_service=supp.out_of_service,
        authority=supp.authority,
        authority_history=supp.authority_history,
        history=history,
        linkage=linkage,
        as_of=as_of,
    )
    statuses = {name: getattr(supp, name).status for name in SUPPLEMENTAL_NAMES}
    # A row from the SMS census fallback is a partial census record: the full census
    # check counts as missing, so the verdict is never LOW (T-067).
    fallback = is_fallback_row(raw)
    risk = apply_screening_completeness(
        risk, {"census": "unavailable", **statuses} if fallback else statuses
    )
    operating = derive_operating_status(profile, supp.out_of_service, supp.authority)
    if operating.code == "OUT_OF_SERVICE":
        profile = profile.model_copy(update={"status_label": "Out of Service (federal order)"})
    if fallback:
        operating = operating.model_copy(
            update={
                "detail": (
                    f"{operating.detail} USDOT status, fleet and contact details come from "
                    "FMCSA's monthly census of active carriers (kjg3-diqy) because the full "
                    "census (az4n-8mr2) did not answer; docket, safety rating and cargo are "
                    "not in it."
                )
            }
        )
    fetched_iso = (
        datetime.fromtimestamp(fetched_at, tz=timezone.utc).isoformat()
        if fetched_at is not None
        else None
    )
    supp_iso = (
        datetime.fromtimestamp(supp.fetched_at, tz=timezone.utc).isoformat()
        if supp.fetched_at is not None
        else None
    )
    return CarrierResponse(
        carrier=profile,
        risk=risk,
        cached=cached,
        stale=stale,
        fetched_at=fetched_iso,
        **({"source": FALLBACK_SOURCE_LABEL} if fallback else {}),
        insurance=supp.insurance,
        revocations=supp.revocations,
        crashes=crashes,
        out_of_service=supp.out_of_service,
        authority=supp.authority,
        authority_history=supp.authority_history,
        operating_status=operating,
        datasets=DatasetFetchStatus(
            census="unavailable" if fallback else "ok",
            insurance=supp.insurance.status,
            revocations=supp.revocations.status,
            crashes=supp.crashes.status,
            out_of_service=supp.out_of_service.status,
            authority=supp.authority.status,
            authority_history=supp.authority_history.status,
        ),
        supplemental_fetched_at=supp_iso,
        screening_status="complete" if risk.complete else "incomplete",
        checks_status={
            "census": "not_checked" if fallback else "checked",
            **{
                name: ("checked" if status == "ok" else "not_checked")
                for name, status in statuses.items()
            },
        },
        missing_checks=list(risk.missing_checks),
        history=history or CarrierHistory(),
        linkage=linkage or CarrierLinkage(),
    )


def build_unchecked_census_response(
    dot_number: str, supplemental: SupplementalData | None
) -> CarrierResponse:
    """Batch row for a USDOT whose census record did not answer in time.

    Not a "not found" row: the record was never checked. A standing out-of-service or
    suspension order is still reported, the verdict is never LOW, and nothing is cached.
    """
    supp = supplemental or SupplementalData()
    profile = CarrierProfile(
        dot_number=dot_number,
        legal_name=f"USDOT {dot_number}",
        status_label="Not checked",
        usdot_status_label="Not checked",
    )
    profile = _with_grant_dates(profile, supp.authority_history, date.today())
    statuses = {name: getattr(supp, name).status for name in SUPPLEMENTAL_NAMES}
    risk = apply_screening_completeness(
        evaluate_without_census(
            insurance=supp.insurance,
            revocations=supp.revocations,
            out_of_service=supp.out_of_service,
        ),
        {"census": "unavailable", **statuses},
    )
    if supp.out_of_service.status == "ok" and supp.out_of_service.in_effect:
        operating = derive_operating_status(profile, supp.out_of_service, supp.authority)
        profile = profile.model_copy(update={"status_label": "Out of Service (federal order)"})
    else:
        operating = OperatingStatus(
            code="NOT_CHECKED",
            label="Not checked",
            tone="moderate",
            detail="The FMCSA census record did not answer in time. Re-run this carrier.",
            usdot_status_label="Not checked",
            out_of_service_checked=supp.out_of_service.status == "ok",
            authority_checked=supp.authority.status == "ok",
        )
    return CarrierResponse(
        carrier=profile,
        risk=risk,
        insurance=supp.insurance,
        revocations=supp.revocations,
        crashes=supp.crashes,
        out_of_service=supp.out_of_service,
        authority=supp.authority,
        authority_history=supp.authority_history,
        operating_status=operating,
        datasets=DatasetFetchStatus(census="unavailable", **statuses),
        screening_status="incomplete",
        checks_status={
            name: ("checked" if status == "ok" else "not_checked")
            for name, status in {"census": "unavailable", **statuses}.items()
        },
        missing_checks=list(risk.missing_checks),
    )


def entity_flags(supp: SupplementalData | None) -> tuple[bool | None, bool | None]:
    """(oos_in_effect, revoked) for the linkage index; None when that check did not answer.

    ``revoked`` means "every operating authority on file is inactive or withdrawn right now".
    A past suspension or revocation order alone never sets it: authority is often reinstated.
    """
    if supp is None:
        return None, None
    oos = supp.out_of_service.in_effect if supp.out_of_service.status == "ok" else None
    revoked: bool | None = None
    if supp.authority.status == "ok" and supp.authority.overall in {"ACTIVE", "INACTIVE"}:
        revoked = supp.authority.overall == "INACTIVE"
    return oos, revoked


def stored_risk_level(resp: CarrierResponse) -> str:
    """Tier persisted in the cache index (pSEO / stats): the score's own tier."""
    return resp.risk.score_level or resp.risk.level


# raw census row, cached, stale, fetched_at, previous enrichment
_BatchEntry = tuple[dict[str, Any], bool, bool, float | None, SupplementalData | None]


@dataclass(frozen=True)
class _BatchRows:
    """What one 20-carrier chunk fetched, before any row is indexed or scored."""

    entries: dict[str, _BatchEntry]
    enriched: dict[str, tuple[SupplementalData, bool]]
    unchecked: set[str]


class FMCSAClient:
    """Async FMCSA Socrata Open Data API client with SQLite cache and retry resilience."""

    def __init__(
        self,
        settings: Settings,
        db: Database,
        http_client: httpx.AsyncClient | None = None,
    ) -> None:
        self.settings = settings
        self.db = db
        self._external_client = http_client is not None
        self._client = http_client or self._create_client()
        self._ttl_seconds = max(60.0, settings.cache_ttl_hours * 3600.0)
        self._search_ttl_seconds = max(60.0, settings.search_cache_ttl_hours * 3600.0)
        self.history: HistoryStore | None = HistoryStore(db) if settings.history_enabled else None
        self.linkage: LinkageIndex | None = (
            LinkageIndex(db, hub_fanout=settings.linkage_hub_fanout)
            if settings.linkage_enabled
            else None
        )
        # T-067: 429 pauses for the census and its fallback, and a short in-memory memo of
        # fallback answers (they are never written to the cache).
        self._census_pause = SocrataCooldown(
            settings.census_429_pause_seconds,
            settings.census_429_max_pause_seconds,
            probe_seconds=settings.fmcsa_timeout_seconds,
        )
        self._fallback_pause = SocrataCooldown(
            settings.census_429_pause_seconds,
            settings.census_429_max_pause_seconds,
            probe_seconds=settings.supplemental_timeout_seconds,
        )
        # USDOT -> (expires at, monotonic; fetched at, epoch; census row; enrichment)
        self._fallback_memo: dict[
            str, tuple[float, float, dict[str, Any], SupplementalData]
        ] = {}
        # USDOT -> (expires at, monotonic; SMS census row), so that opening a search result
        # does not depend on the fallback answering a second time.
        self._sms_rows: dict[str, tuple[float, dict[str, Any]]] = {}

    def _create_client(self) -> httpx.AsyncClient:
        headers = {
            "Accept": "application/json",
            "User-Agent": "CarrierShield-VelaGrid/1.0 (+https://carriershield.velagridlabs.com)",
        }
        if self.settings.socrata_app_token:
            headers["X-App-Token"] = self.settings.socrata_app_token
        return httpx.AsyncClient(
            headers=headers,
            timeout=httpx.Timeout(
                self.settings.fmcsa_timeout_seconds,
                connect=min(5.0, self.settings.fmcsa_timeout_seconds),
            ),
            # httpx keeps only 20 idle connections by default; a Pro batch runs about 75
            # requests at once and would spend its budget on new TLS handshakes.
            limits=httpx.Limits(max_connections=100, max_keepalive_connections=100),
            follow_redirects=False,
        )

    async def aclose(self) -> None:
        if not self._external_client:
            await self._client.aclose()

    def _batch_deadline(self, seconds: float | None = None) -> Deadline:
        """Upstream budget for one batch request, less a sliver to score and store the rows."""
        if seconds is None:
            seconds = self.settings.batch_supplemental_deadline_seconds
        seconds = max(0.1, seconds)
        return Deadline.after(seconds - min(0.5, seconds * 0.05))

    async def _request_socrata(
        self, params: dict[str, str], *, deadline: Deadline | None = None
    ) -> list[dict[str, Any]]:
        """Execute a GET request to FMCSA Socrata with retries and backoff.

        With a ``deadline`` every attempt is clamped to the time left, and no backoff or
        retry starts that could not finish before it.
        """
        max_attempts = max(1, self.settings.fmcsa_max_retries)
        last_error: Exception | None = None
        paused = self._census_pause.acquire()
        if paused > 0:
            # Recently answered 429: do not add to the throttling until the pause ends.
            raise FMCSACensusUnavailableError(
                census_unavailable_message(None, paused, fallback="none"), retry_after=paused
            )

        for attempt in range(1, max_attempts + 1):
            if deadline is not None and not deadline.fits():
                raise FMCSAUpstreamError(
                    "FMCSA public data service did not answer in time. Please retry shortly."
                ) from last_error
            try:
                response = await self._get_census(params, deadline)
                if response.status_code == 200:
                    payload = response.json()
                    if not isinstance(payload, list):
                        raise FMCSAUpstreamError("Unexpected response format from FMCSA API.")
                    self._census_pause.succeeded()
                    return payload

                if response.status_code == 429:
                    # Honour Retry-After: wait it out here only when it is short, otherwise
                    # pause the census for this process and let the caller fall back.
                    retry_after = parse_retry_after(response.headers.get("Retry-After"))
                    pause = self._census_pause.throttled(retry_after)
                    retry = (
                        retry_after is not None
                        and retry_after <= MAX_INLINE_RETRY_AFTER_SECONDS
                        and attempt < max_attempts
                        and (deadline is None or deadline.fits(retry_after))
                    )
                    logger.warning(
                        "FMCSA census returned HTTP 429 (attempt %s/%s, Retry-After %s); %s",
                        attempt,
                        max_attempts,
                        "none" if retry_after is None else f"{retry_after:.0f}s",
                        f"retrying in {retry_after:.1f}s" if retry else f"pausing it for {pause:.0f}s",
                    )
                    if retry:
                        await asyncio.sleep(retry_after or 0.0)
                        continue
                    raise FMCSACensusUnavailableError(
                        census_unavailable_message(None, pause, fallback="none"),
                        retry_after=pause,
                    )

                if response.status_code in {500, 502, 503, 504}:
                    retry_after_hdr = response.headers.get("Retry-After")
                    delay = min(5.0, 0.8 * (2 ** (attempt - 1)))
                    if retry_after_hdr and retry_after_hdr.isdigit():
                        delay = min(5.0, max(delay, float(retry_after_hdr)))
                    retry = attempt < max_attempts and (deadline is None or deadline.fits(delay))
                    logger.warning(
                        "FMCSA API returned HTTP %s (attempt %s/%s); %s",
                        response.status_code,
                        attempt,
                        max_attempts,
                        f"retrying in {delay:.1f}s" if retry else "giving up",
                    )
                    last_error = FMCSACensusUnavailableError(
                        census_unavailable_message(None, None, fallback="none", throttled=False),
                        throttled=False,
                    )
                    if retry:
                        await asyncio.sleep(delay)
                        continue
                    raise last_error

                logger.error("FMCSA API rejected request with HTTP %s", response.status_code)
                raise FMCSAUpstreamError(
                    f"FMCSA data service returned HTTP {response.status_code}."
                )

            except (httpx.HTTPError, TimeoutError) as exc:
                last_error = exc
                delay = min(5.0, 0.8 * (2 ** (attempt - 1)))
                logger.warning(
                    "FMCSA network/timeout error on attempt %s/%s: %s",
                    attempt,
                    max_attempts,
                    type(exc).__name__,
                )
                if attempt < max_attempts and (deadline is None or deadline.fits(delay)):
                    await asyncio.sleep(delay)
                    continue
                raise FMCSAUpstreamError(
                    "FMCSA public data service timed out. Please retry shortly."
                ) from exc
            except ValueError as exc:
                raise FMCSAUpstreamError("Invalid JSON received from FMCSA API.") from exc

        raise FMCSAUpstreamError("Unable to reach FMCSA public data service.") from last_error

    async def _get_census(
        self, params: dict[str, str], deadline: Deadline | None
    ) -> httpx.Response:
        url = self.settings.socrata_base_url
        if deadline is None:
            return await self._client.get(url, params=params)
        # httpx timeouts are per connect / read, so a trickling response could outlive them:
        # wait_for bounds the attempt as a whole.
        left = deadline.remaining()
        limit = min(left, self.settings.fmcsa_timeout_seconds)
        timeout = httpx.Timeout(limit, connect=min(5.0, limit))
        return await asyncio.wait_for(self._client.get(url, params=params, timeout=timeout), left)

    async def _fallback_census_rows(
        self, dots: list[str], *, deadline: Deadline | None = None, attempts: int | None = None
    ) -> dict[str, dict[str, Any]] | None:
        """Census rows from FMCSA's SMS census (kjg3-diqy), mapped to az4n-8mr2 names.

        Honours its own 429 pause. None when the fallback is disabled, paused or did not
        answer; a USDOT missing from the result is not in the monthly census of active
        carriers.
        """
        # validate_dot_number: ASCII digits only, so the quoted IN list carries no SoQL.
        safe = list(dict.fromkeys(validate_dot_number(d) for d in dots))
        out = {dot: row for dot in safe if (row := self.backup_row(dot)) is not None}
        missing = [dot for dot in safe if dot not in out]
        if not missing:
            return out
        rows = await self._fallback_rows(
            {"dot_number": missing[0], "$limit": "5"}
            if len(missing) == 1
            else {
                "$where": "dot_number in (" + ",".join(f"'{d}'" for d in missing) + ")",
                "$limit": str(len(missing) * 2),
            },
            deadline=deadline,
            attempts=attempts,
        )
        if rows is None:
            return out or None
        for row in rows:
            dot = _normalize_dot_text(row.get("dot_number"))
            if dot in missing and dot not in out:
                out[dot] = row
        return out

    def backup_row(self, dot_number: str) -> dict[str, Any] | None:
        """The SMS census row read for this USDOT in the last few minutes, if any."""
        known = self._sms_rows.get(dot_number)
        return known[1] if known is not None and known[0] > time.monotonic() else None

    async def _fallback_rows(
        self,
        params: dict[str, str],
        *,
        deadline: Deadline | None = None,
        attempts: int | None = None,
    ) -> list[dict[str, Any]] | None:
        """SMS census rows for one query, mapped to az4n-8mr2 names; None when it did not answer."""
        url = self.settings.census_fallback_url
        if not url or self._fallback_pause.acquire() > 0:
            return None
        payload = await self._fallback_get(url, params, deadline=deadline, attempts=attempts)
        if payload is None:
            return None
        today = date.today()
        rows = [sms_row_to_census(row, today=today) for row in payload if isinstance(row, dict)]
        now = time.monotonic()
        if len(self._sms_rows) + len(rows) > FALLBACK_MEMO_MAX:
            self._sms_rows = {k: v for k, v in self._sms_rows.items() if v[0] > now}
            while self._sms_rows and len(self._sms_rows) + len(rows) > FALLBACK_MEMO_MAX:
                del self._sms_rows[next(iter(self._sms_rows))]
        for row in rows:
            dot = _normalize_dot_text(row.get("dot_number"))
            if dot:
                self._sms_rows[dot] = (now + FALLBACK_MEMO_SECONDS, row)
        return rows

    async def _fallback_get(
        self,
        url: str,
        params: dict[str, str],
        *,
        deadline: Deadline | None = None,
        attempts: int | None = None,
    ) -> list[Any] | None:
        """GET a backup dataset, retrying HTTP 5xx and timeouts inside one budget.

        The portal answers HTTP 503 in bursts (over half of all requests on 2026-12-26), and
        a repeat a moment later usually succeeds. A 429 is not retried: it pauses the SMS census.
        """
        settings = self.settings
        budget = Deadline.after(
            settings.census_fallback_deadline_seconds
            if deadline is None
            else min(settings.census_fallback_deadline_seconds, deadline.remaining())
        )
        dataset = url.rsplit("/", 1)[-1].removesuffix(".json")
        problem = "no time left"
        attempts = max(1, attempts or settings.census_fallback_max_attempts)
        for attempt in range(1, attempts + 1):
            if not budget.fits():
                break
            left = budget.remaining()
            limit = min(left, max(0.5, settings.fmcsa_timeout_seconds))
            try:
                response = await asyncio.wait_for(
                    self._client.get(
                        url, params=params, timeout=httpx.Timeout(limit, connect=min(2.5, limit))
                    ),
                    left,
                )
                if response.status_code == 200:
                    payload = response.json()
                    if not isinstance(payload, list):
                        problem = "unexpected payload"
                        break
                    if url == settings.census_fallback_url:
                        self._fallback_pause.succeeded()
                    return payload
                problem = f"HTTP {response.status_code}"
                if response.status_code == 429:
                    if url == settings.census_fallback_url:
                        pause = self._fallback_pause.throttled(
                            parse_retry_after(response.headers.get("Retry-After"))
                        )
                        problem = f"HTTP 429, pausing it for {pause:.0f}s"
                    break
                if response.status_code < 500:
                    break
            except (httpx.HTTPError, TimeoutError) as exc:
                problem = type(exc).__name__
            except ValueError:
                problem = "invalid JSON"
                break
            delay = min(2.0, settings.census_fallback_retry_seconds * 2 ** (attempt - 1))
            if attempt == attempts or not budget.fits(delay):
                break
            await asyncio.sleep(delay)
        logger.warning("Backup dataset %s did not answer: %s", dataset, problem)
        return None

    async def _fallback_lookup(
        self,
        dot_number: str,
        supp_task: asyncio.Task[SupplementalData],
        error: FMCSAUpstreamError,
    ) -> CarrierResponse:
        """Single lookup when the census did not answer and nothing is cached.

        Serves the SMS census row (never cached, never observed) or raises
        FMCSACensusUnavailableError with a message saying what could not be checked.
        """
        memo = self._fallback_memo.get(dot_number)
        if memo is not None and memo[0] > time.monotonic():
            await self._discard(supp_task)
            _, fetched_at, raw, supp = memo
            return build_carrier_response(
                raw, cached=True, fetched_at=fetched_at, supplemental=supp
            )
        try:
            rows = await self._fallback_census_rows([dot_number])
        except BaseException:
            await self._discard(supp_task)
            raise
        if not rows or dot_number not in rows:
            await self._discard(supp_task)
            retry_after = error.retry_after
            raise FMCSACensusUnavailableError(
                census_unavailable_message(
                    dot_number,
                    retry_after,
                    fallback=(
                        "none"
                        if not self.settings.census_fallback_url
                        else "failed" if rows is None else "absent"
                    ),
                    throttled=error.throttled,
                ),
                retry_after=retry_after,
                throttled=error.throttled,
            )
        logger.info("Serving USDOT %s from the SMS census fallback", dot_number)
        raw = rows[dot_number]
        supp = await supp_task
        fetched_at = time.time()
        self._remember_fallback(dot_number, fetched_at, raw, supp)
        return build_carrier_response(raw, cached=False, fetched_at=fetched_at, supplemental=supp)

    def _remember_fallback(
        self, dot_number: str, fetched_at: float, raw: dict[str, Any], supp: SupplementalData
    ) -> None:
        now = time.monotonic()
        if len(self._fallback_memo) >= FALLBACK_MEMO_MAX:
            for key in [k for k, v in self._fallback_memo.items() if v[0] <= now]:
                del self._fallback_memo[key]
            while len(self._fallback_memo) >= FALLBACK_MEMO_MAX:
                del self._fallback_memo[next(iter(self._fallback_memo))]
        self._fallback_memo[dot_number] = (now + FALLBACK_MEMO_SECONDS, fetched_at, raw, supp)

    def _observe(
        self,
        raw: dict[str, Any],
        supplemental: SupplementalData | None,
        observed_at: float,
        *,
        source: str,
    ) -> tuple[CarrierHistory | None, CarrierLinkage | None]:
        """Record one observation (append-only history) and refresh the linkage index.

        Both stores are best effort: a SQLite error is logged and the lookup is served
        without history / linkage rather than failing.
        """
        history: CarrierHistory | None = None
        linkage: CarrierLinkage | None = None
        if is_fallback_row(raw):
            # A partial SMS census row is never recorded or indexed (T-067).
            return history, linkage
        profile = normalize_carrier(raw)
        dot = profile.dot_number
        if dot == "0" or (self.history is None and self.linkage is None):
            return history, linkage
        try:
            # A cached replay (nothing newer than the last observation) was recorded and
            # indexed when first observed, so it costs one read-only connection.
            with self.db.session() as conn:
                replay = self.history is not None and self.history.is_replay(conn, dot, observed_at)
                if replay:
                    history = self.history.summary(dot, conn)  # type: ignore[union-attr]
                    if self.linkage is not None:
                        linkage = self.linkage.find_links(raw, conn)
            if replay:
                return history, linkage
            if self.history is not None:
                self.history.observe(
                    dot, observable_state(profile, raw, supplemental), observed_at, source=source
                )
            if self.linkage is not None:
                oos, revoked = entity_flags(supplemental)
                self.linkage.index_record(raw, oos_in_effect=oos, revoked=revoked, source=source)
            with self.db.session() as conn:
                if self.history is not None:
                    history = self.history.summary(dot, conn)
                if self.linkage is not None:
                    linkage = self.linkage.find_links(raw, conn)
        except sqlite3.Error as exc:
            logger.warning(
                "History / linkage store unavailable for USDOT %s: %s", dot, type(exc).__name__
            )
            return None, None
        return history, linkage

    def _respond(
        self,
        raw: dict[str, Any],
        *,
        cached: bool,
        stale: bool,
        fetched_at: float | None,
        supplemental: SupplementalData | None,
        source: str,
    ) -> CarrierResponse:
        """Carrier response with observed history and shared-contact linkage attached.

        The observation is stamped with the newest FMCSA fetch it contains, so serving
        the same cached data again records nothing new.
        """
        observed_at = max(
            fetched_at if fetched_at is not None else time.time(),
            (supplemental.fetched_at if supplemental and supplemental.fetched_at else 0.0),
        )
        history, linkage = self._observe(raw, supplemental, observed_at, source=source)
        return build_carrier_response(
            raw,
            cached=cached,
            stale=stale,
            fetched_at=fetched_at,
            supplemental=supplemental,
            history=history,
            linkage=linkage,
        )

    def _store_record(
        self,
        raw: dict[str, Any],
        *,
        supplemental: SupplementalData | None = None,
        source: str = "lookup",
    ) -> tuple[CarrierResponse, float]:
        """Cache a census row. Without ``supplemental`` any cached enrichment is kept.

        The stored risk tier is computed with that cached enrichment too, so search
        warming never rewrites an out-of-service carrier's stored tier to a census-only one.
        A row stored with fresh enrichment (a lookup or batch row) is also observed for
        the snapshot history and linkage index; search warming is not.
        """
        now = time.time()
        history = linkage = None
        if supplemental is not None:
            history, linkage = self._observe(raw, supplemental, now, source=source)
        risk_supp = supplemental
        if risk_supp is None:
            dot = _normalize_dot_text(raw.get("dot_number"))
            if dot:
                risk_supp = load_supplemental(self.db.get_supplemental_bulk([dot]).get(dot))
        stored = build_carrier_response(
            raw,
            cached=False,
            stale=False,
            fetched_at=now,
            supplemental=risk_supp,
            history=history,
            linkage=linkage,
        )
        resp = (
            stored
            if risk_supp is supplemental
            else build_carrier_response(
                raw, cached=False, stale=False, fetched_at=now, supplemental=supplemental
            )
        )
        fetched_at = self.db.upsert_carrier_cache(
            dot_number=resp.carrier.dot_number,
            raw_record=raw,
            legal_name=resp.carrier.legal_name,
            dba_name=resp.carrier.dba_name or "",
            phy_state=resp.carrier.phy_state or "",
            status_code=resp.carrier.status_code,
            risk_score=stored.risk.score,
            risk_level=stored_risk_level(stored),
            fetched_at=now,
            supplemental=supplemental.model_dump(mode="json") if supplemental else None,
            supplemental_fetched_at=supplemental.fetched_at if supplemental else None,
        )
        return resp, fetched_at

    # ------------------------------------------------------------------
    # Supplemental datasets (best effort, parallel, never fatal)
    # ------------------------------------------------------------------

    async def _get_supplemental_rows(
        self, url: str, params: dict[str, str], *, attempts: int = SUPPLEMENTAL_503_ATTEMPTS
    ) -> list[dict[str, Any]]:
        """Bounded fetch, retried on HTTP 503 only; other non-200s or a bad payload => unavailable."""
        # Batch calls are also bounded by the batch deadline, through their caller's wait_for.
        timeout = max(0.5, self.settings.supplemental_timeout_seconds)
        request_timeout = httpx.Timeout(timeout, connect=min(2.5, timeout))
        try:
            response = await self._client.get(url, params=params, timeout=request_timeout)
        except (httpx.ConnectError, httpx.ConnectTimeout):
            # One immediate retry for connection setup blips only; the caller's
            # asyncio.wait_for budget still bounds the total time spent.
            response = await self._client.get(url, params=params, timeout=request_timeout)
        for attempt in range(1, attempts):
            if response.status_code != 503:
                break
            # The portal's 503s come in short bursts; the caller's budget bounds the retries.
            await asyncio.sleep(self.settings.census_fallback_retry_seconds * attempt)
            response = await self._client.get(url, params=params, timeout=request_timeout)
        if response.status_code != 200:
            raise SupplementalUnavailableError(f"HTTP {response.status_code}")
        try:
            payload = response.json()
        except ValueError as exc:
            raise SupplementalUnavailableError("invalid JSON") from exc
        if not isinstance(payload, list):
            raise SupplementalUnavailableError("unexpected payload shape")
        return [row for row in payload if isinstance(row, dict)]

    async def _fetch_insurance(self, dot_number: str) -> InsuranceSummary:
        # Plain equality filter: Socrata binds the value, no SoQL string is built.
        rows = await self._get_supplemental_rows(
            self.settings.socrata_insurance_url,
            {
                "usdot_number": dot_number,
                "$order": "trans_date DESC",
                "$limit": str(INSURANCE_ROW_LIMIT),
            },
        )
        return parse_insurance_rows(
            rows, dot_number, truncated=len(rows) >= INSURANCE_ROW_LIMIT
        )

    async def _fetch_revocations(self, dot_number: str) -> RevocationSummary:
        rows = await self._get_supplemental_rows(
            self.settings.socrata_revocations_url,
            {
                "usdot_number": dot_number,
                "$order": "order1_serve_date DESC",
                "$limit": str(REVOCATION_ROW_LIMIT),
            },
        )
        return parse_revocation_rows(
            rows, dot_number, truncated=len(rows) >= REVOCATION_ROW_LIMIT
        )

    async def _fetch_crashes(self, dot_number: str, today: date) -> CrashSummary:
        window_start = _minus_months(today, CRASH_WINDOW_MONTHS)
        # report_date is YYYYMMDD text, so a lexical >= on a server-built digit string is exact.
        window_clause = f"report_date >= '{window_start.strftime('%Y%m%d')}'"
        groups, recent = await asyncio.gather(
            self._get_supplemental_rows(
                self.settings.socrata_crashes_url,
                {
                    "dot_number": dot_number,
                    "$where": window_clause,
                    "$select": f"{CRASH_GROUP_FIELDS},count(*) AS crash_count",
                    "$group": CRASH_GROUP_FIELDS,
                    "$limit": str(CRASH_GROUP_LIMIT),
                },
            ),
            self._get_supplemental_rows(
                self.settings.socrata_crashes_url,
                {
                    "dot_number": dot_number,
                    "$where": window_clause,
                    "$select": CRASH_SELECT,
                    "$order": "report_date DESC, crash_id DESC",
                    "$limit": str(CRASH_RECENT_LIMIT),
                },
            ),
        )
        return parse_crash_rows(
            groups, recent, dot_number, window_start=window_start, window_end=today
        )

    async def _fetch_out_of_service(self, dot_number: str) -> OutOfServiceSummary:
        # p2mt-9ige stores dot_number as unpadded text; bound equality parameter.
        rows = await self._get_supplemental_rows(
            self.settings.socrata_oos_url,
            {
                "dot_number": dot_number,
                "$order": "oos_date DESC",
                "$limit": str(OOS_ROW_LIMIT),
            },
        )
        return parse_oos_rows(rows, dot_number, truncated=len(rows) >= OOS_ROW_LIMIT)

    async def _fetch_authority(self, dot_number: str) -> AuthoritySummary:
        rows = await self._get_supplemental_rows(
            self.settings.socrata_authority_url,
            {"usdot_number": dot_number, "$limit": str(AUTHORITY_ROW_LIMIT)},
        )
        return parse_authority_rows(rows, dot_number)

    async def _fetch_authority_history(self, dot_number: str) -> AuthorityHistorySummary:
        rows = await self._get_supplemental_rows(
            self.settings.socrata_authority_history_url,
            {
                "usdot_number": dot_number,
                "$select": AUTHORITY_HISTORY_SELECT,
                "$where": AUTHORITY_HISTORY_WHERE,
                "$order": "status_change_date DESC, docket_number, op_auth_type",
                "$limit": str(AUTHORITY_HISTORY_ROW_LIMIT),
            },
        )
        return parse_authority_history_rows(rows, dot_number)

    async def _fetch_bulk(
        self,
        url: str,
        dot_field: str,
        dots: list[str],
        extra: dict[str, str] | None = None,
        *,
        attempts: int = 1,
    ) -> dict[str, list[dict[str, Any]]]:
        """One IN-list query for up to BULK_MAX_DOTS validated USDOTs, grouped by USDOT."""
        if not dots:
            return {}
        # Every value went through validate_dot_number (ASCII digits only), so the
        # quoted literal list cannot carry SoQL syntax.
        safe = [validate_dot_number(d) for d in dots[:BULK_MAX_DOTS]]
        in_list = ",".join(f"'{d}'" for d in safe)
        params = {
            "$where": f"{dot_field} in ({in_list})",
            "$limit": str(BULK_ROW_LIMIT),
        }
        extra = dict(extra or {})
        if "$where" in extra:
            params["$where"] += f" AND {extra.pop('$where')}"
        params.update(extra)
        rows = await self._get_supplemental_rows(url, params, attempts=attempts)
        if len(rows) >= BULK_ROW_LIMIT:
            raise SupplementalUnavailableError("bulk result truncated")
        grouped: dict[str, list[dict[str, Any]]] = {d: [] for d in safe}
        for row in rows:
            key = _normalize_dot_text(row.get(dot_field))
            if key in grouped:
                grouped[key].append(row)
        return grouped

    def _supplemental_budget(self, deadline: Deadline | None) -> float:
        """Seconds one supplemental dataset may take, retry included."""
        budget = max(0.5, self.settings.supplemental_timeout_seconds) + 1.0
        return budget if deadline is None else min(budget, deadline.remaining())

    async def fetch_status_bulk(
        self, dots: list[str], *, deadline: Deadline | None = None
    ) -> dict[str, dict[str, Any]]:
        """OOS orders, operating authority and grant history for many USDOTs (batch and search).

        Three concurrent queries, each bounded like a supplemental request. Returns dataset
        name -> USDOT -> summary; a failed query leaves its map empty, so callers report
        those USDOTs as unavailable.
        """
        out: dict[str, dict[str, Any]] = {name: {} for name in BULK_STATUS_NAMES}
        if not dots or not self.settings.supplemental_enabled:
            return out
        queries = {
            "out_of_service": (
                self.settings.socrata_oos_url,
                "dot_number",
                {"$order": "dot_number, oos_date DESC"},
                parse_oos_rows,
            ),
            "authority": (
                self.settings.socrata_authority_url, "usdot_number", None, parse_authority_rows
            ),
            "authority_history": (
                self.settings.socrata_authority_history_url,
                "usdot_number",
                {"$select": AUTHORITY_HISTORY_SELECT, "$where": AUTHORITY_HISTORY_WHERE},
                parse_authority_history_rows,
            ),
        }
        budget = self._supplemental_budget(deadline)
        # A batch (it passes its deadline) re-checks a failed dataset per carrier instead.
        attempts = SUPPLEMENTAL_503_ATTEMPTS if deadline is None else 1
        results = await asyncio.gather(
            *(
                asyncio.wait_for(
                    self._fetch_bulk(url, field, dots, extra, attempts=attempts), budget
                )
                for url, field, extra, _ in queries.values()
            ),
            return_exceptions=True,
        )
        for (name, (_, _, _, parse)), result in zip(queries.items(), results):
            if isinstance(result, asyncio.CancelledError):
                raise result
            if isinstance(result, BaseException):
                logger.warning(
                    "Bulk FMCSA dataset '%s' unavailable for %s USDOTs: %s",
                    name,
                    len(dots),
                    type(result).__name__,
                )
                continue
            out[name] = {dot: parse(rows, dot) for dot, rows in result.items()}
        return out

    async def fetch_supplemental(
        self,
        raw_dot: str,
        *,
        as_of: date | None = None,
        datasets: tuple[str, ...] = SUPPLEMENTAL_NAMES,
        deadline: Deadline | None = None,
    ) -> SupplementalData:
        """Fetch supplemental datasets concurrently. Never raises for upstream errors.

        ``datasets`` limits the fetch to a subset; the others stay ``not_queried``.
        Each dataset is bounded by its own timeout and fails to ``unavailable`` alone.
        """
        dot_number = validate_dot_number(raw_dot)
        if not self.settings.supplemental_enabled:
            return SupplementalData()
        today = as_of or date.today()
        budget = self._supplemental_budget(deadline)
        fetchers = {
            "insurance": lambda: self._fetch_insurance(dot_number),
            "revocations": lambda: self._fetch_revocations(dot_number),
            "crashes": lambda: self._fetch_crashes(dot_number, today),
            "out_of_service": lambda: self._fetch_out_of_service(dot_number),
            "authority": lambda: self._fetch_authority(dot_number),
            "authority_history": lambda: self._fetch_authority_history(dot_number),
        }
        names = [name for name in SUPPLEMENTAL_NAMES if name in datasets]
        if deadline is not None and not deadline.fits():
            # Out of time: report the checks as not answered without starting a request.
            return SupplementalData(
                **{name: SUPPLEMENTAL_DEFAULTS[name](status="unavailable") for name in names},
                fetched_at=time.time(),
            )
        results = await asyncio.gather(
            *(asyncio.wait_for(fetchers[name](), budget) for name in names),
            return_exceptions=True,
        )
        parts: dict[str, Any] = {}
        for name, result in zip(names, results):
            if isinstance(result, BaseException):
                if isinstance(result, asyncio.CancelledError):
                    raise result
                # Log the exception type only: messages could echo upstream bodies.
                logger.warning(
                    "Supplemental FMCSA dataset '%s' unavailable for USDOT %s: %s",
                    name,
                    dot_number,
                    type(result).__name__,
                )
                parts[name] = SUPPLEMENTAL_DEFAULTS[name](status="unavailable")
            else:
                parts[name] = result
        return SupplementalData(**parts, fetched_at=time.time())

    def _supplemental_needs_refresh(self, supp: SupplementalData | None) -> bool:
        if not self.settings.supplemental_enabled:
            return False
        if supp is None or supp.fetched_at is None:
            return True
        age = time.time() - supp.fetched_at
        if age > self._ttl_seconds:
            return True
        statuses = tuple(getattr(supp, name).status for name in SUPPLEMENTAL_NAMES)
        if "not_queried" in statuses:
            return True
        return "unavailable" in statuses and age > max(
            0.0, self.settings.supplemental_retry_seconds
        )

    async def _hydrate_cached(self, entry: CachedCarrier) -> SupplementalData | None:
        """Return cached enrichment, (re)fetching it for legacy or partially failed rows."""
        supp = load_supplemental(entry.supplemental)
        if not self._supplemental_needs_refresh(supp):
            return supp
        fresh = merge_supplemental(supp, await self.fetch_supplemental(entry.dot_number))
        resp = build_carrier_response(
            entry.raw_record, cached=True, fetched_at=entry.fetched_at, supplemental=fresh
        )
        self.db.update_supplemental(
            entry.dot_number,
            supplemental=fresh.model_dump(mode="json"),
            supplemental_fetched_at=fresh.fetched_at or time.time(),
            risk_score=resp.risk.score,
            risk_level=stored_risk_level(resp),
        )
        return fresh

    @staticmethod
    async def _discard(task: asyncio.Task[Any]) -> None:
        task.cancel()
        with contextlib.suppress(asyncio.CancelledError, Exception):
            await task

    def _lookup_deadline(self) -> Deadline:
        """Census budget of one user lookup or search; the fallback has its own after it."""
        return Deadline.after(self.settings.census_lookup_deadline_seconds)

    async def get_carrier(self, raw_dot: str, *, saved_only: bool = False) -> CarrierResponse:
        """Fetch a single carrier by USDOT number using 12h SQLite cache.

        ``saved_only`` (crawlers): the saved record of any age, or FMCSASavedOnlyError.
        Nothing is requested upstream.
        """
        dot_number = validate_dot_number(raw_dot)

        if saved_only:
            saved = self.db.get_cached_carrier(
                dot_number, ttl_seconds=self._ttl_seconds, allow_stale=True
            )
            if saved is None:
                raise FMCSASavedOnlyError()
            return self._respond(
                saved.raw_record,
                cached=True,
                stale=saved.stale,
                fetched_at=saved.fetched_at,
                supplemental=load_supplemental(saved.supplemental),
                source="lookup",
            )

        cached = self.db.get_cached_carrier(dot_number, ttl_seconds=self._ttl_seconds)
        if cached is not None:
            supp = await self._hydrate_cached(cached)
            return self._respond(
                cached.raw_record,
                cached=True,
                stale=False,
                fetched_at=cached.fetched_at,
                supplemental=supp,
                source="lookup",
            )

        # Census + the supplemental datasets run concurrently.
        supp_task: asyncio.Task[SupplementalData] = asyncio.create_task(
            self.fetch_supplemental(dot_number)
        )
        try:
            rows = await self._request_socrata(
                {"dot_number": dot_number, "$limit": "1"}, deadline=self._lookup_deadline()
            )
        except FMCSAUpstreamError as exc:
            stale = self.db.get_cached_carrier(
                dot_number,
                ttl_seconds=self._ttl_seconds,
                allow_stale=True,
            )
            if stale is not None:
                logger.info("Serving stale cached record for USDOT %s during upstream error", dot_number)
                supp = merge_supplemental(load_supplemental(stale.supplemental), await supp_task)
                return self._respond(
                    stale.raw_record,
                    cached=True,
                    stale=True,
                    fetched_at=stale.fetched_at,
                    supplemental=supp,
                    source="lookup",
                )
            return await self._fallback_lookup(dot_number, supp_task, exc)
        except BaseException:
            await self._discard(supp_task)
            raise

        if not rows:
            await self._discard(supp_task)
            raise FMCSANotFoundError(f"USDOT {dot_number} was not found in FMCSA public records.")

        supplemental = await supp_task
        resp, _ = self._store_record(rows[0], supplemental=supplemental)
        return resp

    # ------------------------------------------------------------------
    # Docket (MC/MX/FF) resolution and messy identifiers
    # ------------------------------------------------------------------

    async def resolve_dockets(
        self, dockets: list[Identifier], *, deadline: Deadline | None = None
    ) -> tuple[dict[str, list[dict[str, Any]]], bool]:
        """Census rows for each docket label, best match first; one Socrata query for all misses.

        Answers are cached like searches; matched census rows warm the carrier cache, so the
        lookup that follows a docket resolution costs no second census query.
        Returns (label -> ranked rows, every answer came from cache).
        """
        out: dict[str, list[dict[str, Any]]] = {}
        missing: list[Identifier] = []
        for ident in dockets:
            if ident.label in out or any(m.label == ident.label for m in missing):
                continue
            cached = self.db.get_cached_search(
                f"#DOCKET|{ident.label}", ttl_seconds=self._search_ttl_seconds
            )
            if cached is not None:
                out[ident.label] = cached
            else:
                missing.append(ident)
        if not missing:
            return out, True
        rows = await self._request_socrata(
            build_docket_params(missing), deadline=deadline or self._lookup_deadline()
        )
        for ident in missing:
            ranked = rank_docket_rows(rows, ident)
            out[ident.label] = ranked
            self.db.upsert_search_cache(
                f"#DOCKET|{ident.label}", ranked, max_age_seconds=self._search_ttl_seconds
            )
            for row in ranked:
                self._store_record(row)
        return out, False

    async def _fallback_docket_dots(self, ident: Identifier) -> list[str]:
        """USDOT numbers holding a docket per FMCSA's authority file (inys-ebih), best first.

        Used when the census did not answer. The file covers only part of carriers, so an
        empty list means "could not be checked", never "not listed".
        """
        if not self.settings.census_fallback_url or not self.settings.supplemental_enabled:
            return []
        if ident.prefix not in DOCKET_PREFIXES or not DOCKET_DIGITS_RE.match(ident.number):
            return []
        values = {ident.number, ident.number.zfill(6), ident.number.zfill(7)}
        quoted = ",".join(f"'{ident.prefix}{v}'" for v in sorted(values))
        rows = await self._fallback_get(
            self.settings.socrata_authority_url,
            {"$where": f"docket_number in ({quoted})", "$limit": str(AUTHORITY_ROW_LIMIT)},
        )
        active: dict[str, bool] = {}
        for row in rows or []:
            dot = _normalize_dot_text(row.get("usdot_number")) if isinstance(row, dict) else ""
            if dot and dot != "0" and DOT_RE.match(dot):
                held = str(row.get("op_auth_status") or "").strip().upper() == "ACTIVE"
                active[dot] = active.get(dot, False) or held
        return sorted(active, key=lambda dot: (not active[dot], -int(dot)))

    async def _docket_rows(self, ident: Identifier) -> tuple[list[dict[str, Any]], bool]:
        """Census rows for one docket, from the backup datasets when the census is down."""
        try:
            matches, cached = await self.resolve_dockets([ident])
            return matches.get(ident.label) or [], cached
        except FMCSAUpstreamError:
            dots = await self._fallback_docket_dots(ident)
            rows = [row for dot in dots[:5] if (row := await self._backup_census_row(dot))]
            if not rows:
                raise
            return rows, False

    async def _backup_census_row(self, dot: str) -> dict[str, Any] | None:
        """Saved census row of any age, else the SMS census row, else None."""
        saved = self.db.get_cached_carrier(dot, ttl_seconds=self._ttl_seconds, allow_stale=True)
        if saved is not None:
            return mark_saved_row(saved.raw_record)
        return (await self._fallback_census_rows([dot]) or {}).get(dot)

    async def resolve_identifier(self, raw: str, *, saved_only: bool = False) -> str:
        """USDOT number for a messy USDOT or docket input. Bare digits are a USDOT number."""
        ident = parse_identifier(raw) if isinstance(raw, str) else None
        if ident is None:
            return validate_dot_number(raw)  # raises with the usual message
        if ident.kind == "dot":
            return validate_dot_number(ident.number)
        if saved_only:
            ranked = [row for row, _ in self._saved_identifier_rows(ident)]
        else:
            ranked, _ = await self._docket_rows(ident)
        if not ranked:
            raise FMCSANotFoundError(
                f"{ident.label} is not listed on any carrier in FMCSA public records."
            )
        return validate_dot_number(_normalize_dot_text(ranked[0].get("dot_number")))

    def _saved_identifier_rows(self, ident: Identifier) -> list[tuple[dict[str, Any], str]]:
        """Rows for an identifier from saved data only; FMCSASavedOnlyError when there are none."""
        if ident.kind == "docket":
            rows = self.db.get_cached_search(
                f"#DOCKET|{ident.label}", ttl_seconds=self._search_ttl_seconds
            )
        else:
            saved = self.db.get_cached_carrier(
                ident.number, ttl_seconds=self._ttl_seconds, allow_stale=True
            )
            rows = [saved.raw_record] if saved is not None else None
        if rows is None:
            raise FMCSASavedOnlyError()
        label = ident.label if ident.kind == "docket" else f"USDOT {ident.number}"
        return [(row, label) for row in rows]

    async def _census_row(self, dot: str) -> tuple[dict[str, Any] | None, bool]:
        cached = self.db.get_cached_carrier(dot, ttl_seconds=self._ttl_seconds)
        if cached is not None:
            return cached.raw_record, True
        try:
            rows = await self._request_socrata(
                {"dot_number": validate_dot_number(dot), "$limit": "1"},
                deadline=self._lookup_deadline(),
            )
        except FMCSAUpstreamError:
            backup = await self._backup_census_row(dot)
            if backup is None:
                raise
            return backup, False
        if not rows:
            return None, False
        self._store_record(rows[0])
        return rows[0], False

    async def _identifier_rows(
        self, ident: Identifier
    ) -> tuple[list[tuple[dict[str, Any], str]], bool]:
        """Census rows for a search-box identifier with the label each matched on.

        Bare digits are looked up both as a USDOT number and as an MC docket, so an MC
        number typed without its prefix still finds its carrier (USDOT match listed first).
        A failed USDOT lookup raises; a failed docket lookup only drops the docket matches.
        """
        if ident.kind == "docket":
            rows, cached = await self._docket_rows(ident)
            return [(row, ident.label) for row in rows], cached

        want_docket = not ident.explicit and len(ident.number) <= MAX_DOCKET_DIGITS
        docket = Identifier("docket", ident.number, prefix="MC", explicit=False)
        dot_task = asyncio.create_task(self._census_row(ident.number))
        docket_task = (
            asyncio.create_task(self._docket_rows(docket)) if want_docket else None
        )
        try:
            row, cached = await dot_task
        except BaseException:
            if docket_task is not None:
                await self._discard(docket_task)
            raise
        out: list[tuple[dict[str, Any], str]] = []
        if row is not None:
            out.append((row, f"USDOT {ident.number}"))
        if docket_task is not None:
            try:
                docket_rows, docket_cached = await docket_task
            except (FMCSAUpstreamError, FMCSAValidationError) as exc:
                logger.info("Docket fallback for %s unavailable: %s", ident.number, exc)
            else:
                cached = cached and docket_cached
                for match in docket_rows:
                    if _normalize_dot_text(match.get("dot_number")) != ident.number:
                        out.append((match, docket.label))
        return out, cached

    async def screen_batch(
        self,
        identifiers: list[Identifier],
        *,
        max_carriers: int = BATCH_CHUNK_SIZE,
        deadline_seconds: float | None = None,
    ) -> tuple[list[CarrierResponse], list[str], dict[str, str], list[str]]:
        """Batch-screen USDOT and docket identifiers (dockets resolved in one query first).

        The whole call shares one wall-clock budget (``batch_supplemental_deadline_seconds``
        unless a Pro batch passes its own ``deadline_seconds``).
        Returns (results, not found labels in input order, docket label -> USDOT, docket labels
        whose lookup did not answer).
        """
        if not identifiers or len(identifiers) > max_carriers:
            raise FMCSAValidationError(
                f"Batch screening requires between 1 and {max_carriers} carriers."
            )
        dockets = [i for i in identifiers if i.kind == "docket"]
        resolved: dict[str, str] = {}
        not_checked: list[str] = []
        deadline = self._batch_deadline(deadline_seconds)
        # Leave most of the budget for the screening itself.
        docket_deadline = deadline.share(DOCKET_BUDGET_SHARE)
        for start in range(0, len(dockets), BATCH_CHUNK_SIZE):
            part = dockets[start : start + BATCH_CHUNK_SIZE]
            try:
                matches, _ = await self.resolve_dockets(part, deadline=docket_deadline)
            except FMCSAUpstreamError as exc:
                logger.warning("Docket lookup did not answer for a batch: %s", exc)
                matches = {}
                for ident in part:
                    known = self.db.get_cached_search(
                        f"#DOCKET|{ident.label}", ttl_seconds=self._search_ttl_seconds
                    )
                    if known is not None:
                        matches[ident.label] = known
                    elif ident.label not in not_checked:
                        not_checked.append(ident.label)
            for ident in part:
                ranked = matches.get(ident.label) or []
                if ranked:
                    resolved[ident.label] = _normalize_dot_text(ranked[0].get("dot_number"))
        dots: list[str] = []
        for ident in identifiers:
            dot = ident.number if ident.kind == "dot" else resolved.get(ident.label)
            if dot and dot not in dots:
                dots.append(dot)
        results, missing = (
            await self.get_carriers_batch(dots, deadline=deadline, max_carriers=max_carriers)
            if dots
            else ([], [])
        )
        missing_set = set(missing)
        not_found: list[str] = []
        for ident in identifiers:
            dot = ident.number if ident.kind == "dot" else resolved.get(ident.label)
            if dot is None or dot in missing_set:
                label = ident.label
                if label not in not_found and label not in not_checked:
                    not_found.append(label)
        return results, not_found, resolved, not_checked

    async def get_carriers_batch(
        self,
        raw_dots: list[str],
        *,
        deadline: Deadline | None = None,
        max_carriers: int = BATCH_CHUNK_SIZE,
    ) -> tuple[list[CarrierResponse], list[str]]:
        """Screen carriers in order with the full supplemental suite.

        Upstream work runs in chunks of 20, at most ``pro_batch_chunk_concurrency`` at a
        time (a free batch is always one chunk). Every chunk is indexed before any row is
        linked, so shared-contact links never depend on a row's position or chunk.

        Census misses are batched into one Socrata query, which runs alongside the
        supplemental suite (insurance, revocations, crashes, OOS orders, operating authority
        and grant history; fresh cached enrichment is reused). Both share ``deadline``.
        Results are written back to the SQLite cache. A row whose checks did not all answer
        is returned with ``screening_status = "incomplete"`` and never with a LOW verdict;
        that includes a USDOT whose census record did not answer, which is not "not found".
        """
        deadline = deadline or self._batch_deadline()
        if not raw_dots or len(raw_dots) > max_carriers:
            raise FMCSAValidationError(
                f"Batch screening requires between 1 and {max_carriers} USDOT numbers."
            )

        ordered_dots: list[str] = []
        seen: set[str] = set()
        for raw in raw_dots:
            dot = validate_dot_number(raw)
            if dot not in seen:
                seen.add(dot)
                ordered_dots.append(dot)

        chunks = [
            ordered_dots[i : i + BATCH_CHUNK_SIZE]
            for i in range(0, len(ordered_dots), BATCH_CHUNK_SIZE)
        ]
        slots = asyncio.Semaphore(max(1, self.settings.pro_batch_chunk_concurrency))

        async def run_chunk(chunk: list[str]) -> _BatchRows:
            async with slots:
                # One slow chunk must not eat the budget of those still waiting.
                own = self._batch_deadline()
                return await self._fetch_batch_rows(
                    chunk, own if own.expires_at < deadline.expires_at else deadline
                )

        tasks = [asyncio.create_task(run_chunk(chunk)) for chunk in chunks]
        try:
            parts = await asyncio.gather(*tasks)
        except BaseException:
            for task in tasks:
                await self._discard(task)
            raise
        entries: dict[str, _BatchEntry] = {}
        enriched: dict[str, tuple[SupplementalData, bool]] = {}
        unchecked: set[str] = set()
        for part in parts:
            entries.update(part.entries)
            enriched.update(part.enriched)
            unchecked |= part.unchecked
        return await self._score_batch_rows(ordered_dots, entries, enriched, unchecked)

    async def _fetch_batch_rows(self, ordered_dots: list[str], deadline: Deadline) -> _BatchRows:
        """Census records and enrichment for one chunk of distinct, validated USDOTs."""
        seen = set(ordered_dots)
        cached_map = self.db.get_cached_carriers_bulk(
            ordered_dots,
            ttl_seconds=self._ttl_seconds,
        )
        missing = [d for d in ordered_dots if d not in cached_map]

        entries: dict[str, _BatchEntry] = {}
        unchecked: set[str] = set()
        for dot, entry in cached_map.items():
            entries[dot] = (
                entry.raw_record,
                True,
                False,
                entry.fetched_at,
                load_supplemental(entry.supplemental),
            )
        prior = self.db.get_supplemental_bulk(missing) if missing else {}
        previous = {dot: entry[4] for dot, entry in entries.items()}
        previous.update({dot: load_supplemental(prior.get(dot)) for dot in missing})
        census_task = (
            asyncio.create_task(
                # All items in `missing` are strictly validated digits-only integers
                self._request_socrata(
                    {
                        "$where": f"dot_number in ({','.join(missing)})",
                        "$limit": str(len(missing)),
                    },
                    deadline=deadline,
                )
            )
            if missing
            else None
        )
        try:
            enriched = await self._enrich_batch(previous, deadline=deadline)
            rows = await census_task if census_task is not None else []
        except FMCSAUpstreamError as exc:
            # The census did not answer: serve what is cached, and report the rest as not
            # checked. Never as "not found", and never as a failed batch.
            logger.warning("Census lookup did not answer for a batch: %s", exc)
            rows = []
            uncached: list[str] = []
            for dot in missing:
                entry = self.db.get_cached_carrier(
                    dot, ttl_seconds=self._ttl_seconds, allow_stale=True
                )
                if entry is None:
                    uncached.append(dot)
                    continue
                entries[dot] = (entry.raw_record, True, True, entry.fetched_at, previous[dot])
            # Then the SMS census fallback (one IN-list query); a USDOT it does not list
            # is still "not checked", never "not found". Its rows are never cached.
            backup = (
                await self._fallback_census_rows(
                    uncached, deadline=deadline, attempts=BATCH_FALLBACK_ATTEMPTS
                )
                if uncached
                else None
            ) or {}
            for dot in uncached:
                if dot in backup:
                    entries[dot] = (backup[dot], True, False, time.time(), previous[dot])
                else:
                    unchecked.add(dot)
        except BaseException:
            if census_task is not None:
                await self._discard(census_task)
            raise
        for row in rows:
            dot = _normalize_dot_text(row.get("dot_number"))
            if dot in seen and dot not in entries:
                entries[dot] = (row, False, False, None, previous.get(dot))
        return _BatchRows(entries, enriched, unchecked)

    async def _score_batch_rows(
        self,
        ordered_dots: list[str],
        entries: dict[str, _BatchEntry],
        enriched: dict[str, tuple[SupplementalData, bool]],
        unchecked: set[str],
    ) -> tuple[list[CarrierResponse], list[str]]:
        """Index, score and cache the fetched rows, in input order."""
        if self.linkage is not None:
            # Index every row before linking any, so a row's links never depend on
            # its position in the batch.
            for dot in ordered_dots:
                if dot in entries and not is_fallback_row(entries[dot][0]):
                    oos, revoked = entity_flags(enriched[dot][0])
                    try:
                        self.linkage.index_record(
                            entries[dot][0], oos_in_effect=oos, revoked=revoked, source="batch"
                        )
                    except sqlite3.Error as exc:
                        logger.warning("Linkage index unavailable: %s", type(exc).__name__)
                        break

        results: list[CarrierResponse] = []
        not_found: list[str] = []
        for position, dot in enumerate(ordered_dots):
            if position and position % BATCH_CHUNK_SIZE == 0:
                await asyncio.sleep(0)  # let other requests run during a 500-row batch
            if dot in unchecked:
                results.append(build_unchecked_census_response(dot, enriched[dot][0]))
                continue
            if dot not in entries:
                not_found.append(dot)
                continue
            raw, cached, stale, fetched_at, _ = entries[dot]
            supp, refreshed = enriched[dot]
            if not cached:
                # Cold row: cache the census record and its enrichment together.
                resp, _ = self._store_record(raw, supplemental=supp, source="batch")
                results.append(resp)
                continue
            resp = self._respond(
                raw,
                cached=True,
                stale=stale,
                fetched_at=fetched_at,
                supplemental=supp,
                source="batch",
            )
            if refreshed:
                self.db.update_supplemental(
                    dot,
                    supplemental=supp.model_dump(mode="json"),
                    supplemental_fetched_at=supp.fetched_at or time.time(),
                    risk_score=resp.risk.score,
                    risk_level=stored_risk_level(resp),
                )
            results.append(resp)
        return results, not_found

    async def refresh_carriers(self, raw_dots: list[str]) -> dict[str, dict[str, int]]:
        """Re-fetch census + every supplemental dataset for up to 20 USDOTs, bypassing the
        cache, and record one observation each (the snapshot refresh job).

        The observation uses only what answered on this run: a dataset that failed is
        ``None`` in the snapshot, so it can never be mistaken for a change. The cache
        keeps the previous "ok" answer for a failed dataset, as on a normal lookup.
        Returns per-USDOT counts: observed / snapshot / transitions / adverse, or
        ``{"not_found": 1}``. Raises FMCSAUpstreamError if the census query fails.
        """
        dots: list[str] = []
        for raw in raw_dots:
            dot = validate_dot_number(raw)
            if dot not in dots:
                dots.append(dot)
        if not dots or len(dots) > 20:
            raise FMCSAValidationError("Refresh runs between 1 and 20 USDOT numbers at a time.")
        rows = await self._request_socrata(
            {"$where": f"dot_number in ({','.join(dots)})", "$limit": str(len(dots))}
        )
        by_dot = {
            _normalize_dot_text(row.get("dot_number")): row for row in rows if isinstance(row, dict)
        }
        found = [d for d in dots if d in by_dot]
        fresh = await self._enrich_batch({d: None for d in found})
        previous = self.db.get_supplemental_bulk(found)
        now = time.time()
        out: dict[str, dict[str, int]] = {d: {"not_found": 1} for d in dots if d not in by_dot}
        for dot in found:
            raw = by_dot[dot]
            fresh_supp = fresh[dot][0]
            merged = merge_supplemental(load_supplemental(previous.get(dot)), fresh_supp)
            profile = normalize_carrier(raw)
            counts = {"observed": 0, "snapshot": 0, "transitions": 0, "adverse": 0}
            history = linkage = None
            if self.history is not None:
                counts = self.history.observe(
                    dot, observable_state(profile, raw, fresh_supp), now, source="refresh"
                )
                history = self.history.summary(dot)
            if self.linkage is not None:
                oos, revoked = entity_flags(fresh_supp)
                self.linkage.index_record(raw, oos_in_effect=oos, revoked=revoked, source="refresh")
                linkage = self.linkage.find_links(raw)
            resp = build_carrier_response(
                raw, cached=False, fetched_at=now, supplemental=merged, history=history, linkage=linkage
            )
            self.db.upsert_carrier_cache(
                dot_number=dot,
                raw_record=raw,
                legal_name=resp.carrier.legal_name,
                dba_name=resp.carrier.dba_name or "",
                phy_state=resp.carrier.phy_state or "",
                status_code=resp.carrier.status_code,
                risk_score=resp.risk.score,
                risk_level=stored_risk_level(resp),
                fetched_at=now,
                supplemental=merged.model_dump(mode="json"),
                supplemental_fetched_at=merged.fetched_at or now,
            )
            out[dot] = counts
        return out

    def _datasets_to_refresh(self, supp: SupplementalData | None, now: float) -> tuple[str, ...]:
        """Supplemental datasets a batch row must (re)fetch; () when the cache is fresh."""
        if supp is None or supp.fetched_at is None or now - supp.fetched_at > self._ttl_seconds:
            return SUPPLEMENTAL_NAMES
        retry_due = now - supp.fetched_at > max(0.0, self.settings.supplemental_retry_seconds)
        return tuple(
            name
            for name in SUPPLEMENTAL_NAMES
            if getattr(supp, name).status == "not_queried"
            or (getattr(supp, name).status == "unavailable" and retry_due)
        )

    async def _enrich_batch(
        self,
        previous: dict[str, SupplementalData | None],
        *,
        deadline: Deadline | None = None,
    ) -> dict[str, tuple[SupplementalData, bool]]:
        """Run the supplemental suite for every batch row; returns (data, refreshed).

        * OOS orders, operating authority, grant history: three IN-list queries for the
          whole batch, with a per-USDOT retry for any row the bulk answer did not cover.
        * Insurance, revocations, crashes: per-USDOT queries, at most
          ``batch_supplemental_concurrency`` carriers at a time.
        * Each dataset has its own timeout, clamped to what is left of ``deadline``, so a
          check that did answer is kept when a later one runs out of time. Anything that did
          not answer is ``unavailable``, which withholds LOW for that row.
        """
        if not previous:
            return {}
        if not self.settings.supplemental_enabled:
            return {dot: (supp or SupplementalData(), False) for dot, supp in previous.items()}

        now = time.time()
        plan = {dot: self._datasets_to_refresh(supp, now) for dot, supp in previous.items()}
        status_dots = [dot for dot, names in plan.items() if set(BULK_STATUS_NAMES) & set(names)]
        deadline = deadline or self._batch_deadline()
        bulk_task = asyncio.create_task(self.fetch_status_bulk(status_dots, deadline=deadline))
        semaphore = asyncio.Semaphore(max(1, self.settings.batch_supplemental_concurrency))

        async def enrich_one(dot: str, names: tuple[str, ...]) -> SupplementalData:
            per_dot = tuple(n for n in names if n not in BULK_STATUS_NAMES)
            async with semaphore:
                part = await self.fetch_supplemental(dot, datasets=per_dot, deadline=deadline)
            wanted_status = [n for n in names if n in BULK_STATUS_NAMES]
            if wanted_status:
                try:
                    bulk = await asyncio.shield(bulk_task)
                except asyncio.CancelledError:
                    raise
                except Exception:  # noqa: BLE001 - bulk failure falls back per USDOT
                    bulk = {}
                retry: list[str] = []
                for name in wanted_status:
                    answer = bulk.get(name, {}).get(dot)
                    if answer is not None:
                        setattr(part, name, answer)
                    else:
                        retry.append(name)
                if retry:
                    async with semaphore:
                        extra = await self.fetch_supplemental(
                            dot, datasets=tuple(retry), deadline=deadline
                        )
                    for name in retry:
                        setattr(part, name, getattr(extra, name))
            return part

        tasks = {
            dot: asyncio.create_task(enrich_one(dot, names))
            for dot, names in plan.items()
            if names
        }
        if tasks:
            _, pending = await asyncio.wait(
                tasks.values(),
                # Every task already stops at the deadline; the grace only lets them hand
                # over the checks that did answer.
                timeout=deadline.remaining() + 0.1,
            )
            if pending:
                logger.warning(
                    "Batch supplemental deadline hit: %s of %s carriers incomplete",
                    len(pending),
                    len(tasks),
                )
            for task in pending:
                task.cancel()
            await asyncio.gather(*pending, return_exceptions=True)
        if not bulk_task.done():
            bulk_task.cancel()
        with contextlib.suppress(asyncio.CancelledError, Exception):
            await bulk_task

        finished_at = time.time()
        out: dict[str, tuple[SupplementalData, bool]] = {}
        for dot, prev in previous.items():
            names = plan[dot]
            if not names:
                out[dot] = (prev or SupplementalData(), False)
                continue
            task = tasks[dot]
            fresh: SupplementalData | None = None
            if task.done() and not task.cancelled() and task.exception() is None:
                fresh = task.result()
            base = prev.model_copy(deep=True) if prev is not None else SupplementalData()
            kept_old = False
            for name in names:
                part = (
                    getattr(fresh, name)
                    if fresh is not None
                    else SUPPLEMENTAL_DEFAULTS[name](status="unavailable")
                )
                if part.status == "not_queried":
                    part = SUPPLEMENTAL_DEFAULTS[name](status="unavailable")
                old = getattr(prev, name) if prev is not None else None
                # A failed refresh never discards a still-cached "ok" answer.
                if part.status != "ok" and old is not None and old.status == "ok":
                    kept_old = True
                    continue
                setattr(base, name, part)
            full_refresh = len(names) == len(SUPPLEMENTAL_NAMES)
            # A partial refresh, or one that had to keep an older answer, keeps the
            # older timestamp so cached datasets still expire on their own schedule.
            if base.fetched_at is None or (full_refresh and not kept_old):
                base.fetched_at = finished_at
            out[dot] = (base, True)
        return out

    async def search_carriers(
        self,
        q: str,
        *,
        state: str | None = None,
        limit: int = 20,
        saved_only: bool = False,
    ) -> tuple[list[SearchResultItem], bool]:
        """Search FMCSA carriers by USDOT, MC/MX/FF docket or company name with safe SoQL.

        Messy identifiers (``USDOT#123``, ``MC-456``, ``"123","ACME LLC"``) are recognized
        before name sanitization and looked up exactly; anything else is a name search.
        ``saved_only`` (crawlers) answers from saved data or raises FMCSASavedOnlyError.
        """
        ident = extract_search_identifier(q) if isinstance(q, str) else None
        if ident is not None:
            clean_state = validate_state_code(state)
            bounded_limit = max(1, min(50, int(limit)))
            pairs, cached = (
                (self._saved_identifier_rows(ident), True)
                if saved_only
                else await self._identifier_rows(ident)
            )
            if clean_state:
                pairs = [
                    (row, label)
                    for row, label in pairs
                    if str(row.get("phy_state") or "").strip().upper() == clean_state
                ]
            pairs = pairs[:bounded_limit]
            items = await self._search_items([row for row, _ in pairs], saved_only=saved_only)
            for item, (_, label) in zip(items, pairs):
                item.matched_on = label
            return items, cached

        clean_q = sanitize_search_query(q)
        clean_state = validate_state_code(state)
        bounded_limit = max(1, min(50, int(limit)))

        cache_key = f"{clean_q.upper()}|{clean_state or ''}|{bounded_limit}"
        cached_rows = self.db.get_cached_search(
            cache_key,
            ttl_seconds=self._search_ttl_seconds,
        )
        if cached_rows is not None:
            ranked = rank_search_rows(cached_rows, clean_q)
            return await self._search_items(ranked, saved_only=saved_only), True
        if saved_only:
            raise FMCSASavedOnlyError()

        params = build_search_params(clean_q, clean_state, bounded_limit, mode="prefix")
        deadline = self._lookup_deadline()
        try:
            rows = await self._request_socrata(params, deadline=deadline)

            # If a company name prefix query yields nothing, fall back to parameterized Socrata $q
            if not rows and not DOT_RE.match(clean_q):
                fallback_params = build_search_params(
                    clean_q, clean_state, bounded_limit, mode="fulltext"
                )
                rows = await self._request_socrata(fallback_params, deadline=deadline)
        except FMCSAUpstreamError as exc:
            backup = await self._fallback_name_rows(clean_q, clean_state, bounded_limit, exc)
            return await self._search_items(backup), False

        rows = rank_search_rows(rows, clean_q)
        # Warm carrier cache for returned rows so clicking a search result is instant
        for row in rows:
            if row.get("dot_number"):
                self._store_record(row)

        self.db.upsert_search_cache(cache_key, rows, max_age_seconds=self._search_ttl_seconds)
        return await self._search_items(rows), False

    async def _fallback_name_rows(
        self, clean_q: str, state: str | None, limit: int, error: FMCSAUpstreamError
    ) -> list[dict[str, Any]]:
        """Name matches when the census did not answer: the SMS census, else saved records.

        Never cached. Raises when neither has a match, because an inactive carrier would be
        missing from both: "no match" cannot be told from "not checked".
        """
        budget = Deadline.after(self.settings.census_fallback_deadline_seconds)
        rows: list[dict[str, Any]] | None = None
        for mode in ("prefix", "fulltext"):
            params = build_sms_search_params(clean_q, state, limit, mode=mode)
            rows = await self._fallback_rows(params, deadline=budget)
            if rows is None or rows:
                break
        if rows:
            logger.info("Serving a name search from the SMS census fallback")
            return rank_search_rows(rows, clean_q)
        saved = self.db.search_saved_carriers(clean_q, state=state)
        if saved:
            logger.info("Serving a name search from saved records")
            return [mark_saved_row(row) for row in rank_search_rows(saved, clean_q)[:limit]]
        if not self.settings.census_fallback_url:
            raise error
        raise FMCSACensusUnavailableError(
            census_unavailable_message(
                None,
                error.retry_after,
                fallback="failed" if rows is None else "absent",
                throttled=error.throttled,
            ),
            retry_after=error.retry_after,
            throttled=error.throttled,
        )

    async def _search_items(
        self, rows: list[dict[str, Any]], *, saved_only: bool = False
    ) -> list[SearchResultItem]:
        """Attach OOS + authority status to search rows (cached answer first, then one bulk query)."""
        dots: list[str] = []
        for row in rows:
            dot = _normalize_dot_text(row.get("dot_number"))
            if dot and dot != "0" and dot not in dots and DOT_RE.match(dot):
                dots.append(dot)
        known: dict[str, dict[str, Any]] = {name: {} for name in BULK_STATUS_NAMES}
        for dot, raw_supp in self.db.get_supplemental_bulk(dots).items():
            supp = load_supplemental(raw_supp)
            if supp is None or supp.fetched_at is None:
                continue
            if time.time() - supp.fetched_at > self._ttl_seconds:
                continue
            for name in BULK_STATUS_NAMES:
                if getattr(supp, name).status == "ok":
                    known[name][dot] = getattr(supp, name)
        need = [d for d in dots if any(d not in known[name] for name in BULK_STATUS_NAMES)]
        if need and not saved_only:
            for name, answers in (await self.fetch_status_bulk(need)).items():
                known[name] = {**answers, **known[name]}
        items: list[SearchResultItem] = []
        for row in rows:
            dot = _normalize_dot_text(row.get("dot_number"))
            items.append(
                self._row_to_search_item(
                    row,
                    oos=known["out_of_service"].get(dot),
                    authority=known["authority"].get(dot),
                    authority_history=known["authority_history"].get(dot),
                )
            )
        return items

    @staticmethod
    def _row_to_search_item(
        raw: dict[str, Any],
        *,
        oos: OutOfServiceSummary | None = None,
        authority: AuthoritySummary | None = None,
        authority_history: AuthorityHistorySummary | None = None,
    ) -> SearchResultItem:
        profile = normalize_carrier(raw)
        oos_s = oos or OutOfServiceSummary(status="unavailable")
        auth_s = authority or AuthoritySummary(status="unavailable")
        risk = evaluate_carrier_risk(
            raw,
            out_of_service=oos_s,
            authority=auth_s,
            authority_history=authority_history
            or AuthorityHistorySummary(status="unavailable"),
        )
        if is_fallback_row(raw):
            # Partial census record: LOW is withheld, as on the carrier page (T-067).
            risk = apply_screening_completeness(risk, {"census": "unavailable"})
        operating = derive_operating_status(profile, oos_s, auth_s)
        status_label = (
            "Out of Service (federal order)"
            if operating.code == "OUT_OF_SERVICE"
            else profile.status_label
        )
        return SearchResultItem(
            dot_number=profile.dot_number,
            legal_name=profile.legal_name,
            dba_name=profile.dba_name,
            status_code=profile.status_code,
            status_label=status_label,
            phy_city=profile.phy_city,
            phy_state=profile.phy_state,
            power_units=profile.power_units,
            total_drivers=profile.total_drivers,
            add_date=profile.add_date,
            risk_score=risk.score,
            risk_level=risk.level,
            source=raw.get(FALLBACK_SOURCE_KEY),
            out_of_service=oos_s.in_effect if oos_s.status == "ok" else None,
            out_of_service_date=oos_s.latest_active_date if oos_s.status == "ok" else None,
            authority_status=auth_s.overall if auth_s.status == "ok" else "UNKNOWN",
            operating_status_label=operating.label,
        )
