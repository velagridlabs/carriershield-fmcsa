"""Pydantic models for CarrierShield REST API and internal domain objects."""

from __future__ import annotations

import re
from typing import Literal

from pydantic import BaseModel, Field, StrictFloat, StrictInt, StrictStr, field_validator, model_validator


EMAIL_RE = re.compile(r"^[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,63}$")


class RiskFactor(BaseModel):
    code: str
    severity: Literal["critical", "high", "moderate", "low", "positive", "info"]
    points: int
    label: str
    detail: str


ScoreLevel = Literal["LOW", "MODERATE", "HIGH", "CRITICAL"]
# INCOMPLETE replaces LOW when a supplemental check did not answer: a clean score
# built from partial data is never shown as a low-risk verdict.
RiskLevel = Literal["LOW", "MODERATE", "HIGH", "CRITICAL", "INCOMPLETE"]
CheckState = Literal["checked", "not_checked"]


class RiskAssessment(BaseModel):
    score: int = Field(..., ge=0, le=100)
    level: RiskLevel
    summary: str
    factors: list[RiskFactor] = Field(default_factory=list)
    disclaimer: str
    # Tier the score maps to from the checks that did answer. Equals ``level``
    # unless the LOW verdict was withheld (level INCOMPLETE).
    score_level: ScoreLevel | None = None
    # False when any supplemental dataset failed, timed out or was not queried.
    # MODERATE / HIGH / CRITICAL are then floors: missing data can only add findings.
    complete: bool = True
    missing_checks: list[str] = Field(default_factory=list)


class CarrierProfile(BaseModel):
    dot_number: str
    legal_name: str
    dba_name: str | None = None
    status_code: str = ""
    # Never "Active" while a federal out-of-service order is in effect; the raw census
    # USDOT status is kept in status_code / usdot_status_label.
    status_label: str = "Unknown"
    usdot_status_label: str = "Unknown"
    carrier_operation: str | None = None
    carrier_operation_label: str | None = None
    classdef: str | None = None
    business_org_desc: str | None = None
    docket_number: str | None = None
    docket_status_code: str | None = None
    phy_street: str | None = None
    phy_city: str | None = None
    phy_state: str | None = None
    phy_zip: str | None = None
    phy_country: str | None = None
    undeliv_phy: bool = False
    mailing_address: str | None = None
    phone: str | None = None
    cell_phone: str | None = None
    email_address: str | None = None
    company_officer_1: str | None = None
    company_officer_2: str | None = None
    power_units: int = 0
    truck_units: int = 0
    bus_units: int = 0
    total_drivers: int = 0
    total_cdl: int = 0
    mcs150_date: str | None = None
    mcs150_mileage: int | None = None
    mcs150_mileage_year: str | None = None
    add_date: str | None = None
    # Age of the USDOT registration (add_date), not of the operating authority.
    authority_age_days: int | None = None
    # First-grant date of the most recently granted operating authority (yu5v-wbh6).
    # A re-grant after a suspension keeps the original date.
    authority_grant_date: str | None = None
    authority_grant_age_days: int | None = None
    # no_grant_on_file / unavailable / not_queried: new-authority rules used add_date only.
    authority_history_status: Literal["ok", "no_grant_on_file", "unavailable", "not_queried"] = (
        "not_queried"
    )
    hm_ind: bool = False
    safety_rating: str | None = None
    safety_rating_label: str | None = None
    safety_rating_date: str | None = None
    prior_revoke_flag: bool = False
    prior_revoke_dot_number: str | None = None
    cargo_carried: list[str] = Field(default_factory=list)


# -----------------------------------------------------------------------------
# Supplemental FMCSA datasets (Insurance c5y8-a4uz, Revocations wb4f-neki,
# Crashes aayw-vxb3). Every summary carries its own fetch status so a single
# failing dataset never hides the others or fails the carrier lookup.
# -----------------------------------------------------------------------------

DatasetStatus = Literal["ok", "unavailable", "not_queried"]


class InsuranceFiling(BaseModel):
    docket_number: str | None = None
    form_code: str | None = None
    form_label: str = "Insurance filing"
    type_code: str | None = None
    class_code: str | None = None
    category: Literal["bipd", "bipd_cancellation", "cargo", "bond", "trust_fund", "other"] = "other"
    max_coverage_usd: int | None = None
    underlying_limit_usd: int | None = None
    policy_number: str | None = None
    effective_date: str | None = None
    transaction_date: str | None = None
    insurer_name: str | None = None


class InsuranceSummary(BaseModel):
    status: DatasetStatus = "not_queried"
    dataset: str = "c5y8-a4uz"
    total_filings: int = 0
    bipd_filings: int = 0
    max_bipd_coverage_usd: int | None = None
    cargo_filings: int = 0
    bond_filings: int = 0
    cancellation_notices: int = 0
    latest_transaction_date: str | None = None
    truncated: bool = False
    filings: list[InsuranceFiling] = Field(default_factory=list)


class RevocationOrder(BaseModel):
    docket_number: str | None = None
    authority_type: str | None = None
    order_type: str = "Unspecified order"
    kind: Literal["involuntary", "voluntary", "revocation", "other"] = "other"
    serve_date: str | None = None
    effective_date: str | None = None
    duplicate_rows: int = 1


class RevocationSummary(BaseModel):
    status: DatasetStatus = "not_queried"
    dataset: str = "wb4f-neki"
    total_orders: int = 0
    involuntary_orders: int = 0
    voluntary_orders: int = 0
    latest_serve_date: str | None = None
    truncated: bool = False
    orders: list[RevocationOrder] = Field(default_factory=list)


class CrashRecord(BaseModel):
    crash_id: str
    report_date: str | None = None
    report_state: str | None = None
    city: str | None = None
    location: str | None = None
    report_number: str | None = None
    fatalities: int = 0
    injuries: int = 0
    tow_away: bool = False
    federal_recordable: bool = False
    hazmat_released: bool = False
    vehicles_in_accident: int | None = None


class CrashSummary(BaseModel):
    status: DatasetStatus = "not_queried"
    dataset: str = "aayw-vxb3"
    window_months: int = 24
    window_start: str | None = None
    window_end: str | None = None
    total_crashes: int = 0
    fatal_crashes: int = 0
    injury_crashes: int = 0
    nonfatal_injury_crashes: int = 0
    tow_away_crashes: int = 0
    fatalities: int = 0
    injuries: int = 0
    crashes_per_100_power_units: float | None = None
    recent: list[CrashRecord] = Field(default_factory=list)


class OutOfServiceOrder(BaseModel):
    """One FMCSA out-of-service order from p2mt-9ige (one order per row)."""

    oos_date: str | None = None
    reason: str = "Reason not listed"
    rescind_date: str | None = None
    # True while the order has no rescind date: FMCSA has not lifted it.
    in_effect: bool = True
    # p2mt-9ige STATUS is the USDOT number's status, not the order's.
    usdot_status: str | None = None


class OutOfServiceSummary(BaseModel):
    status: DatasetStatus = "not_queried"
    dataset: str = "p2mt-9ige"
    # Any unrescinded order => the carrier is under a federal out-of-service order.
    in_effect: bool = False
    active_orders: int = 0
    rescinded_orders: int = 0
    latest_active_date: str | None = None
    latest_active_reason: str | None = None
    latest_rescind_date: str | None = None
    truncated: bool = False
    orders: list[OutOfServiceOrder] = Field(default_factory=list)


AuthorityState = Literal["ACTIVE", "PENDING", "INACTIVE", "NONE_ON_FILE", "UNKNOWN"]


class OperatingAuthority(BaseModel):
    """One operating authority (OA) row from the Motus carrier file inys-ebih."""

    docket_number: str | None = None
    authority_type: str = "Operating authority"
    category: Literal["carrier", "broker", "freight_forwarder", "other"] = "other"
    status: str = "Unknown"
    bipd_required_usd: int | None = None
    bipd_on_file_usd: int | None = None


class AuthoritySummary(BaseModel):
    status: DatasetStatus = "not_queried"
    dataset: str = "inys-ebih"
    # Rollup over every OA for the USDOT. NONE_ON_FILE: the dataset answered but
    # lists no authority (it covers only part of carriers, so that is not "inactive").
    overall: AuthorityState = "UNKNOWN"
    carrier_authority: AuthorityState = "UNKNOWN"
    broker_authority: AuthorityState = "UNKNOWN"
    active_count: int = 0
    pending_count: int = 0
    inactive_count: int = 0
    authorities: list[OperatingAuthority] = Field(default_factory=list)


class AuthorityHistorySummary(BaseModel):
    """When the USDOT's operating authorities were first granted (yu5v-wbh6)."""

    status: DatasetStatus = "not_queried"
    dataset: str = "yu5v-wbh6"
    # Most recently granted authority, dated from the day it was first held. None with
    # status "ok" means the file lists no grant for this USDOT (it covers only part of them).
    latest_grant_date: str | None = None
    latest_grant_authority_type: str | None = None
    latest_grant_docket_number: str | None = None
    # Earliest date any authority on file was held.
    held_since: str | None = None


class OperatingStatus(BaseModel):
    """What a broker should read as the carrier's status, combining every source.

    The census USDOT status alone is never shown as "Active" when a federal
    out-of-service order is in effect or every operating authority is inactive.
    """

    code: Literal[
        "OUT_OF_SERVICE",
        "USDOT_INACTIVE",
        "AUTHORITY_INACTIVE",
        "AUTHORITY_PENDING",
        "ACTIVE",
        "ACTIVE_UNVERIFIED",
        # Batch rows only: the census record itself did not answer in time.
        "NOT_CHECKED",
    ]
    label: str
    tone: Literal["critical", "high", "moderate", "low", "info"]
    detail: str
    usdot_status_label: str
    out_of_service_checked: bool = False
    authority_checked: bool = False


class SupplementalData(BaseModel):
    """Cached bundle of the supplemental datasets for one USDOT number.

    ``out_of_service``, ``authority`` and ``authority_history`` were added later; cache
    rows written before them load with ``not_queried`` defaults and are re-hydrated on the next view.
    """

    insurance: InsuranceSummary = Field(default_factory=InsuranceSummary)
    revocations: RevocationSummary = Field(default_factory=RevocationSummary)
    crashes: CrashSummary = Field(default_factory=CrashSummary)
    out_of_service: OutOfServiceSummary = Field(default_factory=OutOfServiceSummary)
    authority: AuthoritySummary = Field(default_factory=AuthoritySummary)
    authority_history: AuthorityHistorySummary = Field(default_factory=AuthorityHistorySummary)
    fetched_at: float | None = None


class DatasetFetchStatus(BaseModel):
    census: DatasetStatus = "ok"
    insurance: DatasetStatus = "not_queried"
    revocations: DatasetStatus = "not_queried"
    crashes: DatasetStatus = "not_queried"
    out_of_service: DatasetStatus = "not_queried"
    authority: DatasetStatus = "not_queried"
    authority_history: DatasetStatus = "not_queried"


# -----------------------------------------------------------------------------
# Longitudinal history (append-only snapshots observed by CarrierShield) and the
# cross-entity shared-contact linkage index. Both are additive response fields.
# -----------------------------------------------------------------------------

TransitionDirection = Literal["adverse", "improved", "neutral"]
TransitionCategory = Literal[
    "insurance", "authority", "out_of_service", "census", "orders", "contact", "identity", "fleet"
]


class ObservedTransition(BaseModel):
    """One field change between two consecutive CarrierShield observations.

    The change happened at some point after ``previous_observed_at`` (the last
    observation that still showed ``old_value``) and no later than ``observed_at``.
    """

    field: str
    category: TransitionCategory
    direction: TransitionDirection
    label: str
    old_value: str | None = None
    new_value: str | None = None
    observed_at: str
    previous_observed_at: str | None = None


class CarrierHistory(BaseModel):
    # ok: history read from the snapshot store. not_recorded: this response was not
    # observed (history disabled, or a code path that does not record snapshots).
    status: Literal["ok", "not_recorded"] = "not_recorded"
    observation_window_start: str | None = None
    latest_observed_at: str | None = None
    # Distinct stored snapshots (a new one only when an observed value changed).
    snapshot_count: int = 0
    # Every observation, including ones identical to the previous snapshot.
    observation_count: int = 0
    transition_count: int = 0
    adverse_transition_count: int = 0
    transitions: list[ObservedTransition] = Field(default_factory=list)
    note: str = ""


class LinkedCarrier(BaseModel):
    linked_dot: str
    linked_legal_name: str
    # Census USDOT status label of the linked record ("Active", "Inactive", ...).
    linked_status: str
    linked_status_code: str = ""
    # None = not known for that record (never checked), not "no".
    linked_oos_in_effect: bool | None = None
    # True when every operating authority on file is inactive or withdrawn.
    linked_revoked: bool | None = None
    linked_add_date: str | None = None
    # Identifier kinds shared with the subject: "phone", "email", "address".
    matched_on: list[str] = Field(default_factory=list)
    # Which fields matched, e.g. "phone ↔ cell_phone".
    matched_fields: list[str] = Field(default_factory=list)
    adverse: bool = False
    strong_match: bool = False


class SuppressedHub(BaseModel):
    kind: Literal["phone", "email", "address"]
    reason: Literal["shared_hub_fanout", "generic_agent_pattern"]
    # Distinct USDOT records sharing the identifier, the subject included (fanout hubs only).
    fanout: int | None = None


class CarrierLinkage(BaseModel):
    status: Literal["ok", "not_checked"] = "not_checked"
    # USDOT records in the local linkage index when this lookup ran.
    indexed_records: int = 0
    identifiers_checked: int = 0
    hub_fanout_threshold: int = 0
    suppressed_shared_hubs_count: int = 0
    suppressed_hubs: list[SuppressedHub] = Field(default_factory=list)
    adverse_link_count: int = 0
    links: list[LinkedCarrier] = Field(default_factory=list)


class CarrierResponse(BaseModel):
    carrier: CarrierProfile
    risk: RiskAssessment
    cached: bool = False
    stale: bool = False
    fetched_at: str | None = None
    source: str = "US DOT / FMCSA (data.transportation.gov)"
    # Supplemental enrichment (additive, defaults keep older clients compatible).
    insurance: InsuranceSummary = Field(default_factory=InsuranceSummary)
    revocations: RevocationSummary = Field(default_factory=RevocationSummary)
    crashes: CrashSummary = Field(default_factory=CrashSummary)
    out_of_service: OutOfServiceSummary = Field(default_factory=OutOfServiceSummary)
    authority: AuthoritySummary = Field(default_factory=AuthoritySummary)
    authority_history: AuthorityHistorySummary = Field(default_factory=AuthorityHistorySummary)
    operating_status: OperatingStatus | None = None
    datasets: DatasetFetchStatus = Field(default_factory=DatasetFetchStatus)
    supplemental_fetched_at: str | None = None
    # Which screening checks answered for this row. "incomplete" means at least one
    # supplemental dataset is listed in ``missing_checks`` and LOW is withheld.
    screening_status: Literal["complete", "incomplete"] = "complete"
    checks_status: dict[str, CheckState] = Field(default_factory=dict)
    missing_checks: list[str] = Field(default_factory=list)
    # Observed change history and shared-contact linkage (additive, T-028).
    history: CarrierHistory = Field(default_factory=CarrierHistory)
    linkage: CarrierLinkage = Field(default_factory=CarrierLinkage)


class SearchResultItem(BaseModel):
    dot_number: str
    legal_name: str
    dba_name: str | None = None
    status_code: str
    status_label: str
    phy_city: str | None = None
    phy_state: str | None = None
    power_units: int = 0
    total_drivers: int = 0
    add_date: str | None = None
    risk_score: int
    # INCOMPLETE only on a row from the backup census, where LOW is withheld.
    risk_level: RiskLevel
    # Set when the full census did not answer: "kjg3-diqy" (FMCSA's monthly census of
    # active carriers) or "saved" (a record CarrierShield stored earlier).
    source: str | None = None
    # None = the p2mt-9ige check did not answer for this result (not "no order").
    out_of_service: bool | None = None
    out_of_service_date: str | None = None
    authority_status: AuthorityState = "UNKNOWN"
    operating_status_label: str | None = None
    # Identifier searches: what this row matched ("USDOT 264184" or "MC-133655").
    matched_on: str | None = None


class SearchResponse(BaseModel):
    query: str
    state: str | None = None
    count: int
    cached: bool = False
    results: list[SearchResultItem] = Field(default_factory=list)
    # Bare digits that are no USDOT number but are an MC docket: the docket label
    # ("MC-1347993"). The results are then docket matches, not the number as typed.
    did_you_mean: str | None = None
    # How an identifier search was read, when it could mean more than one carrier.
    match_note: str | None = None
    # Where the results came from when the full census did not answer.
    source_note: str | None = None
    disclaimer: str


class BatchRequest(BaseModel):
    """USDOT / MC numbers as a list, pasted text (lines or a CSV/TSV table), or both.

    Each list entry may be a messy identifier (``"USDOT#264184"``, ``"MC-133655"``,
    ``264184``) or a whole CSV line. Up to 20 distinct carriers per run without a key;
    the per-key limit is checked by the route.
    """

    dot_numbers: list[StrictStr | StrictInt | StrictFloat] | None = Field(
        default=None, max_length=500
    )
    text: str | None = Field(default=None, max_length=250_000)

    @model_validator(mode="after")
    def _require_input(self) -> "BatchRequest":
        if not self.dot_numbers and not (self.text and self.text.strip()):
            raise ValueError("Provide dot_numbers (a list) or text (pasted lines or CSV).")
        return self


class WatchlistAddRequest(BatchRequest):
    """Carriers to watch: the same messy USDOT / MC inputs as a batch."""


class WebhookRequest(BaseModel):
    """``url: null`` (or an empty string) turns webhook alerts off."""

    url: str | None = Field(max_length=500)


class AccountResponse(BaseModel):
    key_id: str
    label: str
    tier: str
    api_requests_per_minute: int
    batch_requests_per_minute: int
    batch_max_carriers: int
    watchlist_count: int
    watchlist_limit: int
    webhook_url: str | None = None
    alert_email: str | None = None


class WatchlistItem(BaseModel):
    dot_number: str
    legal_name: str | None = None
    added_at: str
    # None until the first check: changes are reported only against an earlier observation.
    last_checked_at: str | None = None


class WatchlistResponse(BaseModel):
    count: int
    limit: int
    carriers: list[WatchlistItem] = Field(default_factory=list)


class WatchlistAddResponse(BaseModel):
    added: list[str] = Field(default_factory=list)
    already_watched: list[str] = Field(default_factory=list)
    not_found: list[str] = Field(default_factory=list)
    invalid: list[str] = Field(default_factory=list)
    resolved_dockets: dict[str, str] = Field(default_factory=dict)
    count: int
    limit: int


class BatchResponse(BaseModel):
    requested: int
    found: int
    not_found: list[str] = Field(default_factory=list)
    # MC / MX / FF inputs whose USDOT lookup did not answer in time. Not "not found".
    not_checked: list[str] = Field(default_factory=list)
    results: list[CarrierResponse] = Field(default_factory=list)
    disclaimer: str
    # Rows whose every supplemental check answered vs rows marked incomplete.
    screening_complete: int = 0
    screening_incomplete: int = 0
    # Input lines/cells that held no valid USDOT or docket number (skipped, not fatal).
    invalid: list[str] = Field(default_factory=list)
    # Docket label -> USDOT it resolved to, e.g. {"MC-133655": "264184"}.
    resolved_dockets: dict[str, str] = Field(default_factory=dict)
    duplicates_removed: int = 0


class LeadRequest(BaseModel):
    email: str = Field(..., min_length=5, max_length=254)
    company: str = Field(default="", max_length=120)
    fleet_volume: str = Field(default="", max_length=60)
    source: str = Field(default="homepage", max_length=40)
    dot_number: str = Field(default="", max_length=12)
    website: str = Field(default="", max_length=200)  # Honeypot anti-spam field

    @field_validator("email")
    @classmethod
    def validate_email(cls, value: str) -> str:
        cleaned = value.strip().lower()
        if not EMAIL_RE.match(cleaned):
            raise ValueError("Please enter a valid work email address.")
        return cleaned

    @field_validator("company", "fleet_volume", "source")
    @classmethod
    def strip_text(cls, value: str) -> str:
        return value.strip()

    @field_validator("dot_number")
    @classmethod
    def validate_optional_dot(cls, value: str) -> str:
        cleaned = value.strip()
        if not cleaned:
            return ""
        if not re.fullmatch(r"[0-9]{1,9}", cleaned):
            raise ValueError("USDOT number must contain digits only.")
        return cleaned.lstrip("0") or "0"


class LeadResponse(BaseModel):
    status: Literal["ok"] = "ok"
    message: str


class HealthDatabaseInfo(BaseModel):
    status: Literal["ok", "error"]
    cached_carriers: int


class HealthFMCSAInfo(BaseModel):
    dataset: str
    socrata_token_configured: bool
    supplemental_datasets: list[str] = Field(default_factory=list)


class HealthResponse(BaseModel):
    status: Literal["ok", "degraded"]
    service: str
    version: str
    database: HealthDatabaseInfo
    fmcsa: HealthFMCSAInfo
