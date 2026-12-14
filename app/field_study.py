"""Field Study hero data: synthetic presets scored by the real risk engine.

Every preset is a synthetic carrier record (USDOT 99001xx, above the real FMCSA
range) run through ``evaluate_carrier_risk``. The points, severities and scores the
homepage shows therefore always match ``app/risk_engine.py`` — nothing is typed in by
hand, and nothing is ever shown for a real USDOT number that the engine did not compute.
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import date, timedelta
from functools import lru_cache

from app.models import (
    InsuranceFiling,
    InsuranceSummary,
    RevocationOrder,
    RevocationSummary,
    RiskAssessment,
)
from app.risk_engine import CREDIT_VOIDING_CODES, evaluate_carrier_risk

# Tier floors used by the client-side what-if rescore (mirrors _score_to_level).
TIER_FLOORS: tuple[tuple[int, str], ...] = ((70, "CRITICAL"), (45, "HIGH"), (25, "MODERATE"), (0, "LOW"))

DEFAULT_PRESET = "bravo"


@dataclass(frozen=True)
class FieldPreset:
    key: str
    label: str
    dot_number: str
    name: str
    risk: RiskAssessment


# (registry, code, description, points) — rendered in the "All rules and weights" drawer.
RULES: tuple[tuple[str, str, str, int], ...] = (
    ("Census", "INACTIVE_STATUS", "USDOT status Inactive, Out of Service or Pending", 45),
    ("Census", "UNSATISFACTORY_SAFETY_RATING", "FMCSA safety rating Unsatisfactory", 45),
    ("Census", "NEW_AUTHORITY_90D", "USDOT added or authority first granted ≤ 90 days ago (younger date counts)", 25),
    ("Census", "ZERO_POWER_UNITS", "Active motor carrier with 0 power units (broker-only registrations exempt)", 25),
    ("Census", "OVERDUE_MCS150", "MCS-150 due month passed without an update (49 CFR 390.19)", 18),
    ("Census", "DRIVER_UNIT_ANOMALY", "More than 4 drivers per power unit", 15),
    ("Census", "YOUNG_AUTHORITY_180D", "USDOT added or authority first granted 91–179 days ago", 12),
    ("Census", "MISSING_MCS150", "No MCS-150 filing date on record", 12),
    ("Census", "ADDRESS_OR_PHONE_GAP", "PO Box, undeliverable address or no phone", 10),
    ("Census", "FREE_WEBMAIL_DOMAIN", "Registered email on consumer webmail", 8),
    ("Census", "ESTABLISHED_AUTHORITY", "USDOT registered more than 3 years, no new or young grant", -8),
    ("Census", "LARGE_STABLE_FLEET", "10+ power units, active record", -6),
    ("Insurance", "BIPD_INSURANCE_CANCELLED", "BMC-35 in effect, no replacement filing", 25),
    ("Insurance", "BIPD_BELOW_FEDERAL_MINIMUM", "Highest BIPD limit under $300,000", 20),
    ("Insurance", "BIPD_CANCELLATION_PENDING", "BMC-35 filed, not yet effective", 10),
    ("Insurance", "BIPD_BELOW_750K", "Highest BIPD limit under $750,000", 6),
    ("OOS", "FMCSA_OUT_OF_SERVICE_ORDER", "Unrescinded federal out-of-service order · forces CRITICAL", 85),
    ("Authority", "OPERATING_AUTHORITY_INACTIVE", "For-hire or broker, every operating authority inactive", 45),
    ("Authority", "OPERATING_AUTHORITY_PENDING", "For-hire or broker, authority pending only", 45),
    ("Orders", "INVOLUNTARY_SUSPENSION_ACTIVE", "Involuntary suspension served within 12 months", 25),
    ("Orders", "INVOLUNTARY_SUSPENSION_PENDING", "Suspension notice not yet effective", 15),
    ("Orders", "INVOLUNTARY_SUSPENSION_REFILED", "Suspension notice, BIPD refiled afterwards", 8),
    ("Orders", "INVOLUNTARY_SUSPENSION_HISTORICAL", "Involuntary suspension 12–24 months ago", 6),
    ("Orders", "VOLUNTARY_SUSPENSION_RECENT", "Voluntary suspension within 12 months", 5),
    ("Crashes", "FATAL_CRASH_24M", "Fatal crash, ≥ 1 per 100 power units", 15),
    ("Crashes", "ELEVATED_CRASH_RATE_24M", "≥ 25 crashes per 100 units (min. 3)", 12),
    ("Crashes", "ABOVE_AVERAGE_CRASH_RATE_24M", "≥ 15 crashes per 100 units (min. 3)", 6),
    ("History", "OBSERVED_BIPD_LAPSE", "BIPD active → cancelled / pending / unfiled, observed ≤ 12 months", 12),
    ("History", "OBSERVED_OOS_ORDER", "New federal OOS order observed ≤ 12 months", 12),
    ("History", "OBSERVED_AUTHORITY_LOSS", "Authority active → inactive / pending, observed ≤ 12 months", 12),
    ("History", "OBSERVED_USDOT_DEACTIVATION", "USDOT active → inactive, observed ≤ 12 months", 12),
    ("History", "OBSERVED_BIPD_LIMIT_DROP", "Latest BIPD limit reduced, observed ≤ 12 months", 6),
    ("History", "OBSERVED_SAFETY_DOWNGRADE", "Safety rating fell to Conditional / Unsatisfactory", 6),
    ("History", "OBSERVED_NEW_SUSPENSION_ORDER", "New involuntary suspension order observed", 6),
    ("History", "OBSERVED_CONTACT_CHURN", "2+ phone / email / address changes in 180 days", 5),
    ("Linkage", "CHAMELEON_LINK_OUT_OF_SERVICE", "Shares phone or email with a carrier under an OOS order", 30),
    ("Linkage", "CHAMELEON_LINK_AUTHORITY_INACTIVE", "Shares phone or email with an inactive-authority carrier", 20),
    ("Linkage", "CHAMELEON_LINK_INACTIVE", "Shares phone or email with an older inactive USDOT", 8),
    ("Info", "CHAMELEON_ADDRESS_ONLY_LINK", "Same street address as an adverse carrier", 0),
    ("Info", "OOS_ORDER_RESCINDED", "Past out-of-service order, rescinded", 0),
    ("Info", "PRIOR_REVOCATION_HISTORY", "Prior revocation flag on file", 0),
    ("Info", "DOCKET_AUTHORITY_INACTIVE", "Active USDOT, every docket inactive", 0),
    ("Info", "NO_BIPD_FILING_IN_DATASET", "No BIPD filing in c5y8-a4uz", 0),
    ("Info", "FATAL_CRASH_24M_FLEET_ADJUSTED", "Fatal crashes within fleet-size norms", 0),
)


def _ymd(day: date) -> str:
    return day.strftime("%Y%m%d")


def _base_record(dot: str, name: str, **overrides: object) -> dict[str, object]:
    record: dict[str, object] = {
        "dot_number": dot,
        "legal_name": name,
        "status_code": "A",
        "carrier_operation": "A",
        "classdef": "AUTHORIZED FOR HIRE",
        "phy_street": "100 EXAMPLE PARKWAY",
        "phy_city": "EXAMPLE CITY",
        "phy_state": "TX",
        "phy_zip": "75001",
        "phone": "5550100100",
        "email_address": "dispatch@example-carrier.com",
        "power_units": "5",
        "total_drivers": "5",
        "hm_ind": "N",
        "docket1prefix": "MC",
        "docket1_status_code": "A",
    }
    record.update(overrides)
    return record


def build_presets(today: date) -> dict[str, FieldPreset]:
    """Score the three synthetic carriers with the real engine as of ``today``."""
    ago = lambda days: _ymd(today - timedelta(days=days))  # noqa: E731
    iso = lambda days: (today - timedelta(days=days)).isoformat()  # noqa: E731

    alpha = _base_record(
        "9900101",
        "EXAMPLE CARRIER ALPHA LLC",
        add_date=ago(3557),
        power_units="42",
        total_drivers="47",
        mcs150_date=ago(250),
    )
    alpha_ins = InsuranceSummary(
        status="ok",
        filings=[InsuranceFiling(category="bipd", form_code="91X", max_coverage_usd=1_000_000, transaction_date=iso(400))],
    )

    bravo = _base_record(
        "9900202",
        "EXAMPLE CARRIER BRAVO LLC",
        add_date=ago(41),
        power_units="0",
        total_drivers="1",
        mcs150_date=ago(41),
        email_address="owner.bravo@gmail.com",
        phy_street="PO BOX 202",
    )
    bravo_ins = InsuranceSummary(status="ok", filings=[])

    charlie = _base_record(
        "9900303",
        "EXAMPLE CARRIER CHARLIE INC",
        add_date=ago(120),
        power_units="3",
        total_drivers="14",
        mcs150_date=ago(120),
        email_address="charlie.dispatch@yahoo.com",
        prior_revoke_flag="Y",
    )
    charlie_ins = InsuranceSummary(
        status="ok",
        filings=[
            InsuranceFiling(category="bipd", form_code="91X", max_coverage_usd=750_000, transaction_date=iso(110)),
            InsuranceFiling(
                category="bipd_cancellation",
                form_code="35",
                transaction_date=iso(50),
                effective_date=iso(20),
            ),
        ],
    )
    charlie_rev = RevocationSummary(
        status="ok",
        orders=[
            RevocationOrder(
                order_type="Involuntary suspension (insurance)",
                kind="involuntary",
                serve_date=iso(35),
                effective_date=iso(15),
            )
        ],
    )

    return {
        "alpha": FieldPreset(
            "alpha", "Established fleet", "9900101", "Example Carrier Alpha LLC",
            evaluate_carrier_risk(alpha, insurance=alpha_ins, as_of=today),
        ),
        "bravo": FieldPreset(
            "bravo", "Ghost authority", "9900202", "Example Carrier Bravo LLC",
            evaluate_carrier_risk(bravo, insurance=bravo_ins, as_of=today),
        ),
        "charlie": FieldPreset(
            "charlie", "Lapsed insurance", "9900303", "Example Carrier Charlie Inc",
            evaluate_carrier_risk(charlie, insurance=charlie_ins, revocations=charlie_rev, as_of=today),
        ),
    }


@lru_cache(maxsize=4)
def presets_for(today: date) -> dict[str, FieldPreset]:
    return build_presets(today)


def void_codes_attr() -> str:
    return " ".join(sorted(CREDIT_VOIDING_CODES))


def tiers_attr() -> str:
    return " ".join(f"{floor}:{level}" for floor, level in TIER_FLOORS)
